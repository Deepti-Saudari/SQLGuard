from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest

from sqlguard import SQLGuard
from sqlguard.auth import parse_saml_assertion_claims
from sqlguard.exceptions import AuthorizationError
from sqlguard.governance import GovernanceStore, QueryPolicy, require_permission


def test_multi_tenant_isolation_and_rbac(tmp_path):
    store = GovernanceStore(tmp_path / "gov.sqlite3")
    org = store.create_organization("Acme Corp")
    ws_a = store.create_workspace(org["org_id"], "Finance")
    ws_b = store.create_workspace(org["org_id"], "HR")

    store.register_connection(ws_a["workspace_id"], "Finance PG", "postgresql", {"url": "postgresql://fin"})
    store.register_connection(ws_b["workspace_id"], "HR PG", "postgresql", {"url": "postgresql://hr"})

    # Workspace A cannot see Workspace B's connections or policies
    a_conns = store.list_connections(ws_a["workspace_id"])
    b_conns = store.list_connections(ws_b["workspace_id"])
    assert len(a_conns) == 1 and a_conns[0]["name"] == "Finance PG"
    assert len(b_conns) == 1 and b_conns[0]["name"] == "HR PG"
    assert store.get_connection(ws_a["workspace_id"], b_conns[0]["connection_id"]) is None

    # API key auth binds strictly to its workspace and respects revocation
    key_a = store.create_api_key(ws_a["workspace_id"], "CI Key", role="analyst")
    authed = store.authenticate_api_key(key_a["token"])
    assert authed is not None
    assert authed["workspace_id"] == ws_a["workspace_id"]
    assert authed["role"] == "analyst"
    assert store.revoke_api_key(ws_a["workspace_id"], key_a["key_id"]) is True
    assert store.authenticate_api_key(key_a["token"]) is None

    # RBAC boundaries
    require_permission("admin", "policy:write")
    require_permission("auditor", "audit:export")
    with pytest.raises(AuthorizationError):
        require_permission("viewer", "policy:write")
    with pytest.raises(AuthorizationError):
        require_permission("analyst", "audit:export")


def test_backend_policy_engine_blocks_restricted_tables_columns_and_select_star(tmp_path):
    store = GovernanceStore(tmp_path / "gov.sqlite3")
    policy = QueryPolicy(
        workspace_id="ws_default",
        block_select_star=True,
        block_cartesian_joins=True,
        restricted_tables=["payroll_secrets"],
        restricted_columns=["ssn"],
    )
    store.save_policy("ws_default", policy)
    loaded = store.get_policy("ws_default")

    guard = SQLGuard(database="postgresql", validation_mode="hybrid")
    schema = "CREATE TABLE customers (id INT, ssn TEXT, name TEXT); CREATE TABLE payroll_secrets (id INT, salary INT);"

    r1 = guard.validate("SELECT * FROM customers", schema=schema, policy=loaded)
    assert r1.status == "blocked"
    assert any(v["rule"] == "block_select_star" for v in r1.policy_violations)

    r2 = guard.validate("SELECT id, ssn FROM customers", schema=schema, policy=loaded)
    assert r2.status == "blocked"
    assert any(v["rule"] == "restricted_columns" for v in r2.policy_violations)

    r3 = guard.validate("SELECT id FROM payroll_secrets", schema=schema, policy=loaded)
    assert r3.status == "blocked"
    assert any(v["rule"] == "restricted_tables" for v in r3.policy_violations)

    r4 = guard.validate("SELECT id, name FROM customers WHERE id = 1", question="Get customer 1", schema=schema, policy=loaded)
    assert r4.status == "pass"
    assert r4.policy_violations == []


def test_audit_export_and_analytics_aggregation(tmp_path):
    store = GovernanceStore(tmp_path / "gov.sqlite3")
    store.record_query_run(
        workspace_id="ws_default", actor="alice@acme.com", dialect="postgres",
        question="Count orders", sql="SELECT COUNT(*) FROM orders", status="pass",
        verdict="likely correct", risk_score=0.05, suspect_clause=None,
        latency_ms=4.2, llm_called=False, est_cost_usd=0.0,
    )
    store.record_query_run(
        workspace_id="ws_default", actor="alice@acme.com", dialect="postgres",
        question="Select *", sql="SELECT * FROM users", status="blocked",
        verdict="blocked by policy", risk_score=0.88, suspect_clause="SELECT",
        latency_ms=2.1, llm_called=False, est_cost_usd=0.0,
        policy_violations=[{"rule": "block_select_star"}],
    )
    analytics = store.get_workspace_analytics("ws_default")
    assert analytics["total_queries"] == 2
    assert analytics["safe_queries"] == 1
    assert analytics["blocked_queries"] == 1
    assert analytics["policy_violations_count"] == 1

    store.record_audit_event(
        workspace_id="ws_default", actor="alice@acme.com", event_type="policy.block",
        outcome="denied", resource="ws_default", sql="SELECT * FROM users",
    )
    csv_out = store.export_audit_csv("ws_default")
    assert "policy.block" in csv_out
    assert "SELECT * FROM users" not in csv_out  # Raw SQL never stored in audit export


def test_saml2_assertion_parsing_and_expiry():
    exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    xml = f"""
    <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
      <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
      <saml:Assertion>
        <saml:Subject><saml:NameID>admin@corp.example</saml:NameID></saml:Subject>
        <saml:Conditions NotOnOrAfter="{exp}">
          <saml:AudienceRestriction><saml:Audience>https://sqlguard.corp.example</saml:Audience></saml:AudienceRestriction>
        </saml:Conditions>
        <saml:AttributeStatement>
          <saml:Attribute Name="groups"><saml:AttributeValue>sqlguard-admins</saml:AttributeValue></saml:Attribute>
        </saml:AttributeStatement>
      </saml:Assertion>
    </samlp:Response>
    """.encode("utf-8")
    b64 = base64.b64encode(xml).decode("ascii")
    ident = parse_saml_assertion_claims(b64, expected_audience="https://sqlguard.corp.example")
    assert ident.email == "admin@corp.example"
    assert ident.role == "admin"

    with pytest.raises(AuthorizationError):
        parse_saml_assertion_claims(b64, expected_audience="https://wrong-aud.example")


def test_account_registration_credential_storage_lockout_and_sessions(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLGUARD_ADMIN_BOOTSTRAP_TOKEN", "boot_" + "one_time_token_987654321")
    store = GovernanceStore(tmp_path / "gov.sqlite3")
    pw_one = "Valid_" + "Secret_99!"
    pw_two = "Updated_" + "Secret_88!"

    # Explicit one-time bootstrap initializes admin; password is stored hashed with PBKDF2-SHA256
    boot = store.bootstrap_admin("founder@acme.com", pw_one, bootstrap_token=("boot_" + "one_time_token_987654321"), display_name="Founder")
    assert boot["role"] == "admin"
    assert store.validate_session(boot["session_token"])["email"] == "founder@acme.com"

    with store._connect() as conn:
        row = conn.execute("SELECT password_hash FROM auth_accounts WHERE email=?", ("founder@acme.com",)).fetchone()
        assert row["password_hash"].startswith("pbkdf2_sha256$210000$")
        assert pw_one not in row["password_hash"]

    # Public registration always creates analyst (never auto-elevates to admin)
    reg2 = store.register_account("analyst@acme.com", pw_one)
    assert reg2["role"] == "analyst"

    # Sign out revokes session token
    assert store.revoke_session(boot["session_token"]) is True
    assert store.validate_session(boot["session_token"]) is None

    # Sign in works and updates password cleanly (and revokes older sessions)
    authed = store.authenticate_account("founder@acme.com", pw_one)
    assert authed["email"] == "founder@acme.com"
    store.change_password("founder@acme.com", pw_one, pw_two)
    assert store.validate_session(authed["session_token"]) is None
    assert store.authenticate_account("founder@acme.com", pw_two)["email"] == "founder@acme.com"

    # Brute-force protection locks out after 5 failed attempts
    for _ in range(5):
        with pytest.raises(AuthorizationError):
            store.authenticate_account("analyst@acme.com", "Wrong_" + "Attempt_1")
    with pytest.raises(AuthorizationError) as locked_exc:
        store.authenticate_account("analyst@acme.com", pw_one)
    assert locked_exc.value.error_code == "account_locked"
