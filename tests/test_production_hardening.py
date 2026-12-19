from __future__ import annotations

import concurrent.futures
import json
import sqlite3
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from sqlguard import SQLGuard
from sqlguard.api import app
from sqlguard.cli import main as cli_main
from sqlguard.config import ConfigurationError, validate_production_config
from sqlguard.exceptions import AuthorizationError, LLMProviderError
from sqlguard.governance import GovernanceStore, QueryPolicy
from sqlguard.llm import call_provider_json


def test_public_registration_never_grants_admin_and_bootstrap_is_one_time_concurrent_safe(tmp_path, monkeypatch):
    boot_tok = "OneTime_Boot_" + "Token_99887766"
    monkeypatch.setenv("SQLGUARD_ADMIN_BOOTSTRAP_TOKEN", boot_tok)
    store = GovernanceStore(tmp_path / "gov.sqlite3")

    # Even the very first public registration must receive 'analyst', never 'admin'
    first_public = store.register_account("first.user@company.com", "Strong_Pass_" + "101!")
    assert first_public["role"] == "analyst"

    # Wrong bootstrap token is denied
    with pytest.raises(AuthorizationError):
        store.bootstrap_admin("attacker@company.com", "Strong_Pass_" + "202!", bootstrap_token="wrong_tok")

    # Concurrent bootstrap attempts: exactly one succeeds
    pw = "Admin_Pass_" + "9900!"
    def _attempt(idx: int):
        return store.bootstrap_admin(f"admin{idx}@company.com", pw, bootstrap_token=boot_tok)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(_attempt, i) for i in range(4)]
        outcomes = []
        for f in futures:
            try:
                outcomes.append(("ok", f.result()["email"]))
            except AuthorizationError as exc:
                outcomes.append(("err", exc.error_code))

    ok_runs = [o for o in outcomes if o[0] == "ok"]
    assert len(ok_runs) == 1

    # Token cannot be reused after initialization
    with pytest.raises(AuthorizationError) as reused:
        store.bootstrap_admin("second.admin@company.com", pw, bootstrap_token=boot_tok)
    assert reused.value.error_code in {"bootstrap_already_completed", "admin_already_exists"}


def test_password_strength_deactivation_enumeration_and_single_use_reset(tmp_path, monkeypatch):
    boot_tok = "OneTime_Boot_" + "Token_11223344"
    monkeypatch.setenv("SQLGUARD_ADMIN_BOOTSTRAP_TOKEN", boot_tok)
    store = GovernanceStore(tmp_path / "gov.sqlite3")

    admin_sess = store.bootstrap_admin("boss@company.com", "Admin_Vault_" + "987!", bootstrap_token=boot_tok)
    user_pw = "Analyst_Pass_" + "456!"
    user_sess = store.register_account("dev@company.com", user_pw)

    # Weak passwords rejected
    with pytest.raises(ValueError):
        store.register_account("bad@company.com", "short")
    with pytest.raises(ValueError):
        store.register_account("dev2@company.com", "password123")
    with pytest.raises(ValueError):
        store.register_account("alice@company.com", "alicealice99")

    # Deactivating account revokes sessions immediately and prevents login with uniform error message
    store.set_account_status("ws_default", "dev@company.com", active=False, actor="boss@company.com")
    assert store.validate_session(user_sess["session_token"]) is None
    with pytest.raises(AuthorizationError) as inactive_exc:
        store.authenticate_account("dev@company.com", user_pw)
    with pytest.raises(AuthorizationError) as missing_exc:
        store.authenticate_account("nobody@company.com", user_pw)
    assert str(inactive_exc.value) == str(missing_exc.value)

    # Cannot deactivate the last active admin
    with pytest.raises(AuthorizationError) as last_adm:
        store.set_account_status("ws_default", "boss@company.com", active=False, actor="boss@company.com")
    assert last_adm.value.error_code == "last_admin_protected"

    # Reactivate user, issue single-use recovery token (stored only as hash), redeem & verify session revocation
    store.set_account_status("ws_default", "dev@company.com", active=True, actor="boss@company.com")
    active_sess = store.authenticate_account("dev@company.com", user_pw)
    rst = store.create_password_reset_token("dev@company.com", actor="boss@company.com")
    with store._connect() as conn:
        raw_hits = conn.execute("SELECT COUNT(*) FROM password_reset_tokens WHERE token_hash=?", (rst["reset_token"],)).fetchone()[0]
        assert raw_hits == 0

    new_pw = "Rotated_Secret_" + "789!"
    store.complete_password_reset(rst["reset_token"], new_pw)
    assert store.validate_session(active_sess["session_token"]) is None
    assert store.authenticate_account("dev@company.com", new_pw)["email"] == "dev@company.com"

    # Single-use reset token cannot be reused
    with pytest.raises(AuthorizationError):
        store.complete_password_reset(rst["reset_token"], "Another_Secret_" + "999!")
    assert store.validate_session(admin_sess["session_token"]) is not None


def test_workspace_isolation_rbac_and_wal_persistence(tmp_path):
    store = GovernanceStore(tmp_path / "gov.sqlite3")
    with store._connect() as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"
    assert store.get_schema_version() >= 2

    store.register_account("user1@acme.com", "UserOne_Pass_" + "11!")
    ws_other = store.create_workspace("org_default", "Restricted Finance")

    # Analyst has validate:run in ws_default, NOT policy:write or access to ws_other
    assert store.assert_workspace_permission("ws_default", "user1@acme.com", "validate:run") == "analyst"
    with pytest.raises(AuthorizationError):
        store.assert_workspace_permission("ws_default", "user1@acme.com", "policy:write")
    with pytest.raises(AuthorizationError):
        store.assert_workspace_permission(ws_other["workspace_id"], "user1@acme.com", "validate:run")


def test_api_hardening_headers_size_limits_lockout_and_key_expiry(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLGUARD_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SQLGUARD_API_REQUIRE_AUTH", "true")
    monkeypatch.setenv("SQLGUARD_API_TOKEN", "prod_" + ("a" * 34))
    monkeypatch.setenv("SQLGUARD_CORS_ORIGINS", "https://sqlguard.example.com")

    # Create a fresh FastAPI client
    client = TestClient(app)

    ready = client.get("/ready")
    assert ready.status_code == 200
    assert "governance_workspaces" not in ready.json()
    assert ready.headers["X-Content-Type-Options"] == "nosniff"
    assert ready.headers["X-Frame-Options"] == "DENY"

    # Unauthenticated request rejected
    unauth = client.post("/api/v1/validate", json={"sql": "SELECT 1"})
    assert unauth.status_code == 401

    # Expired API key rejected
    store = GovernanceStore(tmp_path / "sqlguard_governance.sqlite3")
    key = store.create_api_key("ws_default", "expiring", role="analyst", expires_days=1)
    with store._connect() as conn:
        conn.execute("UPDATE api_keys SET expires_at='2020-01-01T00:00:00+00:00' WHERE key_id=?", (key["key_id"],))
        conn.commit()
    assert client.post("/api/v1/validate", headers={"Authorization": f"Bearer {key['token']}"}, json={"sql": "SELECT 1"}).status_code == 401

    # Oversized JSON payload rejected with 413
    admin_hdr = {"Authorization": f"Bearer prod_{'a' * 34}"}
    huge_payload = {"sql": "SELECT 1", "question": "q" * (3 * 1024 * 1024)}
    assert client.post("/api/v1/validate", headers=admin_hdr, json=huge_payload).status_code == 413

    # Shared auth lockout triggers 429 after 5 failed tokens
    for _ in range(4):
        resp = client.post("/api/v1/validate", headers={"Authorization": "Bearer wrong_tok"}, json={"sql": "SELECT 1"})
        assert resp.status_code in {401, 429}
    locked = client.post("/api/v1/validate", headers={"Authorization": "Bearer wrong_tok"}, json={"sql": "SELECT 1"})
    assert locked.status_code == 429


def test_llm_gemini_header_and_policy_egress_enforcement(tmp_path):
    # Ensure Gemini uses header rather than query string and redacts HTTP errors
    captured_req = {}
    def _fake_urlopen(req, timeout=0):
        captured_req["url"] = req.full_url
        captured_req["headers"] = {k.lower(): v for k, v in req.header_items()}
        raise urllib.error.URLError("connection failed token=secret_leaked_val")

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        with pytest.raises(LLMProviderError) as exc_info:
            call_provider_json(
                provider="gemini",
                api_key="gem_secret_12345",
                model="gemini-2.0-flash",
                base_url="https://generativelanguage.googleapis.com/v1beta",
                instruction="check",
                context={"q": "x"},
            )
    assert "gem_secret_12345" not in captured_req["url"]
    assert captured_req["headers"].get("x-goog-api-key") == "gem_secret_12345"
    assert "secret_leaked_val" not in str(exc_info.value)

    # Workspace policy allow_external_llm=False blocks review_uncertain & auto_fix BEFORE calling LLM
    guard = SQLGuard(database="postgresql", api_key="dummy-key", validation_mode="llm")
    pol = QueryPolicy(allow_external_llm=False)
    with pytest.raises(LLMProviderError):
        guard.validate(
            "SELECT id FROM customers",
            schema="CREATE TABLE customers (id INT);",
            policy=pol,
            review_uncertain=True,
        )


def test_production_config_validation_and_cli_backup(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLGUARD_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SQLGUARD_ENV", "production")
    monkeypatch.setenv("SQLGUARD_API_REQUIRE_AUTH", "true")
    monkeypatch.setenv("SQLGUARD_API_TOKEN", "short")
    with pytest.raises(ConfigurationError):
        validate_production_config(service="api")

    monkeypatch.setenv("SQLGUARD_API_TOKEN", "strong_" + ("x" * 34))
    monkeypatch.setenv("SQLGUARD_ADMIN_BOOTSTRAP_TOKEN", "boot_" + ("y" * 28))
    assert validate_production_config(service="api") == []
    assert validate_production_config(service="ui", has_admin_account=False) == []

    # CLI bootstrap + backup verification
    pw = "Cli_Admin_" + "Pass_2026!"
    assert cli_main(["bootstrap-admin", "--email", "cliadmin@acme.com", "--password", pw]) == 0
    backup_file = tmp_path / "backups" / "gov_bak.sqlite3"
    assert cli_main(["backup-governance", "--out", str(backup_file)]) == 0
    assert backup_file.is_file()
    with sqlite3.connect(backup_file) as conn:
        role = conn.execute("SELECT role FROM auth_accounts WHERE email='cliadmin@acme.com'").fetchone()[0]
        assert role == "admin"


def test_ui_analyst_cannot_access_admin_controls(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLGUARD_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("SQLGUARD_ENV", raising=False)
    app_path = Path(__file__).resolve().parents[1] / "app.py"
    at = AppTest.from_file(app_path, default_timeout=20)
    at.run()

    pw = "Team_Member_" + "Vault_2026!"
    at.text_input(key="reg_name_input").set_value("Standard Analyst")
    at.text_input(key="reg_email_input").set_value("analyst@acme.com")
    at.text_input(key="reg_pw_input").set_value(pw)
    at.text_input(key="reg_pw2_input").set_value(pw)
    next(b for b in at.button if "Create Account" in b.label).click().run()
    assert not at.exception
    assert any("analyst@acme.com" in cap.value for cap in at.sidebar.caption)

    # Switch to Administration tab as non-admin analyst: no mutation buttons (e.g. Save Workspace Policy / Generate API Key) rendered
    next(r for r in at.radio if r.key == "workspace_section").set_value("05  Administration").run()
    assert not at.exception
    btn_labels = [b.label for b in at.button]
    assert "Save Workspace Policy" not in btn_labels
    assert "Generate API Key" not in btn_labels
