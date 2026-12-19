from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sqlguard import SQLGuard
from sqlguard.api import app
from sqlguard.exceptions import PolicyViolationError
from sqlguard.governance import QueryPolicy
from sqlguard.integrations import (
    AgentSQLGuardMiddleware,
    FastAPISQLGuardDependency,
    LangChainSQLGuardMiddleware,
    LlamaIndexSQLGuardHook,
    langgraph_sql_guard_node,
)


def test_v1_api_lifecycle_tenancy_and_observability(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLGUARD_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("SQLGUARD_API_TOKEN", raising=False)
    monkeypatch.delenv("SQLGUARD_API_REQUIRE_AUTH", raising=False)
    client = TestClient(app)

    assert client.get("/ready").status_code == 200
    assert "sqlguard_http_requests_total" in client.get("/metrics").text
    assert client.get("/api/v1/health").json()["api_version"] == "v1"

    # Register schema & update workspace policy
    assert client.post(
        "/api/v1/schemas",
        json={"name": "sales_db", "dialect": "postgres", "ddl": "CREATE TABLE customers (id INT, ssn TEXT, country TEXT);"},
    ).status_code == 201
    assert client.put(
        "/api/v1/policies",
        json={"block_select_star": True, "restricted_columns": ["ssn"]},
    ).status_code == 200

    # Create analyst API key and validate queries
    key_resp = client.post("/api/v1/api-keys", json={"name": "sdk-client", "role": "analyst"})
    assert key_resp.status_code == 201
    token = key_resp.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Analyst cannot create API keys or export audit logs (RBAC enforcement)
    assert client.post("/api/v1/api-keys", headers=headers, json={"name": "x", "role": "admin"}).status_code == 403
    assert client.get("/api/v1/audit/export", headers=headers).status_code == 403

    # Blocked by policy (SELECT * and restricted ssn)
    blocked = client.post(
        "/api/v1/validate",
        headers=headers,
        json={"sql": "SELECT * FROM customers", "question": "List all customers", "schema_name": "sales_db", "dialect": "postgres"},
    )
    assert blocked.status_code == 200
    assert blocked.json()["status"] == "blocked"

    # Valid query passes
    ok = client.post(
        "/api/v1/validate",
        headers=headers,
        json={"sql": "SELECT id, country FROM customers WHERE country = 'India'", "question": "Customers from India", "schema_name": "sales_db", "dialect": "postgres"},
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "pass"

    # Cross-workspace header denied for workspace-scoped API key
    cross = client.post(
        "/api/v1/validate",
        headers={**headers, "X-Workspace-ID": "ws_other"},
        json={"sql": "SELECT 1", "question": "test"},
    )
    assert cross.status_code == 403

    # Analytics & Audit export (admin)
    analytics = client.get("/api/v1/analytics").json()
    assert analytics["total_queries"] >= 2
    assert analytics["blocked_queries"] >= 1
    export = client.get("/api/v1/audit/export")
    assert export.status_code == 200
    assert "api.v1.validate" in export.text


def test_agent_integrations_langchain_langgraph_llamaindex_fastapi():
    schema = "CREATE TABLE customers (id INT, country TEXT, ssn TEXT);"
    policy = QueryPolicy(block_select_star=True, restricted_columns=["ssn"])
    guard = SQLGuard(database="postgresql", validation_mode="hybrid")

    lc = LangChainSQLGuardMiddleware(guard, schema=schema, dialect="postgres", policy=policy)
    good = lc.invoke({"question": "Customers in India", "query": "SELECT id, country FROM customers WHERE country = 'India'"})
    assert good["sqlguard_status"] == "pass"

    with pytest.raises(PolicyViolationError):
        lc.invoke({"question": "All SSNs", "query": "SELECT id, ssn FROM customers"})

    lg_node = langgraph_sql_guard_node(lc)
    blocked_state = lg_node({"question": "Dump table", "sql": "SELECT * FROM customers"})
    assert blocked_state["sqlguard_blocked"] is True

    li_hook = LlamaIndexSQLGuardHook(guard, schema=schema, dialect="postgres", policy=policy)
    rep = li_hook.validate_query_bundle("Customers in India", "SELECT id FROM customers WHERE country = 'India'")
    assert rep.status == "pass"

    dep = FastAPISQLGuardDependency(lc)
    assert dep("Customers in India", "SELECT id FROM customers WHERE country = 'India'").status == "pass"

    wrapped = lc.wrap_executor(lambda s: [{"id": 1}])
    out = wrapped("Customers in India", "SELECT id FROM customers WHERE country = 'India'")
    assert out["result"] == [{"id": 1}]
