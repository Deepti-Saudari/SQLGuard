from __future__ import annotations

import io
import json
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from sqlguard.api import app
from sqlguard.demo import create_demo_database


@pytest.fixture(scope="module")
def demo_bytes(tmp_path_factory):
    path = create_demo_database(tmp_path_factory.mktemp("api_db") / "demo.sqlite3")
    return path.read_bytes()


def test_health_and_openapi():
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    schema = app.openapi()
    assert "/check" in schema["paths"]
    assert "/suggest" in schema["paths"]


def test_check_endpoint_and_auth(demo_bytes, monkeypatch):
    client = TestClient(app)
    monkeypatch.delenv("SQLGUARD_API_TOKEN", raising=False)
    monkeypatch.delenv("SQLGUARD_API_USER_TOKENS", raising=False)
    monkeypatch.delenv("SQLGUARD_USER_DATABASE_URLS", raising=False)
    monkeypatch.delenv("SQLGUARD_GROUP_DATABASE_URLS", raising=False)
    monkeypatch.delenv("SQLGUARD_REQUIRE_USER_DATABASE_URLS", raising=False)
    monkeypatch.delenv("SQLGUARD_REQUIRE_SCIM_PROVISIONING", raising=False)

    resp = client.post(
        "/check",
        data={
            "question": "How many customers from India placed an order in 2025?",
            "sql": "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
        },
        files={"database": ("demo.sqlite3", demo_bytes, "application/octet-stream")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "likely wrong"
    assert body["preview"]["rows"] == [[7]]
    assert body["parsed_parts"]["join_count"] == 1

    # Invalid file header rejected
    bad_file = client.post(
        "/check",
        data={"question": "Test?", "sql": "SELECT 1"},
        files={"database": ("bad.db", b"not-sqlite", "application/octet-stream")},
    )
    assert bad_file.status_code == 415

    # Token enforcement when configured
    monkeypatch.setenv("SQLGUARD_API_TOKEN", "secret-test-token")
    unauth = client.post(
        "/check",
        data={"question": "Test?", "sql": "SELECT 1"},
        files={"database": ("demo.sqlite3", demo_bytes, "application/octet-stream")},
    )
    assert unauth.status_code == 401
    auth_ok = client.post(
        "/check",
        headers={"Authorization": "Bearer secret-test-token"},
        data={"question": "Test?", "sql": "SELECT 1"},
        files={"database": ("demo.sqlite3", demo_bytes, "application/octet-stream")},
    )
    assert auth_ok.status_code == 200


class _FakeHTTPResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def test_suggest_endpoint_returns_side_by_side_previews(demo_bytes, monkeypatch):
    client = TestClient(app)
    monkeypatch.delenv("SQLGUARD_API_TOKEN", raising=False)
    monkeypatch.delenv("SQLGUARD_API_USER_TOKENS", raising=False)
    monkeypatch.delenv("SQLGUARD_USER_DATABASE_URLS", raising=False)
    monkeypatch.delenv("SQLGUARD_GROUP_DATABASE_URLS", raising=False)
    monkeypatch.delenv("SQLGUARD_REQUIRE_USER_DATABASE_URLS", raising=False)
    monkeypatch.delenv("SQLGUARD_REQUIRE_SCIM_PROVISIONING", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")

    fake_fix = json.dumps({
        "choices": [{
            "message": {
                "content": json.dumps({
                    "is_correct": False,
                    "sql": "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
                    "explanation": "Added 2025 date filter and distinct customer count.",
                })
            }
        }]
    }).encode()
    with patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(fake_fix)):
        resp = client.post(
            "/suggest",
            data={
                "question": "How many customers from India placed an order in 2025?",
                "sql": "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
            },
            files={"database": ("demo.sqlite3", demo_bytes, "application/octet-stream")},
        )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["original"]["preview"]["rows"] == [[7]]
    assert payload["candidate"]["preview"]["rows"] == [[3]]
