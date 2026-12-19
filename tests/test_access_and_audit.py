from __future__ import annotations

import pytest

from sqlguard.access import api_identity_for_token, database_url_for_identity, user_database_url_map
from sqlguard.audit import AuditUnavailable, record_event
from sqlguard.scim import SCIMError, _parse_filter, _user_fields


def test_access_mapping_and_conflict_fail_closed(monkeypatch):
    with pytest.raises(ValueError):
        user_database_url_map('{"bad-email": "postgresql://u:p@h/db"}')
    with pytest.raises(ValueError):
        user_database_url_map('{"a@b.com": "sqlite:///local.db"}')

    user_map = '{"alice@acme.com": "postgresql+psycopg://u_alice:p@db.internal:5432/analytics"}'
    assert database_url_for_identity("alice@acme.com", None, raw_user_urls=user_map).endswith("/analytics")
    with pytest.raises(PermissionError):
        database_url_for_identity("bob@acme.com", None, raw_user_urls=user_map)

    group_map = '{"sales": "postgresql+psycopg://u_sales:p@db.internal:5432/sales", "hr": "postgresql+psycopg://u_hr:p@db.internal:5432/hr"}'
    with pytest.raises(PermissionError):
        database_url_for_identity("alice@acme.com", None, groups=["sales", "hr"], raw_group_urls=group_map)

    token_map = '{"alice@acme.com": "a_very_long_random_bearer_token_over_32_chars"}'
    assert api_identity_for_token("bearer a_very_long_random_bearer_token_over_32_chars", token_map) == "alice@acme.com"
    assert api_identity_for_token("Bearer wrong", token_map) == ""


def test_audit_required_fail_closed(monkeypatch):
    monkeypatch.delenv("SQLGUARD_AUDIT_DATABASE_URL", raising=False)
    monkeypatch.setenv("SQLGUARD_AUDIT_REQUIRED", "true")
    with pytest.raises(AuditUnavailable):
        record_event("ui.sql_review", "success", actor="alice@acme.com", sql="SELECT 1")

    monkeypatch.setenv("SQLGUARD_AUDIT_REQUIRED", "false")
    assert record_event("ui.sql_review", "success", actor="alice@acme.com", sql="SELECT 1") is False


def test_scim_filter_validation_and_user_fields():
    assert _parse_filter('userName eq "alice@acme.com"', {"username"}) == ("username", "alice@acme.com")
    with pytest.raises(SCIMError):
        _parse_filter("userName co 'drop table'", {"username"})
    with pytest.raises(SCIMError):
        _user_fields({"userName": "not-an-email"})
    assert _user_fields({"userName": "Alice@Acme.com", "active": True})[0] == "alice@acme.com"
