from __future__ import annotations

import pytest

from sqlguard import SQLGuard, analyze
from sqlguard.config import SecurityLimits
from sqlguard.demo import create_demo_database
from sqlguard.exceptions import RateLimitError, SQLComplexityError, SQLParseError, SQLSecurityError
from sqlguard.logging_utils import redact_secrets
from sqlguard.security import SlidingWindowRateLimiter, extract_bearer_token


@pytest.fixture(scope="module")
def demo_db(tmp_path_factory):
    return create_demo_database(tmp_path_factory.mktemp("sec_db") / "demo.sqlite3")


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "WITH d AS (DELETE FROM customers RETURNING *) SELECT * FROM d",
        "WITH u AS (UPDATE customers SET country='XX' RETURNING *) SELECT * FROM u",
        "WITH i AS (INSERT INTO customers(id, name) VALUES (99, 'x') RETURNING *) SELECT * FROM i",
        "SELECT * FROM customers; DROP TABLE orders;",
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
        "PRAGMA table_info(customers)",
    ],
)
def test_blocks_mutating_ctes_and_commands(demo_db, malicious_sql):
    with pytest.raises((SQLSecurityError, SQLParseError)):
        analyze("Read data", malicious_sql, demo_db)


@pytest.mark.parametrize(
    "dangerous_sql",
    [
        "SELECT pg_sleep(10)",
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT load_extension('/tmp/evil.so')",
        "SELECT randomblob(100000000)",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM pg_shadow",
    ],
)
def test_blocks_dangerous_functions_and_system_tables(demo_db, dangerous_sql):
    with pytest.raises(SQLSecurityError):
        analyze("Read data", dangerous_sql, demo_db)


def test_enforces_complexity_limits(demo_db):
    tight = SecurityLimits(max_joins=1, max_subqueries=1, max_ast_depth=12)
    many_joins = (
        "SELECT c.id FROM customers c "
        "JOIN orders o ON c.id = o.customer_id "
        "JOIN order_items oi ON o.id = oi.order_id"
    )
    with pytest.raises(SQLComplexityError):
        analyze("Join many tables", many_joins, demo_db, limits=tight)

    deep_sql = "SELECT " + ("(" * 15) + "1" + (")" * 15)
    with pytest.raises(SQLComplexityError):
        analyze("Deep query", deep_sql, demo_db, limits=tight)


def test_schema_validation_unknown_and_ambiguous_columns(demo_db):
    unknown_tbl = analyze("Get widgets", "SELECT * FROM widgets", demo_db)
    assert any(f.code == "unknown_table" for f in unknown_tbl.findings)

    unknown_col = analyze("Get bogus", "SELECT c.nonexistent FROM customers c", demo_db)
    assert any(f.code == "unknown_column" for f in unknown_col.findings)

    ambiguous = analyze(
        "Join id",
        "SELECT id FROM customers c JOIN orders o ON c.id = o.customer_id",
        demo_db,
    )
    assert any(f.code == "ambiguous_column" for f in ambiguous.findings)

    cartesian = analyze(
        "Cross join",
        "SELECT c.name, o.id FROM customers c CROSS JOIN orders o",
        demo_db,
    )
    assert any(f.code == "cartesian_join" for f in cartesian.findings)

    clean = analyze(
        "List customer orders",
        "SELECT c.id, o.amount FROM customers c JOIN orders o ON c.id = o.customer_id",
        demo_db,
    )
    assert not any(f.code in {"unknown_table", "unknown_column", "ambiguous_column", "cartesian_join"} for f in clean.findings)


def test_rate_limiter_and_auth_lockout():
    limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60, auth_failure_limit=2, auth_lockout_seconds=60)
    limiter.check_rate_limit("client-a")
    limiter.check_rate_limit("client-a")
    limiter.check_rate_limit("client-a")
    with pytest.raises(RateLimitError):
        limiter.check_rate_limit("client-a")

    limiter.record_auth_failure("10.0.0.1")
    limiter.check_not_locked_out("10.0.0.1")
    limiter.record_auth_failure("10.0.0.1")
    with pytest.raises(RateLimitError):
        limiter.check_not_locked_out("10.0.0.1")
    limiter.clear_auth_failures("10.0.0.1")
    limiter.check_not_locked_out("10.0.0.1")


def test_bearer_extraction_and_secret_redaction():
    assert extract_bearer_token("Bearer abc123") == "abc123"
    assert extract_bearer_token("bearer abc123") == "abc123"
    assert extract_bearer_token("Basic xyz") == ""

    dummy_pw = "placeholder_" + "pw"
    dummy_key = "placeholder_" + "tok"
    masked = redact_secrets(f"Connecting postgresql+psycopg://admin:{dummy_pw}@db.internal:5432/prod api_key={dummy_key}")
    assert dummy_pw not in masked
    assert dummy_key not in masked
    assert "***REDACTED***" in masked


def test_sdk_validate_schema_only_mode():
    guard = SQLGuard(database="postgresql", validation_mode="hybrid")
    res = guard.validate(
        "SELECT c.id, o.amount FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
        question="Show orders from India",
        schema="CREATE TABLE customers (id INT, country TEXT); CREATE TABLE orders (id INT, customer_id INT, amount NUMERIC);",
    )
    assert res.dialect == "postgres"
    assert res.status in {"pass", "flagged"}
