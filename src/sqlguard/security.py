"""Static AST security analysis, complexity caps, and rate limiting."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from .config import SecurityLimits
from .exceptions import RateLimitError, SQLComplexityError, SQLSecurityError
from .parser import ParsedSQL, exp


FORBIDDEN_NODE_TYPES = (
    (exp.Insert, "INSERT"),
    (exp.Update, "UPDATE"),
    (exp.Delete, "DELETE"),
    (exp.Drop, "DROP"),
    (exp.Create, "CREATE"),
    (exp.Alter, "ALTER"),
    (exp.Merge, "MERGE"),
    (exp.Command, "COMMAND"),
    (exp.Pragma, "PRAGMA"),
    (exp.Attach, "ATTACH"),
    (exp.Detach, "DETACH"),
    (exp.Copy, "COPY"),
    (exp.Grant, "GRANT"),
    (exp.Revoke, "REVOKE"),
    (exp.Set, "SET"),
    (exp.Transaction, "TRANSACTION"),
    (exp.Commit, "COMMIT"),
    (exp.Rollback, "ROLLBACK"),
) if exp is not None else ()

DANGEROUS_FUNCTIONS = {
    "pg_sleep",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_stat_file",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "lo_import",
    "lo_export",
    "dblink",
    "dblink_exec",
    "load_extension",
    "randomblob",
    "zeroblob",
    "xp_cmdshell",
    "utl_http",
    "utl_file",
    "dbms_pipe",
    "system",
    "sleep",
    "benchmark",
}

SENSITIVE_SYSTEM_TABLES = {
    "pg_shadow",
    "pg_authid",
    "pg_roles",
    "pg_user",
    "sqlite_master",
    "sqlite_schema",
    "sqlite_temp_master",
}


@dataclass
class SecurityFinding:
    code: str
    severity: str
    message: str


def extract_bearer_token(authorization: str | None) -> str:
    """Case-insensitively parse an HTTP Bearer authorization header."""
    if not authorization:
        return ""
    parts = authorization.strip().split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


def inspect_ast_security(
    parsed: ParsedSQL,
    *,
    limits: SecurityLimits | None = None,
    block_system_tables: bool = True,
    raise_on_violation: bool = True,
) -> list[SecurityFinding]:
    """Walk the entire AST recursively to catch embedded DML/DDL, dangerous functions, and complexity bombs."""
    limits = limits or SecurityLimits()
    findings: list[SecurityFinding] = []
    tree = parsed.tree

    if len(parsed.raw_sql) > limits.max_query_length:
        findings.append(SecurityFinding("query_size_exceeded", "high", "SQL query exceeds maximum allowed character length."))

    # 1. Recursive check for embedded mutating/DDL/command statements (e.g., mutating CTEs)
    for node_type, label in FORBIDDEN_NODE_TYPES:
        if tree.find(node_type) is not None:
            findings.append(SecurityFinding(
                "forbidden_sql_operation",
                "critical",
                f"Forbidden {label} operation detected in SQL AST (including CTEs/subqueries).",
            ))

    # 2. Dangerous built-in / filesystem / sleep / extension functions
    if exp is not None:
        for fn in tree.find_all(exp.Func):
            fname = (fn.sql_name() or fn.name or "").strip().lower()
            if fname in DANGEROUS_FUNCTIONS:
                findings.append(SecurityFinding(
                    "dangerous_function",
                    "critical",
                    f"Potentially unsafe database function '{fname}' is blocked by security policy.",
                ))
        for anon in tree.find_all(exp.Anonymous):
            aname = str(anon.this or "").strip().lower()
            if aname in DANGEROUS_FUNCTIONS:
                findings.append(SecurityFinding(
                    "dangerous_function",
                    "critical",
                    f"Potentially unsafe database function '{aname}' is blocked by security policy.",
                ))

    # 3. System catalog / credential tables
    if block_system_tables:
        for tbl in parsed.tables:
            if tbl in SENSITIVE_SYSTEM_TABLES:
                findings.append(SecurityFinding(
                    "system_table_access",
                    "high",
                    f"Direct query access to system catalog table '{tbl}' is restricted.",
                ))

    # 4. Complexity limits (prevent AST / join / subquery DoS)
    if parsed.ast_depth > limits.max_ast_depth:
        findings.append(SecurityFinding(
            "ast_depth_exceeded",
            "high",
            f"Query AST nesting depth ({parsed.ast_depth}) exceeds maximum limit ({limits.max_ast_depth}).",
        ))
    if parsed.join_count > limits.max_joins:
        findings.append(SecurityFinding(
            "join_limit_exceeded",
            "high",
            f"Query uses {parsed.join_count} joins, exceeding maximum limit ({limits.max_joins}).",
        ))
    if parsed.subquery_count > limits.max_subqueries:
        findings.append(SecurityFinding(
            "subquery_limit_exceeded",
            "high",
            f"Query uses {parsed.subquery_count} subqueries, exceeding maximum limit ({limits.max_subqueries}).",
        ))
    if parsed.cte_count > limits.max_ctes:
        findings.append(SecurityFinding(
            "cte_limit_exceeded",
            "high",
            f"Query uses {parsed.cte_count} CTEs, exceeding maximum limit ({limits.max_ctes}).",
        ))
    if parsed.select_count > limits.max_select_expressions:
        findings.append(SecurityFinding(
            "projection_limit_exceeded",
            "medium",
            f"Query selects {parsed.select_count} expressions, exceeding maximum ({limits.max_select_expressions}).",
        ))

    if raise_on_violation and findings:
        first = findings[0]
        if first.code in {"ast_depth_exceeded", "join_limit_exceeded", "subquery_limit_exceeded", "cte_limit_exceeded", "projection_limit_exceeded", "query_size_exceeded"}:
            raise SQLComplexityError(first.message, code=first.code)
        raise SQLSecurityError(first.message, code=first.code)
    return findings


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter and auth brute-force protector."""

    def __init__(
        self,
        max_requests: int = 120,
        window_seconds: int = 60,
        auth_failure_limit: int = 10,
        auth_lockout_seconds: int = 300,
    ):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.auth_failure_limit = auth_failure_limit
        self.auth_lockout_seconds = auth_lockout_seconds
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._locked_until: dict[str, float] = {}

    def check_rate_limit(self, key: str) -> None:
        if self.max_requests <= 0:
            return
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                raise RateLimitError(
                    f"Rate limit exceeded ({self.max_requests} requests per {self.window_seconds}s)."
                )
            dq.append(now)

    def check_not_locked_out(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(key)
            if until and until > now:
                raise RateLimitError("Too many failed authentication attempts; temporarily locked out.", code="auth_lockout")
            if until and until <= now:
                self._locked_until.pop(key, None)

    def record_auth_failure(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.auth_lockout_seconds
        with self._lock:
            dq = self._failures[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self.auth_failure_limit:
                self._locked_until[key] = now + self.auth_lockout_seconds
                dq.clear()

    def clear_auth_failures(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)
