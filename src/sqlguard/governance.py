"""Multi-tenant enterprise governance store, RBAC, policy engine, auth lifecycle, and audit exporter."""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .exceptions import AuthorizationError, PolicyViolationError, RateLimitError
from .parser import ParsedSQL, exp


ROLES_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "validate:run", "policy:read", "policy:write", "connection:read", "connection:write",
        "apikey:manage", "user:manage", "workspace:manage", "audit:read", "audit:export", "analytics:read",
    },
    "analyst": {
        "validate:run", "policy:read", "connection:read", "analytics:read",
    },
    "auditor": {
        "policy:read", "audit:read", "audit:export", "analytics:read",
    },
    "viewer": {
        "policy:read", "analytics:read",
    },
}

_COMMON_WEAK_PASSWORDS = {
    "password", "password1", "password12", "password123", "12345678",
    "123456789", "1234567890", "qwerty123", "qwerty1234", "admin123",
    "admin1234", "admin12345", "letmein123", "welcome123", "sqlguard123",
}

# Precomputed synthetic hash for constant-time dummy verification on missing/inactive emails.
_DUMMY_PASSWORD_HASH = (
    "pbkdf2_sha256$210000$"
    + ("00" * 16)
    + "$"
    + hashlib.pbkdf2_hmac("sha256", b"sqlguard-dummy-secret", b"\x00" * 16, 210_000).hex()
)


def validate_password_strength(password: str, *, email: str = "") -> None:
    """Enforce password length, character diversity, and weak-password checks."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password is required.")
    if len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    if len(password.encode("utf-8")) > 128:
        raise ValueError("Password must be at most 128 bytes long.")
    if any(ord(ch) < 32 for ch in password):
        raise ValueError("Password cannot contain control characters.")
    low = password.strip().lower()
    if low in _COMMON_WEAK_PASSWORDS:
        raise ValueError("Please choose a less common password.")
    local_part = (email or "").strip().lower().split("@", 1)[0]
    if len(local_part) >= 4 and local_part in low:
        raise ValueError("Password must not contain your email username.")
    classes = sum([
        any(ch.islower() for ch in password),
        any(ch.isupper() for ch in password),
        any(ch.isdigit() for ch in password),
        any(not ch.isalnum() for ch in password),
    ])
    if classes < 2:
        raise ValueError("Password must include at least two character types (letters, numbers, or symbols).")


def sanitize_connection_config(db_type: str, config: dict[str, Any]) -> dict[str, Any]:
    """Strip inline credentials or secret keys before persisting DB connection metadata."""
    cleaned: dict[str, Any] = {}
    for k, v in (config or {}).items():
        key_low = str(k).strip().lower()
        if any(tok in key_low for tok in ("password", "secret", "token", "private_key", "credential")):
            continue
        if isinstance(v, str) and "://" in v and "@" in v:
            # Strip embedded user:pass@ from URL strings before storing metadata.
            cleaned[k] = re.sub(r"(://[^:/\s]+:)[^@\s]+(@)", r"\1***REDACTED***\2", v)
        else:
            cleaned[k] = v
    cleaned["db_type"] = db_type.strip().lower()
    return cleaned


def require_permission(role: str, permission: str) -> None:
    allowed = ROLES_PERMISSIONS.get(role.strip().lower(), set())
    if permission not in allowed:
        raise AuthorizationError(
            f"Role '{role}' does not have required permission '{permission}'.",
            code="insufficient_permissions",
            status_code=403,
        )


@dataclass
class QueryPolicy:
    policy_id: str = "default"
    workspace_id: str = "ws_default"
    name: str = "Default Enterprise Policy"
    block_destructive: bool = True
    block_select_star: bool = False
    block_cartesian_joins: bool = True
    restricted_tables: list[str] = field(default_factory=list)
    restricted_columns: list[str] = field(default_factory=list)
    max_joins: int = 8
    max_execution_seconds: float = 5.0
    max_ast_depth: int = 35
    require_llm_above_risk: float | None = None
    allow_external_llm: bool = True
    retention_days: int = 90

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PolicyViolation:
    rule: str
    severity: str
    action: str  # "block" or "flag"
    message: str


def evaluate_query_policy(parsed: ParsedSQL, report: Any, policy: QueryPolicy) -> list[PolicyViolation]:
    """Enforce backend governance policy rules against parsed AST and analysis report."""
    violations: list[PolicyViolation] = []
    if policy.block_select_star and parsed.select_star:
        violations.append(PolicyViolation(
            "block_select_star", "medium", "block",
            "Policy prohibits SELECT * queries; specify explicit columns.",
        ))
    if policy.block_cartesian_joins and parsed.cartesian_joins > 0:
        violations.append(PolicyViolation(
            "block_cartesian_joins", "high", "block",
            "Policy prohibits CROSS JOIN or joins without ON/USING conditions.",
        ))
    restricted_tbls = {t.strip().lower() for t in policy.restricted_tables if t.strip()}
    hit_tables = [t for t in parsed.tables if t in restricted_tbls]
    if hit_tables:
        violations.append(PolicyViolation(
            "restricted_tables", "critical", "block",
            f"Access to restricted table(s) denied by workspace policy: {', '.join(hit_tables)}.",
        ))
    restricted_cols = {c.strip().lower() for c in policy.restricted_columns if c.strip()}
    if restricted_cols and exp is not None:
        hit_cols = sorted({
            col.name.lower()
            for col in parsed.tree.find_all(exp.Column)
            if col.name and col.name.lower() in restricted_cols
        })
        if hit_cols:
            violations.append(PolicyViolation(
                "restricted_columns", "critical", "block",
                f"Access to restricted column(s) denied by workspace policy: {', '.join(hit_cols)}.",
            ))
    if parsed.join_count > policy.max_joins:
        violations.append(PolicyViolation(
            "max_joins", "high", "block",
            f"Query join count ({parsed.join_count}) exceeds policy limit ({policy.max_joins}).",
        ))
    if parsed.ast_depth > policy.max_ast_depth:
        violations.append(PolicyViolation(
            "max_ast_depth", "high", "block",
            f"Query AST depth ({parsed.ast_depth}) exceeds policy limit ({policy.max_ast_depth}).",
        ))
    if policy.require_llm_above_risk is not None and getattr(report, "risk_score", 0.0) >= policy.require_llm_above_risk:
        if not getattr(report, "llm_reviewed", False):
            violations.append(PolicyViolation(
                "require_llm_above_risk", "high", "flag",
                f"Risk score ({report.risk_score:.2f}) exceeds {policy.require_llm_above_risk:.2f}; secondary LLM verification is recommended.",
            ))
    return violations


class GovernanceStore:
    """Durable governance, RBAC, policy, auth lifecycle, shared rate-limit, and audit store backed by WAL SQLite."""

    SCHEMA_VERSION = 2

    def __init__(self, db_path: str | Path | None = None):
        default_dir = Path(os.getenv("SQLGUARD_DATA_DIR", ".sqlguard_runtime"))
        self.db_path = Path(db_path) if db_path else (default_dir / "sqlguard_governance.sqlite3")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    @contextmanager
    def _immediate_tx(self):
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS system_state (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS organizations (
                    org_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'enterprise',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS workspaces (
                    workspace_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
                    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
                    email TEXT NOT NULL,
                    role TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    UNIQUE (workspace_id, email)
                );
                CREATE TABLE IF NOT EXISTS db_connections (
                    connection_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    db_type TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    created_by TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS registered_schemas (
                    schema_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    dialect TEXT NOT NULL,
                    ddl TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (workspace_id, name)
                );
                CREATE TABLE IF NOT EXISTS policies (
                    workspace_id TEXT PRIMARY KEY REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
                    policy_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    expires_at TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS query_runs (
                    run_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
                    actor TEXT,
                    dialect TEXT NOT NULL,
                    question TEXT NOT NULL,
                    sql_sha256 TEXT NOT NULL,
                    sql_preview TEXT NOT NULL,
                    status TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    suspect_clause TEXT,
                    latency_ms REAL NOT NULL,
                    llm_called INTEGER NOT NULL DEFAULT 0,
                    est_cost_usd REAL NOT NULL DEFAULT 0.0,
                    policy_violations_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
                    actor TEXT,
                    event_type TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    resource TEXT,
                    sql_sha256 TEXT,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    occurred_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS auth_accounts (
                    account_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL DEFAULT '',
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'analyst',
                    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
                    active INTEGER NOT NULL DEFAULT 1,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT,
                    created_at TEXT NOT NULL,
                    last_login_at TEXT
                );
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    session_id TEXT PRIMARY KEY,
                    session_hash TEXT NOT NULL UNIQUE,
                    account_id TEXT NOT NULL REFERENCES auth_accounts(account_id) ON DELETE CASCADE,
                    email TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS password_reset_tokens (
                    token_id TEXT PRIMARY KEY,
                    token_hash TEXT NOT NULL UNIQUE,
                    account_id TEXT NOT NULL REFERENCES auth_accounts(account_id) ON DELETE CASCADE,
                    email TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rate_limit_events (
                    bucket_key TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    occurred_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rate_limit_events_lookup ON rate_limit_events(bucket_key, kind, occurred_at);
                CREATE TABLE IF NOT EXISTS rate_limit_locks (
                    bucket_key TEXT PRIMARY KEY,
                    locked_until REAL NOT NULL
                );
            """)
            # Safe additive column migration for existing api_keys tables.
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(api_keys)").fetchall()}
            if "expires_at" not in cols:
                conn.execute("ALTER TABLE api_keys ADD COLUMN expires_at TEXT")

            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (1, 'initial_governance_schema', ?)",
                (now,),
            )
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (2, 'hardened_auth_bootstrap_resets_rate_limit', ?)",
                (now,),
            )
            conn.execute(
                "INSERT OR IGNORE INTO organizations (org_id, name, plan, created_at) VALUES (?, ?, ?, ?)",
                ("org_default", "Default Organization", "enterprise", now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO workspaces (workspace_id, org_id, name, created_at) VALUES (?, ?, ?, ?)",
                ("ws_default", "org_default", "Production Analytics", now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO workspaces (workspace_id, org_id, name, created_at) VALUES (?, ?, ?, ?)",
                ("ws_demo", "org_default", "Demo Sandbox", now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO policies (workspace_id, policy_json, updated_at) VALUES (?, ?, ?)",
                ("ws_default", json.dumps(QueryPolicy(workspace_id="ws_default").to_dict()), now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO policies (workspace_id, policy_json, updated_at) VALUES (?, ?, ?)",
                ("ws_demo", json.dumps(QueryPolicy(workspace_id="ws_demo", name="Demo Sandbox Policy").to_dict()), now),
            )
            conn.commit()

    def get_schema_version(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations").fetchone()
            return int(row["v"])

    # --- Shared SQLite sliding-window rate limiter & auth lockout ---
    def check_shared_rate_limit(self, key: str, *, max_requests: int = 120, window_seconds: int = 60, kind: str = "http") -> None:
        if max_requests <= 0:
            return
        now = time.time()
        cutoff = now - max(1, window_seconds)
        with self._immediate_tx() as conn:
            conn.execute("DELETE FROM rate_limit_events WHERE bucket_key=? AND kind=? AND occurred_at<=?", (key, kind, cutoff))
            cnt = int(conn.execute("SELECT COUNT(*) FROM rate_limit_events WHERE bucket_key=? AND kind=?", (key, kind)).fetchone()[0])
            if cnt >= max_requests:
                raise RateLimitError(f"Rate limit exceeded ({max_requests} requests per {window_seconds}s).")
            conn.execute("INSERT INTO rate_limit_events (bucket_key, kind, occurred_at) VALUES (?, ?, ?)", (key, kind, now))

    def check_shared_auth_not_locked_out(self, key: str) -> None:
        now = time.time()
        with self._connect() as conn:
            row = conn.execute("SELECT locked_until FROM rate_limit_locks WHERE bucket_key=?", (key,)).fetchone()
            if row and float(row["locked_until"]) > now:
                raise RateLimitError("Too many failed authentication attempts; temporarily locked out.", code="auth_lockout")

    def record_shared_auth_failure(self, key: str, *, failure_limit: int = 5, lockout_seconds: int = 300) -> bool:
        now = time.time()
        cutoff = now - max(1, lockout_seconds)
        locked = False
        with self._immediate_tx() as conn:
            conn.execute("DELETE FROM rate_limit_events WHERE bucket_key=? AND kind='auth_fail' AND occurred_at<=?", (key, cutoff))
            conn.execute("INSERT INTO rate_limit_events (bucket_key, kind, occurred_at) VALUES (?, 'auth_fail', ?)", (key, now))
            cnt = int(conn.execute("SELECT COUNT(*) FROM rate_limit_events WHERE bucket_key=? AND kind='auth_fail'", (key,)).fetchone()[0])
            if cnt >= max(1, failure_limit):
                conn.execute(
                    "INSERT INTO rate_limit_locks (bucket_key, locked_until) VALUES (?, ?) ON CONFLICT (bucket_key) DO UPDATE SET locked_until=excluded.locked_until",
                    (key, now + lockout_seconds),
                )
                conn.execute("DELETE FROM rate_limit_events WHERE bucket_key=? AND kind='auth_fail'", (key,))
                locked = True
        return locked

    def clear_shared_auth_failures(self, key: str) -> None:
        with self._immediate_tx() as conn:
            conn.execute("DELETE FROM rate_limit_events WHERE bucket_key=? AND kind='auth_fail'", (key,))
            conn.execute("DELETE FROM rate_limit_locks WHERE bucket_key=?", (key,))

    # --- Organizations & Workspaces ---
    def create_organization(self, name: str, *, org_id: str | None = None, plan: str = "enterprise") -> dict[str, Any]:
        oid = org_id or f"org_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute("INSERT INTO organizations (org_id, name, plan, created_at) VALUES (?, ?, ?, ?)", (oid, name, plan, now))
            conn.commit()
        return {"org_id": oid, "name": name, "plan": plan, "created_at": now}

    def create_workspace(self, org_id: str, name: str, *, workspace_id: str | None = None) -> dict[str, Any]:
        wid = workspace_id or f"ws_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute("INSERT INTO workspaces (workspace_id, org_id, name, created_at) VALUES (?, ?, ?, ?)", (wid, org_id, name, now))
            conn.execute(
                "INSERT INTO policies (workspace_id, policy_json, updated_at) VALUES (?, ?, ?)",
                (wid, json.dumps(QueryPolicy(workspace_id=wid).to_dict()), now),
            )
            conn.commit()
        return {"workspace_id": wid, "org_id": org_id, "name": name, "created_at": now}

    def list_workspaces(self, *, include_demo: bool = True) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if include_demo:
                rows = conn.execute("SELECT workspace_id, org_id, name, created_at FROM workspaces ORDER BY created_at").fetchall()
            else:
                rows = conn.execute("SELECT workspace_id, org_id, name, created_at FROM workspaces WHERE workspace_id != 'ws_demo' ORDER BY created_at").fetchall()
            return [dict(r) for r in rows]

    def list_accessible_workspaces(self, email: str | None) -> list[dict[str, Any]]:
        norm = (email or "").strip().lower()
        if not norm:
            return []
        with self._connect() as conn:
            acct = conn.execute("SELECT role, workspace_id, active FROM auth_accounts WHERE email=?", (norm,)).fetchone()
            if acct and not acct["active"]:
                return []
            if acct and acct["role"] == "admin":
                rows = conn.execute("SELECT workspace_id, org_id, name, created_at FROM workspaces WHERE workspace_id != 'ws_demo' ORDER BY created_at").fetchall()
                return [dict(r) for r in rows]
            rows = conn.execute(
                """
                SELECT DISTINCT w.workspace_id, w.org_id, w.name, w.created_at
                FROM workspaces w
                LEFT JOIN users u ON u.workspace_id = w.workspace_id AND u.email = ? AND u.active = 1
                LEFT JOIN auth_accounts a ON a.workspace_id = w.workspace_id AND a.email = ? AND a.active = 1
                WHERE w.workspace_id != 'ws_demo' AND (u.user_id IS NOT NULL OR a.account_id IS NOT NULL)
                ORDER BY w.created_at
                """,
                (norm, norm),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- RBAC & User Management ---
    def upsert_user(self, workspace_id: str, email: str, role: str, *, org_id: str = "org_default", active: bool = True) -> dict[str, Any]:
        if role not in ROLES_PERMISSIONS:
            raise ValueError(f"Invalid role: {role}")
        uid = f"usr_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        norm_email = email.strip().lower()
        with self._immediate_tx() as conn:
            if not active:
                self._ensure_another_admin_remains(conn, norm_email)
            conn.execute(
                """
                INSERT INTO users (user_id, org_id, workspace_id, email, role, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (workspace_id, email) DO UPDATE SET role=excluded.role, active=excluded.active
                """,
                (uid, org_id, workspace_id, norm_email, role, int(active), now),
            )
            acct = conn.execute("SELECT account_id, workspace_id FROM auth_accounts WHERE email=?", (norm_email,)).fetchone()
            if acct and acct["workspace_id"] == workspace_id:
                conn.execute("UPDATE auth_accounts SET role=?, active=? WHERE account_id=?", (role, int(active), acct["account_id"]))
                conn.execute("UPDATE auth_sessions SET role=? WHERE account_id=? AND revoked=0", (role, acct["account_id"]))
                if not active:
                    conn.execute("UPDATE auth_sessions SET revoked=1 WHERE account_id=?", (acct["account_id"],))
            row = conn.execute("SELECT * FROM users WHERE workspace_id=? AND email=?", (workspace_id, norm_email)).fetchone()
            return dict(row)

    def _ensure_another_admin_remains(self, conn: sqlite3.Connection, target_email: str) -> None:
        target = conn.execute("SELECT account_id, role, active FROM auth_accounts WHERE email=?", (target_email,)).fetchone()
        if target and target["role"] == "admin" and target["active"]:
            other_admins = int(conn.execute(
                "SELECT COUNT(*) FROM auth_accounts WHERE role='admin' AND active=1 AND email != ?",
                (target_email,),
            ).fetchone()[0])
            if other_admins == 0:
                raise AuthorizationError(
                    "Cannot deactivate or demote the last active administrator account.",
                    code="last_admin_protected",
                    status_code=400,
                )

    def set_account_status(self, workspace_id: str, email: str, *, active: bool, actor: str) -> dict[str, Any]:
        norm_email = (email or "").strip().lower()
        with self._immediate_tx() as conn:
            acct = conn.execute("SELECT * FROM auth_accounts WHERE email=?", (norm_email,)).fetchone()
            if not acct:
                raise ValueError("Account not found.")
            if not active:
                self._ensure_another_admin_remains(conn, norm_email)
            conn.execute("UPDATE auth_accounts SET active=?, locked_until=NULL, failed_attempts=0 WHERE account_id=?", (int(active), acct["account_id"]))
            conn.execute("UPDATE users SET active=? WHERE workspace_id=? AND email=?", (int(active), workspace_id, norm_email))
            if not active:
                conn.execute("UPDATE auth_sessions SET revoked=1 WHERE account_id=?", (acct["account_id"],))
            updated = conn.execute("SELECT account_id, email, display_name, role, workspace_id, active FROM auth_accounts WHERE account_id=?", (acct["account_id"],)).fetchone()
        self.record_audit_event(
            workspace_id=workspace_id,
            actor=actor,
            event_type="account.status_change",
            outcome="success",
            resource=norm_email,
            details={"active": bool(active)},
        )
        return dict(updated)

    def set_account_role(self, workspace_id: str, email: str, *, role: str, actor: str) -> dict[str, Any]:
        if role not in ROLES_PERMISSIONS:
            raise ValueError(f"Invalid role: {role}")
        norm_email = (email or "").strip().lower()
        with self._immediate_tx() as conn:
            acct = conn.execute("SELECT * FROM auth_accounts WHERE email=?", (norm_email,)).fetchone()
            if not acct:
                raise ValueError("Account not found.")
            if role != "admin":
                self._ensure_another_admin_remains(conn, norm_email)
            conn.execute("UPDATE auth_accounts SET role=? WHERE account_id=?", (role, acct["account_id"]))
            conn.execute("UPDATE auth_sessions SET revoked=1 WHERE account_id=?", (acct["account_id"],))
            conn.execute(
                """
                INSERT INTO users (user_id, org_id, workspace_id, email, role, active, created_at)
                VALUES (?, 'org_default', ?, ?, ?, ?, ?)
                ON CONFLICT (workspace_id, email) DO UPDATE SET role=excluded.role
                """,
                (f"usr_{uuid.uuid4().hex[:12]}", workspace_id, norm_email, role, acct["active"], datetime.now(timezone.utc).isoformat()),
            )
            updated = conn.execute("SELECT account_id, email, display_name, role, workspace_id, active FROM auth_accounts WHERE account_id=?", (acct["account_id"],)).fetchone()
        self.record_audit_event(
            workspace_id=workspace_id,
            actor=actor,
            event_type="account.role_change",
            outcome="success",
            resource=norm_email,
            details={"role": role},
        )
        return dict(updated)

    def revoke_account_sessions(self, workspace_id: str, email: str, *, actor: str) -> int:
        norm_email = (email or "").strip().lower()
        with self._immediate_tx() as conn:
            cur = conn.execute("UPDATE auth_sessions SET revoked=1 WHERE email=? AND revoked=0", (norm_email,))
            count = int(cur.rowcount)
        self.record_audit_event(
            workspace_id=workspace_id,
            actor=actor,
            event_type="auth.sessions_revoked",
            outcome="success",
            resource=norm_email,
            details={"revoked_count": count},
        )
        return count

    def list_accounts(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT account_id, email, display_name, role, workspace_id, active, created_at, last_login_at FROM auth_accounts ORDER BY created_at"
            ).fetchall()
            return [dict(r) for r in rows]

    def list_users(self, workspace_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM users WHERE workspace_id=? ORDER BY email", (workspace_id,)).fetchall()
            return [dict(r) for r in rows]

    def get_user_role(self, workspace_id: str, email: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT role, active FROM users WHERE workspace_id=? AND email=?",
                (workspace_id, email.strip().lower()),
            ).fetchone()
            if not row or not row["active"]:
                return None
            return str(row["role"])

    def get_effective_role(self, workspace_id: str, email: str | None) -> str | None:
        if not email or not email.strip():
            return None
        norm = email.strip().lower()
        with self._connect() as conn:
            acct = conn.execute("SELECT role, workspace_id, active FROM auth_accounts WHERE email=?", (norm,)).fetchone()
            if acct and not acct["active"]:
                return None
            u = conn.execute("SELECT role, active FROM users WHERE workspace_id=? AND email=?", (workspace_id, norm)).fetchone()
            if u is not None:
                return str(u["role"]) if u["active"] else None
            if acct and (acct["workspace_id"] == workspace_id or acct["role"] == "admin"):
                return str(acct["role"])
            return None

    def assert_workspace_permission(self, workspace_id: str, email: str | None, permission: str) -> str:
        role = self.get_effective_role(workspace_id, email)
        if not role:
            self.record_audit_event(
                workspace_id=workspace_id,
                actor=email,
                event_type="authz.denied",
                outcome="denied",
                resource=workspace_id,
                details={"permission": permission, "reason": "no_workspace_membership"},
            )
            raise AuthorizationError(
                "Access denied: your account does not have permission to access this workspace.",
                code="workspace_access_denied",
                status_code=403,
            )
        try:
            require_permission(role, permission)
        except AuthorizationError:
            self.record_audit_event(
                workspace_id=workspace_id,
                actor=email,
                event_type="authz.denied",
                outcome="denied",
                resource=workspace_id,
                details={"permission": permission, "role": role},
            )
            raise
        return role

    # --- API Keys ---
    def create_api_key(self, workspace_id: str, name: str, role: str = "analyst", *, expires_days: int | None = None) -> dict[str, Any]:
        if role not in ROLES_PERMISSIONS:
            raise ValueError(f"Invalid role: {role}")
        plaintext = f"sg_live_{secrets.token_urlsafe(24)}"
        prefix = plaintext[:14]
        key_hash = hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
        kid = f"key_{uuid.uuid4().hex[:12]}"
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        expires_at = (now_dt + timedelta(days=max(1, expires_days))).isoformat() if expires_days else None
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO api_keys (key_id, workspace_id, name, key_prefix, key_hash, role, revoked, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)",
                (kid, workspace_id, name, prefix, key_hash, role, expires_at, now),
            )
            conn.commit()
        return {
            "key_id": kid, "workspace_id": workspace_id, "name": name, "prefix": prefix,
            "role": role, "token": plaintext, "expires_at": expires_at, "created_at": now,
        }

    def authenticate_api_key(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        key_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT key_id, workspace_id, name, role, revoked, expires_at FROM api_keys WHERE key_hash=?",
                (key_hash,),
            ).fetchone()
            if not row or row["revoked"]:
                return None
            if row["expires_at"] and now >= datetime.fromisoformat(row["expires_at"]):
                return None
            return dict(row)

    def list_api_keys(self, workspace_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT key_id, workspace_id, name, key_prefix, role, revoked, expires_at, created_at FROM api_keys WHERE workspace_id=? ORDER BY created_at DESC",
                (workspace_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def revoke_api_key(self, workspace_id: str, key_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE api_keys SET revoked=1 WHERE workspace_id=? AND key_id=?", (workspace_id, key_id))
            conn.commit()
            return cur.rowcount > 0

    # --- DB Connections & Schemas ---
    def register_connection(self, workspace_id: str, name: str, db_type: str, config: dict[str, Any], *, actor: str | None = None) -> dict[str, Any]:
        cid = f"conn_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        safe_cfg = sanitize_connection_config(db_type, config)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO db_connections (connection_id, workspace_id, name, db_type, config_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (cid, workspace_id, name, db_type.lower(), json.dumps(safe_cfg), actor, now),
            )
            conn.commit()
        return {"connection_id": cid, "workspace_id": workspace_id, "name": name, "db_type": db_type.lower(), "created_at": now}

    def list_connections(self, workspace_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT connection_id, workspace_id, name, db_type, created_by, created_at FROM db_connections WHERE workspace_id=? ORDER BY created_at DESC",
                (workspace_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_connection(self, workspace_id: str, connection_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM db_connections WHERE workspace_id=? AND connection_id=?",
                (workspace_id, connection_id),
            ).fetchone()
            if not row:
                return None
            out = dict(row)
            out["config"] = json.loads(out.pop("config_json"))
            return out

    def delete_connection(self, workspace_id: str, connection_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM db_connections WHERE workspace_id=? AND connection_id=?", (workspace_id, connection_id))
            conn.commit()
            return cur.rowcount > 0

    def register_schema(self, workspace_id: str, name: str, dialect: str, ddl: str) -> dict[str, Any]:
        sid = f"sch_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO registered_schemas (schema_id, workspace_id, name, dialect, ddl, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (workspace_id, name) DO UPDATE SET dialect=excluded.dialect, ddl=excluded.ddl
                """,
                (sid, workspace_id, name, dialect.lower(), ddl, now),
            )
            row = conn.execute("SELECT schema_id, workspace_id, name, dialect, created_at FROM registered_schemas WHERE workspace_id=? AND name=?", (workspace_id, name)).fetchone()
            conn.commit()
            return dict(row)

    def get_schema_ddl(self, workspace_id: str, name: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute("SELECT ddl FROM registered_schemas WHERE workspace_id=? AND name=?", (workspace_id, name)).fetchone()
            return str(row["ddl"]) if row else None

    # --- Policies ---
    def get_policy(self, workspace_id: str) -> QueryPolicy:
        with self._connect() as conn:
            row = conn.execute("SELECT policy_json FROM policies WHERE workspace_id=?", (workspace_id,)).fetchone()
            if not row:
                return QueryPolicy(workspace_id=workspace_id)
            data = json.loads(row["policy_json"])
            return QueryPolicy(**data)

    def save_policy(self, workspace_id: str, policy: QueryPolicy) -> QueryPolicy:
        policy.workspace_id = workspace_id
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO policies (workspace_id, policy_json, updated_at) VALUES (?, ?, ?)
                ON CONFLICT (workspace_id) DO UPDATE SET policy_json=excluded.policy_json, updated_at=excluded.updated_at
                """,
                (workspace_id, json.dumps(policy.to_dict()), now),
            )
            conn.commit()
        return policy

    # --- Runs, Analytics & Audit ---
    def record_query_run(
        self,
        *,
        workspace_id: str,
        actor: str | None,
        dialect: str,
        question: str,
        sql: str,
        status: str,
        verdict: str,
        risk_score: float,
        suspect_clause: str | None,
        latency_ms: float,
        llm_called: bool,
        est_cost_usd: float = 0.0,
        policy_violations: list[dict[str, Any]] | None = None,
    ) -> str:
        rid = f"run_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        sql_hash = hashlib.sha256(sql.encode("utf-8", errors="replace")).hexdigest()
        preview = sql.strip().replace("\n", " ")[:180]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO query_runs (
                    run_id, workspace_id, actor, dialect, question, sql_sha256, sql_preview,
                    status, verdict, risk_score, suspect_clause, latency_ms, llm_called,
                    est_cost_usd, policy_violations_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid, workspace_id, actor, dialect, question[:1000], sql_hash, preview,
                    status, verdict, float(risk_score), suspect_clause, float(latency_ms),
                    int(llm_called), float(est_cost_usd), json.dumps(policy_violations or []), now,
                ),
            )
            conn.commit()
        return rid

    def list_query_runs(self, workspace_id: str, *, limit: int = 100, status: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM query_runs WHERE workspace_id=? AND status=? ORDER BY created_at DESC LIMIT ?",
                    (workspace_id, status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM query_runs WHERE workspace_id=? ORDER BY created_at DESC LIMIT ?",
                    (workspace_id, limit),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["policy_violations"] = json.loads(d.pop("policy_violations_json"))
                out.append(d)
            return out

    def get_workspace_analytics(self, workspace_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT status, verdict, risk_score, latency_ms, llm_called, est_cost_usd, policy_violations_json FROM query_runs WHERE workspace_id=?",
                (workspace_id,),
            ).fetchall()
        total = len(rows)
        safe = sum(1 for r in rows if r["status"] == "pass")
        flagged = sum(1 for r in rows if r["status"] == "flagged")
        blocked = sum(1 for r in rows if r["status"] == "blocked")
        llm_calls = sum(int(r["llm_called"]) for r in rows)
        total_cost = round(sum(float(r["est_cost_usd"]) for r in rows), 4)
        avg_latency = round(sum(float(r["latency_ms"]) for r in rows) / total, 2) if total else 0.0
        policy_hits = sum(len(json.loads(r["policy_violations_json"])) for r in rows)
        return {
            "workspace_id": workspace_id,
            "total_queries": total,
            "safe_queries": safe,
            "flagged_queries": flagged,
            "blocked_queries": blocked,
            "llm_calls": llm_calls,
            "est_llm_cost_usd": total_cost,
            "avg_latency_ms": avg_latency,
            "policy_violations_count": policy_hits,
            "risk_buckets": {
                "low_0_30": sum(1 for r in rows if float(r["risk_score"]) < 0.3),
                "uncertain_30_70": sum(1 for r in rows if 0.3 <= float(r["risk_score"]) <= 0.7),
                "high_70_100": sum(1 for r in rows if float(r["risk_score"]) > 0.7),
            },
        }

    def record_audit_event(
        self,
        *,
        workspace_id: str,
        actor: str | None,
        event_type: str,
        outcome: str,
        resource: str | None = None,
        sql: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> str:
        eid = f"evt_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        sql_hash = hashlib.sha256(sql.encode("utf-8", errors="replace")).hexdigest() if sql else None
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (event_id, workspace_id, actor, event_type, outcome, resource, sql_sha256, details_json, occurred_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (eid, workspace_id, actor, event_type, outcome, resource, sql_hash, json.dumps(details or {}), now),
            )
            conn.commit()
        return eid

    def list_audit_events(self, workspace_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events WHERE workspace_id=? ORDER BY occurred_at DESC LIMIT ?",
                (workspace_id, limit),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["details"] = json.loads(d.pop("details_json"))
                out.append(d)
            return out

    def export_audit_csv(self, workspace_id: str) -> str:
        events = self.list_audit_events(workspace_id, limit=5000)
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=["event_id", "workspace_id", "occurred_at", "actor", "event_type", "outcome", "resource", "sql_sha256", "details"],
        )
        writer.writeheader()
        for ev in events:
            writer.writerow({**ev, "details": json.dumps(ev["details"])})
        return buf.getvalue()

    def apply_retention(self, workspace_id: str, retention_days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))).isoformat()
        with self._connect() as conn:
            c1 = conn.execute("DELETE FROM query_runs WHERE workspace_id=? AND created_at < ?", (workspace_id, cutoff)).rowcount
            c2 = conn.execute("DELETE FROM audit_events WHERE workspace_id=? AND occurred_at < ?", (workspace_id, cutoff)).rowcount
            now_iso = datetime.now(timezone.utc).isoformat()
            c3 = conn.execute("DELETE FROM auth_sessions WHERE expires_at < ? OR revoked = 1", (now_iso,)).rowcount
            c4 = conn.execute("DELETE FROM password_reset_tokens WHERE expires_at < ? OR used = 1", (now_iso,)).rowcount
            conn.commit()
            return int(c1 + c2 + c3 + c4)

    # --- Hardened Password Hashing, Sessions & Account Lifecycle ---
    @staticmethod
    def _hash_password(password: str) -> str:
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 210_000)
        return f"pbkdf2_sha256$210000${salt.hex()}${digest.hex()}"

    @staticmethod
    def _verify_password(password: str, stored_hash: str) -> bool:
        try:
            algo, iters_s, salt_hex, hash_hex = stored_hash.split("$", 3)
            if algo != "pbkdf2_sha256":
                return False
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(hash_hex)
            computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iters_s))
            return hmac.compare_digest(computed, expected)
        except Exception:
            return False

    def has_active_admin(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM auth_accounts WHERE role='admin' AND active=1 LIMIT 1").fetchone()
            return row is not None

    def is_admin_bootstrapped(self) -> bool:
        with self._connect() as conn:
            state = conn.execute("SELECT 1 FROM system_state WHERE key='admin_bootstrap_consumed'").fetchone()
            if state is not None:
                return True
            return conn.execute("SELECT 1 FROM auth_accounts WHERE role='admin' AND active=1 LIMIT 1").fetchone() is not None

    def _mint_session(self, conn: sqlite3.Connection, account: sqlite3.Row, *, remember_hours: int = 24) -> dict[str, Any]:
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        sid = f"ses_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(hours=max(1, min(remember_hours, 168)))).isoformat()
        conn.execute(
            """
            INSERT INTO auth_sessions (session_id, session_hash, account_id, email, display_name, role, workspace_id, expires_at, revoked, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                sid, token_hash, account["account_id"], account["email"],
                account["display_name"], account["role"], account["workspace_id"],
                expires, now.isoformat(),
            ),
        )
        return {
            "session_token": raw_token,
            "session_id": sid,
            "account_id": account["account_id"],
            "email": account["email"],
            "display_name": account["display_name"],
            "role": account["role"],
            "workspace_id": account["workspace_id"],
            "expires_at": expires,
        }

    def bootstrap_admin(
        self,
        email: str,
        password: str,
        *,
        bootstrap_token: str,
        display_name: str = "Administrator",
        workspace_id: str = "ws_default",
    ) -> dict[str, Any]:
        """Atomically initialize the first administrator using a one-time SQLGUARD_ADMIN_BOOTSTRAP_TOKEN."""
        expected = os.getenv("SQLGUARD_ADMIN_BOOTSTRAP_TOKEN", "").strip()
        if len(expected) < 16:
            raise AuthorizationError(
                "Administrator bootstrap token is not configured on the server.",
                code="bootstrap_disabled",
                status_code=403,
            )
        if not hmac.compare_digest(bootstrap_token or "", expected):
            self.record_audit_event(
                workspace_id=workspace_id,
                actor=(email or "").strip().lower() or None,
                event_type="account.admin_bootstrap",
                outcome="denied",
                resource="bootstrap",
                details={"reason": "invalid_bootstrap_token"},
            )
            raise AuthorizationError("Invalid administrator bootstrap token.", code="invalid_bootstrap_token", status_code=403)

        norm_email = (email or "").strip().lower()
        if "@" not in norm_email or "." not in norm_email.split("@", 1)[-1]:
            raise ValueError("Please enter a valid work email address.")
        validate_password_strength(password, email=norm_email)
        clean_name = (display_name or norm_email.split("@", 1)[0]).strip()[:120]
        pw_hash = self._hash_password(password)
        aid = f"acc_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        tok_hash = hashlib.sha256(expected.encode("utf-8")).hexdigest()

        with self._immediate_tx() as conn:
            if conn.execute("SELECT 1 FROM system_state WHERE key='admin_bootstrap_consumed'").fetchone():
                raise AuthorizationError(
                    "Initial administrator bootstrap has already been completed.",
                    code="bootstrap_already_completed",
                    status_code=409,
                )
            if conn.execute("SELECT 1 FROM auth_accounts WHERE role='admin' AND active=1").fetchone():
                raise AuthorizationError(
                    "An active administrator account already exists.",
                    code="admin_already_exists",
                    status_code=409,
                )
            if conn.execute("SELECT 1 FROM auth_accounts WHERE email=?", (norm_email,)).fetchone():
                raise ValueError("An account with this email already exists.")
            conn.execute(
                """
                INSERT INTO auth_accounts (account_id, email, display_name, password_hash, role, workspace_id, active, failed_attempts, created_at, last_login_at)
                VALUES (?, ?, ?, ?, 'admin', ?, 1, 0, ?, ?)
                """,
                (aid, norm_email, clean_name, pw_hash, workspace_id, now, now),
            )
            conn.execute(
                """
                INSERT INTO users (user_id, org_id, workspace_id, email, role, active, created_at)
                VALUES (?, 'org_default', ?, ?, 'admin', 1, ?)
                ON CONFLICT (workspace_id, email) DO UPDATE SET role='admin', active=1
                """,
                (f"usr_{uuid.uuid4().hex[:12]}", workspace_id, norm_email, now),
            )
            conn.execute(
                "INSERT INTO system_state (key, value_json, updated_at) VALUES ('admin_bootstrap_consumed', ?, ?)",
                (json.dumps({"consumed_by": norm_email, "token_sha256": tok_hash, "consumed_at": now}), now),
            )
            account_row = conn.execute("SELECT * FROM auth_accounts WHERE account_id=?", (aid,)).fetchone()
            session_info = self._mint_session(conn, account_row)

        self.record_audit_event(
            workspace_id=workspace_id,
            actor=norm_email,
            event_type="account.admin_bootstrap",
            outcome="success",
            resource=aid,
            details={"role": "admin"},
        )
        return session_info

    def register_account(
        self,
        email: str,
        password: str,
        *,
        display_name: str = "",
        workspace_id: str = "ws_default",
    ) -> dict[str, Any]:
        """Public self-registration: ALWAYS assigns standard non-admin 'analyst' role."""
        norm_email = (email or "").strip().lower()
        if "@" not in norm_email or "." not in norm_email.split("@", 1)[-1]:
            raise ValueError("Please enter a valid work email address.")
        validate_password_strength(password, email=norm_email)
        clean_name = (display_name or norm_email.split("@", 1)[0]).strip()[:120]
        pw_hash = self._hash_password(password)
        aid = f"acc_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        assigned_role = "analyst"

        with self._immediate_tx() as conn:
            if conn.execute("SELECT 1 FROM auth_accounts WHERE email=?", (norm_email,)).fetchone():
                raise ValueError("Unable to register account with this email address. Please sign in or contact your administrator.")
            conn.execute(
                """
                INSERT INTO auth_accounts (account_id, email, display_name, password_hash, role, workspace_id, active, failed_attempts, created_at, last_login_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?)
                """,
                (aid, norm_email, clean_name, pw_hash, assigned_role, workspace_id, now, now),
            )
            conn.execute(
                """
                INSERT INTO users (user_id, org_id, workspace_id, email, role, active, created_at)
                VALUES (?, 'org_default', ?, ?, ?, 1, ?)
                ON CONFLICT (workspace_id, email) DO UPDATE SET role=excluded.role, active=1
                """,
                (f"usr_{uuid.uuid4().hex[:12]}", workspace_id, norm_email, assigned_role, now),
            )
            account_row = conn.execute("SELECT * FROM auth_accounts WHERE account_id=?", (aid,)).fetchone()
            session_info = self._mint_session(conn, account_row)

        self.record_audit_event(
            workspace_id=workspace_id,
            actor=norm_email,
            event_type="account.register",
            outcome="success",
            resource=aid,
            details={"role": assigned_role},
        )
        return session_info

    def authenticate_account(self, email: str, password: str, *, remember_hours: int = 24) -> dict[str, Any]:
        norm_email = (email or "").strip().lower()
        now = datetime.now(timezone.utc)
        throttle_key = f"login:{norm_email}"
        self.check_shared_auth_not_locked_out(throttle_key)

        denied_exc: AuthorizationError | None = None
        denied_audit: dict[str, Any] | None = None
        locked_hit = False
        session_info: dict[str, Any] | None = None
        acct_ws = "ws_default"
        acct_id = "auth"

        with self._immediate_tx() as conn:
            row = conn.execute("SELECT * FROM auth_accounts WHERE email=?", (norm_email,)).fetchone()
            if not row:
                self._verify_password(password or "", _DUMMY_PASSWORD_HASH)
                denied_exc = AuthorizationError("Invalid email or password.", code="invalid_credentials")
                denied_audit = {"reason": "invalid_credentials"}
            elif row["locked_until"] and now < datetime.fromisoformat(row["locked_until"]):
                acct_ws, acct_id = row["workspace_id"], row["account_id"]
                denied_exc = AuthorizationError(
                    "Account temporarily locked due to repeated failed sign-in attempts. Try again in a few minutes.",
                    code="account_locked",
                )
            elif not row["active"]:
                acct_ws, acct_id = row["workspace_id"], row["account_id"]
                self._verify_password(password or "", _DUMMY_PASSWORD_HASH)
                denied_exc = AuthorizationError("Invalid email or password.", code="invalid_credentials")
                denied_audit = {"reason": "account_inactive"}
            elif not self._verify_password(password or "", row["password_hash"]):
                acct_ws, acct_id = row["workspace_id"], row["account_id"]
                fails = int(row["failed_attempts"]) + 1
                locked_until = (now + timedelta(minutes=5)).isoformat() if fails >= 5 else None
                conn.execute(
                    "UPDATE auth_accounts SET failed_attempts=?, locked_until=? WHERE account_id=?",
                    (0 if locked_until else fails, locked_until, row["account_id"]),
                )
                locked_hit = True
                denied_exc = AuthorizationError("Invalid email or password.", code="invalid_credentials")
                denied_audit = {"reason": "invalid_password", "locked": bool(locked_until)}
            else:
                acct_ws, acct_id = row["workspace_id"], row["account_id"]
                conn.execute(
                    "UPDATE auth_accounts SET failed_attempts=0, locked_until=NULL, last_login_at=? WHERE account_id=?",
                    (now.isoformat(), row["account_id"]),
                )
                session_info = self._mint_session(conn, row, remember_hours=remember_hours)

        if denied_exc is not None:
            if locked_hit or (denied_audit and denied_audit.get("reason") == "invalid_credentials"):
                self.record_shared_auth_failure(throttle_key, failure_limit=10, lockout_seconds=300)
            if denied_audit is not None:
                self.record_audit_event(
                    workspace_id=acct_ws,
                    actor=norm_email or None,
                    event_type="auth.login",
                    outcome="denied",
                    resource=acct_id,
                    details=denied_audit,
                )
            raise denied_exc

        self.clear_shared_auth_failures(throttle_key)
        self.record_audit_event(
            workspace_id=acct_ws,
            actor=norm_email,
            event_type="auth.login",
            outcome="success",
            resource=acct_id,
        )
        assert session_info is not None
        return session_info

    def validate_session(self, session_token: str | None) -> dict[str, Any] | None:
        if not session_token:
            return None
        token_hash = hashlib.sha256(session_token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.*, a.active AS account_active, a.role AS current_role
                FROM auth_sessions s
                JOIN auth_accounts a ON a.account_id = s.account_id
                WHERE s.session_hash=?
                """,
                (token_hash,),
            ).fetchone()
            if not row or row["revoked"] or not row["account_active"]:
                return None
            if now >= datetime.fromisoformat(row["expires_at"]):
                return None
            out = dict(row)
            out["role"] = out.pop("current_role", out["role"])
            return out

    def revoke_session(self, session_token: str | None) -> bool:
        if not session_token:
            return False
        token_hash = hashlib.sha256(session_token.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            row = conn.execute("SELECT workspace_id, email, session_id FROM auth_sessions WHERE session_hash=?", (token_hash,)).fetchone()
            cur = conn.execute("UPDATE auth_sessions SET revoked=1 WHERE session_hash=?", (token_hash,))
            conn.commit()
        if row:
            self.record_audit_event(
                workspace_id=row["workspace_id"],
                actor=row["email"],
                event_type="auth.logout",
                outcome="success",
                resource=row["session_id"],
            )
        return cur.rowcount > 0

    def change_password(
        self,
        email: str,
        current_password: str,
        new_password: str,
        *,
        keep_session_token: str | None = None,
    ) -> None:
        norm_email = (email or "").strip().lower()
        validate_password_strength(new_password, email=norm_email)
        if current_password == new_password:
            raise ValueError("New password must differ from your current password.")
        keep_hash = hashlib.sha256(keep_session_token.encode("utf-8")).hexdigest() if keep_session_token else None
        with self._immediate_tx() as conn:
            row = conn.execute("SELECT * FROM auth_accounts WHERE email=?", (norm_email,)).fetchone()
            if not row or not row["active"] or not self._verify_password(current_password or "", row["password_hash"]):
                raise AuthorizationError("Current password is incorrect.", code="invalid_credentials")
            new_hash = self._hash_password(new_password)
            conn.execute("UPDATE auth_accounts SET password_hash=? WHERE account_id=?", (new_hash, row["account_id"]))
            if keep_hash:
                conn.execute("UPDATE auth_sessions SET revoked=1 WHERE account_id=? AND session_hash!=?", (row["account_id"], keep_hash))
            else:
                conn.execute("UPDATE auth_sessions SET revoked=1 WHERE account_id=?", (row["account_id"],))
        self.record_audit_event(
            workspace_id=row["workspace_id"],
            actor=norm_email,
            event_type="account.password_change",
            outcome="success",
            resource=row["account_id"],
        )

    # --- Single-Use Password Recovery Tokens (Admin-assisted or Email-backed) ---
    def create_password_reset_token(
        self,
        email: str,
        *,
        actor: str,
        ttl_minutes: int = 30,
    ) -> dict[str, Any]:
        norm_email = (email or "").strip().lower()
        raw_token = f"sgr_{secrets.token_urlsafe(24)}"
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        tid = f"rst_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(minutes=max(5, min(ttl_minutes, 60)))).isoformat()

        with self._immediate_tx() as conn:
            row = conn.execute("SELECT account_id, workspace_id, active FROM auth_accounts WHERE email=?", (norm_email,)).fetchone()
            if not row or not row["active"]:
                raise ValueError("Active account not found for password recovery.")
            conn.execute("UPDATE password_reset_tokens SET used=1 WHERE account_id=? AND used=0", (row["account_id"],))
            conn.execute(
                """
                INSERT INTO password_reset_tokens (token_id, token_hash, account_id, email, created_by, expires_at, used, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (tid, tok_hash, row["account_id"], norm_email, actor, expires, now.isoformat()),
            )
            ws_id = row["workspace_id"]
        self.record_audit_event(
            workspace_id=ws_id,
            actor=actor,
            event_type="account.password_reset_requested",
            outcome="success",
            resource=norm_email,
            details={"token_id": tid, "expires_at": expires},
        )
        return {"token_id": tid, "email": norm_email, "reset_token": raw_token, "expires_at": expires}

    def complete_password_reset(self, reset_token: str, new_password: str) -> dict[str, Any]:
        if not reset_token or not reset_token.strip():
            raise AuthorizationError("Invalid or expired password reset token.", code="invalid_reset_token")
        tok_hash = hashlib.sha256(reset_token.strip().encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        self.check_shared_rate_limit(f"pwreset:{tok_hash[:12]}", max_requests=5, window_seconds=300, kind="pwreset")

        with self._immediate_tx() as conn:
            tok = conn.execute("SELECT * FROM password_reset_tokens WHERE token_hash=?", (tok_hash,)).fetchone()
            if not tok or tok["used"] or now >= datetime.fromisoformat(tok["expires_at"]):
                raise AuthorizationError("Invalid or expired password reset token.", code="invalid_reset_token")
            acct = conn.execute("SELECT * FROM auth_accounts WHERE account_id=?", (tok["account_id"],)).fetchone()
            if not acct or not acct["active"]:
                raise AuthorizationError("Invalid or expired password reset token.", code="invalid_reset_token")
            validate_password_strength(new_password, email=acct["email"])
            new_hash = self._hash_password(new_password)
            conn.execute("UPDATE password_reset_tokens SET used=1 WHERE token_id=?", (tok["token_id"],))
            conn.execute(
                "UPDATE auth_accounts SET password_hash=?, failed_attempts=0, locked_until=NULL WHERE account_id=?",
                (new_hash, acct["account_id"]),
            )
            conn.execute("UPDATE auth_sessions SET revoked=1 WHERE account_id=?", (acct["account_id"],))
            ws_id = acct["workspace_id"]
            email = acct["email"]
            aid = acct["account_id"]

        self.record_audit_event(
            workspace_id=ws_id,
            actor=email,
            event_type="account.password_reset_completed",
            outcome="success",
            resource=aid,
        )
        return {"email": email, "reset": True}
