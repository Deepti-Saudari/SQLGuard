"""Multi-tenant enterprise governance store, RBAC, policy engine, and audit exporter."""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .exceptions import AuthorizationError, PolicyViolationError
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
    """Durable multi-tenant governance, policy, RBAC, API key, and audit store backed by SQLite."""

    def __init__(self, db_path: str | Path | None = None):
        default_dir = Path(os.getenv("SQLGUARD_DATA_DIR", ".sqlguard_runtime"))
        self.db_path = Path(db_path) if db_path else (default_dir / "sqlguard_governance.sqlite3")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript("""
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
            """)
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT OR IGNORE INTO organizations (org_id, name, plan, created_at) VALUES (?, ?, ?, ?)",
                ("org_default", "Default Organization", "enterprise", now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO workspaces (workspace_id, org_id, name, created_at) VALUES (?, ?, ?, ?)",
                ("ws_default", "org_default", "Production Analytics", now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO policies (workspace_id, policy_json, updated_at) VALUES (?, ?, ?)",
                ("ws_default", json.dumps(QueryPolicy(workspace_id="ws_default").to_dict()), now),
            )
            conn.commit()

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

    def list_workspaces(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT workspace_id, org_id, name, created_at FROM workspaces ORDER BY created_at").fetchall()
            return [dict(r) for r in rows]

    def upsert_user(self, workspace_id: str, email: str, role: str, *, org_id: str = "org_default", active: bool = True) -> dict[str, Any]:
        if role not in ROLES_PERMISSIONS:
            raise ValueError(f"Invalid role: {role}")
        uid = f"usr_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        norm_email = email.strip().lower()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (user_id, org_id, workspace_id, email, role, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (workspace_id, email) DO UPDATE SET role=excluded.role, active=excluded.active
                """,
                (uid, org_id, workspace_id, norm_email, role, int(active), now),
            )
            row = conn.execute("SELECT * FROM users WHERE workspace_id=? AND email=?", (workspace_id, norm_email)).fetchone()
            conn.commit()
            return dict(row)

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

    def create_api_key(self, workspace_id: str, name: str, role: str = "analyst") -> dict[str, Any]:
        if role not in ROLES_PERMISSIONS:
            raise ValueError(f"Invalid role: {role}")
        plaintext = f"sg_live_{secrets.token_urlsafe(24)}"
        prefix = plaintext[:14]
        key_hash = hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
        kid = f"key_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO api_keys (key_id, workspace_id, name, key_prefix, key_hash, role, revoked, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
                (kid, workspace_id, name, prefix, key_hash, role, now),
            )
            conn.commit()
        return {"key_id": kid, "workspace_id": workspace_id, "name": name, "prefix": prefix, "role": role, "token": plaintext, "created_at": now}

    def authenticate_api_key(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        key_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT key_id, workspace_id, name, role, revoked FROM api_keys WHERE key_hash=?",
                (key_hash,),
            ).fetchone()
            if not row or row["revoked"]:
                return None
            return dict(row)

    def list_api_keys(self, workspace_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT key_id, workspace_id, name, key_prefix, role, revoked, created_at FROM api_keys WHERE workspace_id=? ORDER BY created_at DESC",
                (workspace_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def revoke_api_key(self, workspace_id: str, key_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE api_keys SET revoked=1 WHERE workspace_id=? AND key_id=?", (workspace_id, key_id))
            conn.commit()
            return cur.rowcount > 0

    def register_connection(self, workspace_id: str, name: str, db_type: str, config: dict[str, Any], *, actor: str | None = None) -> dict[str, Any]:
        cid = f"conn_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO db_connections (connection_id, workspace_id, name, db_type, config_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (cid, workspace_id, name, db_type.lower(), json.dumps(config), actor, now),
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
            conn.commit()
            return int(c1 + c2)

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

    def _mint_session(self, conn: sqlite3.Connection, account: sqlite3.Row, *, remember_hours: int = 24) -> dict[str, Any]:
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        sid = f"ses_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(hours=max(1, remember_hours))).isoformat()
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

    def register_account(
        self,
        email: str,
        password: str,
        *,
        display_name: str = "",
        workspace_id: str = "ws_default",
        role: str | None = None,
    ) -> dict[str, Any]:
        norm_email = (email or "").strip().lower()
        if "@" not in norm_email or "." not in norm_email.split("@", 1)[-1]:
            raise ValueError("Please enter a valid work email address.")
        if len(password or "") < 8:
            raise ValueError("Password must be at least 8 characters long.")
        clean_name = (display_name or norm_email.split("@", 1)[0]).strip()[:120]
        pw_hash = self._hash_password(password)
        aid = f"acc_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()

        with self._connect() as conn:
            if conn.execute("SELECT 1 FROM auth_accounts WHERE email=?", (norm_email,)).fetchone():
                raise ValueError("An account with this email already exists. Please sign in instead.")
            existing_count = conn.execute("SELECT COUNT(*) FROM auth_accounts").fetchone()[0]
            assigned_role = role or ("admin" if existing_count == 0 else "analyst")
            if assigned_role not in ROLES_PERMISSIONS:
                raise ValueError(f"Invalid role: {assigned_role}")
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
            conn.commit()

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
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM auth_accounts WHERE email=?", (norm_email,)).fetchone()
            if not row:
                raise AuthorizationError("Invalid email or password.", code="invalid_credentials")
            if not row["active"]:
                raise AuthorizationError("This account has been deactivated by an administrator.", code="account_inactive")
            if row["locked_until"]:
                locked_dt = datetime.fromisoformat(row["locked_until"])
                if now < locked_dt:
                    raise AuthorizationError("Account temporarily locked due to repeated failed sign-in attempts. Try again in a few minutes.", code="account_locked")
            if not self._verify_password(password or "", row["password_hash"]):
                fails = int(row["failed_attempts"]) + 1
                locked_until = (now + timedelta(minutes=5)).isoformat() if fails >= 5 else None
                conn.execute(
                    "UPDATE auth_accounts SET failed_attempts=?, locked_until=? WHERE account_id=?",
                    (0 if locked_until else fails, locked_until, row["account_id"]),
                )
                conn.commit()
                self.record_audit_event(
                    workspace_id=row["workspace_id"],
                    actor=norm_email,
                    event_type="auth.login",
                    outcome="denied",
                    resource=row["account_id"],
                    details={"reason": "invalid_password", "locked": bool(locked_until)},
                )
                raise AuthorizationError("Invalid email or password.", code="invalid_credentials")

            conn.execute(
                "UPDATE auth_accounts SET failed_attempts=0, locked_until=NULL, last_login_at=? WHERE account_id=?",
                (now.isoformat(), row["account_id"]),
            )
            session_info = self._mint_session(conn, row, remember_hours=remember_hours)
            conn.commit()

        self.record_audit_event(
            workspace_id=row["workspace_id"],
            actor=norm_email,
            event_type="auth.login",
            outcome="success",
            resource=row["account_id"],
        )
        return session_info

    def validate_session(self, session_token: str | None) -> dict[str, Any] | None:
        if not session_token:
            return None
        token_hash = hashlib.sha256(session_token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.*, a.active AS account_active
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
            return dict(row)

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

    def change_password(self, email: str, current_password: str, new_password: str) -> None:
        norm_email = (email or "").strip().lower()
        if len(new_password or "") < 8:
            raise ValueError("New password must be at least 8 characters long.")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM auth_accounts WHERE email=?", (norm_email,)).fetchone()
            if not row or not self._verify_password(current_password or "", row["password_hash"]):
                raise AuthorizationError("Current password is incorrect.", code="invalid_credentials")
            new_hash = self._hash_password(new_password)
            conn.execute("UPDATE auth_accounts SET password_hash=? WHERE account_id=?", (new_hash, row["account_id"]))
            conn.commit()
        self.record_audit_event(
            workspace_id=row["workspace_id"],
            actor=norm_email,
            event_type="account.password_change",
            outcome="success",
            resource=row["account_id"],
        )
