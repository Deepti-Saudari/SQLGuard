"""Durable, privacy-conscious PostgreSQL audit event writer."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import uuid
from contextvars import ContextVar
from functools import lru_cache
from typing import Any


_request_id: ContextVar[str | None] = ContextVar("sqlguard_audit_request_id", default=None)
_actor: ContextVar[str | None] = ContextVar("sqlguard_audit_actor", default=None)
_logger = logging.getLogger("sqlguard.audit")


def _setting(name: str, default: str = "") -> str:
    value = os.getenv(name)
    if value:
        return value
    try:
        import streamlit as st
        return str(st.secrets.get(name, default))
    except Exception:
        return default


class AuditUnavailable(RuntimeError):
    """Raised when required audit storage cannot durably accept an event."""


def required() -> bool:
    return _setting("SQLGUARD_AUDIT_REQUIRED", "false").strip().lower() in {"1", "true", "yes", "on"}


def set_request_context(request_id: str | None = None) -> tuple[Any, Any, str]:
    request_id = request_id or str(uuid.uuid4())
    return _request_id.set(request_id), _actor.set(None), request_id


def reset_request_context(tokens: tuple[Any, Any, str]) -> None:
    _request_id.reset(tokens[0])
    _actor.reset(tokens[1])


def set_actor(actor: str | None) -> None:
    _actor.set(actor[:320] if actor else None)


@lru_cache(maxsize=8)
def _engine(url: str):
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql":
        raise ValueError("Audit storage must use PostgreSQL")
    if parsed.drivername in {"postgres", "postgresql"}:
        parsed = parsed.set(drivername="postgresql+psycopg")
    return create_engine(parsed, pool_pre_ping=True, pool_size=3, max_overflow=3,
                         pool_recycle=1800, pool_timeout=5,
                         connect_args={"connect_timeout": 5})


def record_event(
    event_type: str,
    outcome: str,
    *,
    actor: str | None = None,
    source: str | None = None,
    sql: str | None = None,
    details: dict[str, Any] | None = None,
) -> bool:
    """Insert one append-only event; raw SQL and user data are never persisted."""
    if not re.fullmatch(r"[a-z][a-z0-9_.-]{1,63}", event_type):
        raise ValueError("Invalid audit event type")
    if outcome not in {"success", "failure", "denied", "unavailable"}:
        raise ValueError("Invalid audit outcome")
    url = _setting("SQLGUARD_AUDIT_DATABASE_URL").strip()
    if not url:
        if required():
            raise AuditUnavailable("Required audit storage is not configured")
        return False

    clean_details = dict(details or {})
    fingerprint = hashlib.sha256(sql.encode("utf-8", errors="replace")).hexdigest() if sql else None
    payload = json.dumps(clean_details, separators=(",", ":"), default=str)
    if len(payload) > 16_000:
        raise ValueError("Audit metadata exceeds the allowed size")
    from sqlalchemy import text

    try:
        with _engine(url).begin() as conn:
            conn.execute(text("""
                INSERT INTO sqlguard_audit.events
                    (event_id, request_id, occurred_at, actor, event_type, outcome,
                     source, sql_sha256, details)
                VALUES
                    (:event_id, :request_id, now(), :actor, :event_type, :outcome,
                     :source, :sql_sha256, CAST(:details AS JSONB))
            """), {
                "event_id": str(uuid.uuid4()),
                "request_id": _request_id.get() or str(uuid.uuid4()),
                "actor": actor[:320] if actor else _actor.get(),
                "event_type": event_type,
                "outcome": outcome,
                "source": source[:100] if source else None,
                "sql_sha256": fingerprint,
                "details": payload,
            })
        return True
    except Exception as exc:
        _logger.warning("Audit event could not be written (%s)", type(exc).__name__)
        if required():
            raise AuditUnavailable("Required audit storage is unavailable") from exc
        return False
