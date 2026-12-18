"""Organization user-to-database-role mapping helpers."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class PostgresRoleTarget:
    """A PostgreSQL engine whose operations run under one mapped database role."""

    engine: Any
    role: str


def _as_mapping(raw: Any, setting_name: str) -> dict[str, str]:
    if raw is None or raw == "":
        return {}
    if isinstance(raw, Mapping):
        source = raw
    else:
        try:
            source = json.loads(str(raw))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{setting_name} must be a TOML table or JSON object") from exc
    if not isinstance(source, Mapping):
        raise ValueError(f"{setting_name} must be a mapping")
    return {str(key).strip().lower(): str(value).strip() for key, value in source.items()}


def database_role_map(raw: Any = None) -> dict[str, str]:
    """Read an email-to-PostgreSQL-role mapping from secrets or the environment."""
    value = raw if raw is not None else os.getenv("SQLGUARD_USER_DATABASE_ROLES")
    mapping = _as_mapping(value, "SQLGUARD_USER_DATABASE_ROLES")
    for identity, role in mapping.items():
        if "@" not in identity or not role or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$]{0,62}", role):
            raise ValueError("SQLGUARD_USER_DATABASE_ROLES must map email addresses to PostgreSQL role names")
    return mapping


def database_target(engine: Any, identity: str | None, *, raw_role_map: Any = None, require_role: bool | None = None):
    """Return a role-scoped target, failing closed when role mapping is enabled."""
    mapping = database_role_map(raw_role_map)
    required = require_role
    if required is None:
        required = os.getenv("SQLGUARD_REQUIRE_DATABASE_ROLE", "false").strip().lower() in {"1", "true", "yes", "on"}
    if required and not mapping:
        raise ValueError("Database role enforcement is enabled, but no user-to-role mapping is configured")
    if not mapping:
        return engine
    email = (identity or "").strip().lower()
    role = mapping.get(email)
    if not role:
        raise PermissionError("Your account has no assigned database role. Ask your administrator for access.")
    return PostgresRoleTarget(engine, role)


def api_identity_for_token(authorization: str | None, raw_token_map: Any = None) -> str | None:
    """Authenticate a per-user API bearer token and return its mapped identity."""
    token_map = _as_mapping(raw_token_map if raw_token_map is not None else os.getenv("SQLGUARD_API_USER_TOKENS"), "SQLGUARD_API_USER_TOKENS")
    if not token_map:
        return None
    if any("@" not in identity or len(token) < 32 for identity, token in token_map.items()):
        raise ValueError("SQLGUARD_API_USER_TOKENS must map email addresses to tokens of at least 32 characters")
    import secrets

    supplied = authorization.removeprefix("Bearer ") if authorization else ""
    for identity, expected in token_map.items():
        if len(expected) >= 32 and secrets.compare_digest(supplied, expected):
            return identity
    return ""  # A configured per-user token map must never fall back to shared-token access.
