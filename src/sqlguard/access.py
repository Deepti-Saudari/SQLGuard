"""Organization identity-to-database connection mapping helpers."""
from __future__ import annotations

import json
import os
from typing import Any, Mapping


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


def user_database_url_map(raw: Any = None) -> dict[str, str]:
    """Read the exact OIDC-email to PostgreSQL login URL mapping."""
    value = raw if raw is not None else os.getenv("SQLGUARD_USER_DATABASE_URLS")
    mapping = _as_mapping(value, "SQLGUARD_USER_DATABASE_URLS")
    if not mapping:
        return {}
    try:
        from sqlalchemy.engine import make_url
    except ImportError as exc:
        raise RuntimeError("Install SQLGuard organization dependencies to use per-user database URLs") from exc
    for identity, database_url in mapping.items():
        if "@" not in identity or not database_url:
            raise ValueError("SQLGUARD_USER_DATABASE_URLS must map email addresses to PostgreSQL URLs")
        try:
            parsed = make_url(database_url)
        except Exception as exc:
            raise ValueError("SQLGUARD_USER_DATABASE_URLS contains an invalid database URL") from exc
        if parsed.get_backend_name() != "postgresql" or not parsed.host or not parsed.username:
            raise ValueError("SQLGUARD_USER_DATABASE_URLS must contain PostgreSQL URLs with a host and login role")
    return mapping


def group_database_url_map(raw: Any = None) -> dict[str, str]:
    """Read SCIM group display-name to PostgreSQL login URL mappings."""
    value = raw if raw is not None else os.getenv("SQLGUARD_GROUP_DATABASE_URLS")
    mapping = _as_mapping(value, "SQLGUARD_GROUP_DATABASE_URLS")
    if not mapping:
        return {}
    try:
        from sqlalchemy.engine import make_url
    except ImportError as exc:
        raise RuntimeError("Install SQLGuard organization dependencies to use group database URLs") from exc
    for group, database_url in mapping.items():
        if not group or not database_url:
            raise ValueError("SQLGUARD_GROUP_DATABASE_URLS must map group names to PostgreSQL URLs")
        try:
            parsed = make_url(database_url)
        except Exception as exc:
            raise ValueError("SQLGUARD_GROUP_DATABASE_URLS contains an invalid database URL") from exc
        if parsed.get_backend_name() != "postgresql" or not parsed.host or not parsed.username:
            raise ValueError("SQLGUARD_GROUP_DATABASE_URLS must contain PostgreSQL URLs with a host and login role")
    return mapping


def database_url_for_identity(
    identity: str | None,
    shared_url: str | None,
    *,
    raw_user_urls: Any = None,
    require_user_url: bool | None = None,
    groups: list[str] | None = None,
    raw_group_urls: Any = None,
    require_group_url: bool | None = None,
) -> str:
    """Resolve the caller's own DB login, failing closed when mapping is enabled."""
    mapping = user_database_url_map(raw_user_urls)
    required = require_user_url
    if required is None:
        required = os.getenv("SQLGUARD_REQUIRE_USER_DATABASE_URLS", "false").strip().lower() in {"1", "true", "yes", "on"}
    group_mapping = group_database_url_map(raw_group_urls)
    group_required = require_group_url
    if group_required is None:
        group_required = os.getenv("SQLGUARD_REQUIRE_GROUP_DATABASE_URLS", "false").strip().lower() in {"1", "true", "yes", "on"}
    if group_required and not group_mapping:
        raise ValueError("Group database access is required, but no SCIM group-to-database URL map is configured")
    if group_mapping:
        group_names = {str(group).strip().lower() for group in (groups or [])}
        targets = {group_mapping[name] for name in group_names if name in group_mapping}
        if not targets:
            raise PermissionError("Your account has no SCIM group with an assigned database connection.")
        if len(targets) > 1:
            raise PermissionError("Your SCIM groups map to different databases. Ask your administrator to resolve the assignment.")
        return next(iter(targets))
    if required and not mapping:
        raise ValueError("Per-user database access is required, but no email-to-database URL map is configured")
    if mapping:
        email = (identity or "").strip().lower()
        database_url = mapping.get(email)
        if not database_url:
            raise PermissionError("Your account has no assigned database connection. Ask your administrator for access.")
        return database_url
    if shared_url:
        return shared_url
    raise ValueError("No organization database connection is configured")


def api_identity_for_token(authorization: str | None, raw_token_map: Any = None) -> str | None:
    """Authenticate a per-user API bearer token and return its mapped identity."""
    token_map = _as_mapping(raw_token_map if raw_token_map is not None else os.getenv("SQLGUARD_API_USER_TOKENS"), "SQLGUARD_API_USER_TOKENS")
    if not token_map:
        return None
    if any("@" not in identity or len(token) < 32 for identity, token in token_map.items()):
        raise ValueError("SQLGUARD_API_USER_TOKENS must map email addresses to tokens of at least 32 characters")
    import secrets
    from .security import extract_bearer_token

    supplied = extract_bearer_token(authorization)
    for identity, expected in token_map.items():
        if secrets.compare_digest(supplied, expected):
            return identity
    return ""  # A configured per-user token map must never fall back to shared-token access.
