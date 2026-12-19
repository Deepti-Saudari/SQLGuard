"""Centralized configuration and production startup validation for SQLGuard."""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from .exceptions import SQLGuardError


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _csv_env(name: str) -> tuple[str, ...]:
    raw = os.getenv(name, "")
    return tuple(item.strip() for item in raw.split(",") if item.strip())


_PLACEHOLDER_MARKERS = (
    "replace-me",
    "replace-with",
    "changeme",
    "change-me",
    "your-key",
    "your-secret",
    "generate-with",
    "<set-",
)


def is_placeholder_secret(value: str | None) -> bool:
    if not value:
        return False
    low = value.strip().lower()
    if low in {"password", "secret", "admin", "test", "12345678"}:
        return True
    return any(marker in low for marker in _PLACEHOLDER_MARKERS)


class ConfigurationError(SQLGuardError):
    error_code = "invalid_configuration"
    status_code = 500


@dataclass(frozen=True)
class SecurityLimits:
    max_query_length: int = 100_000
    max_question_length: int = 10_000
    max_ast_depth: int = 40
    max_joins: int = 10
    max_subqueries: int = 8
    max_ctes: int = 8
    max_select_expressions: int = 80
    max_execution_seconds: float = 10.0
    max_preview_rows: int = 500
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60
    auth_failure_limit: int = 5
    auth_lockout_seconds: int = 300
    max_request_bytes: int = 2 * 1024 * 1024


@dataclass(frozen=True)
class SQLGuardSettings:
    environment: str = "development"
    data_dir: str = ".sqlguard_runtime"
    model_path: str | None = None
    llm_provider: str = "openai"
    llm_model: str = "gpt-4o-mini"
    allow_external_llm: bool = False
    redact_literals_for_llm: bool = False
    uncertainty_low: float = 0.30
    uncertainty_high: float = 0.70
    api_require_auth: bool = False
    require_user_database_urls: bool = False
    require_scim_provisioning: bool = False
    audit_required: bool = False
    log_json: bool = True
    cors_origins: tuple[str, ...] = ()
    postgres_require_tls: bool = False
    cookie_secure: bool = False
    limits: SecurityLimits = field(default_factory=SecurityLimits)

    @property
    def is_production(self) -> bool:
        return self.environment in {"prod", "production"}

    @classmethod
    def from_env(cls) -> "SQLGuardSettings":
        env_name = os.getenv("SQLGUARD_ENV", "development").strip().lower()
        is_prod = env_name in {"prod", "production"}
        # Privacy-conscious default: in production, external LLM calls require explicit opt-in.
        allow_llm_default = not is_prod
        return cls(
            environment=env_name,
            data_dir=os.getenv("SQLGUARD_DATA_DIR", ".sqlguard_runtime"),
            model_path=os.getenv("SQLGUARD_MODEL_PATH"),
            llm_provider=os.getenv("SQLGUARD_LLM_PROVIDER", "openai").strip().lower(),
            llm_model=os.getenv("SQLGUARD_LLM_MODEL", "gpt-4o-mini"),
            allow_external_llm=_bool_env("SQLGUARD_ALLOW_EXTERNAL_LLM", allow_llm_default),
            redact_literals_for_llm=_bool_env("SQLGUARD_REDACT_LLM_LITERALS", False),
            uncertainty_low=_float_env("SQLGUARD_UNCERTAINTY_LOW", 0.30),
            uncertainty_high=_float_env("SQLGUARD_UNCERTAINTY_HIGH", 0.70),
            api_require_auth=_bool_env("SQLGUARD_API_REQUIRE_AUTH", is_prod),
            require_user_database_urls=_bool_env("SQLGUARD_REQUIRE_USER_DATABASE_URLS", False),
            require_scim_provisioning=_bool_env("SQLGUARD_REQUIRE_SCIM_PROVISIONING", False),
            audit_required=_bool_env("SQLGUARD_AUDIT_REQUIRED", False),
            log_json=_bool_env("SQLGUARD_LOG_JSON", True),
            cors_origins=_csv_env("SQLGUARD_CORS_ORIGINS"),
            postgres_require_tls=_bool_env("SQLGUARD_POSTGRES_REQUIRE_TLS", is_prod),
            cookie_secure=_bool_env("SQLGUARD_COOKIE_SECURE", is_prod),
            limits=SecurityLimits(
                max_ast_depth=_int_env("SQLGUARD_MAX_AST_DEPTH", 40),
                max_joins=_int_env("SQLGUARD_MAX_JOINS", 10),
                max_subqueries=_int_env("SQLGUARD_MAX_SUBQUERIES", 8),
                max_ctes=_int_env("SQLGUARD_MAX_CTES", 8),
                max_execution_seconds=_float_env("SQLGUARD_MAX_TIMEOUT_SECONDS", 10.0),
                rate_limit_requests=_int_env("SQLGUARD_RATE_LIMIT_REQUESTS", 120),
                rate_limit_window_seconds=_int_env("SQLGUARD_RATE_LIMIT_WINDOW_SECONDS", 60),
                auth_failure_limit=_int_env("SQLGUARD_AUTH_FAILURE_LIMIT", 5),
                auth_lockout_seconds=_int_env("SQLGUARD_AUTH_LOCKOUT_SECONDS", 300),
                max_request_bytes=_int_env("SQLGUARD_MAX_REQUEST_BYTES", 2 * 1024 * 1024),
            ),
        )


def validate_production_config(
    *,
    service: str = "api",
    has_admin_account: bool = False,
    has_oidc_auth: bool = False,
) -> list[str]:
    """Fail closed at startup when SQLGUARD_ENV=production has missing or weak secrets."""
    settings = SQLGuardSettings.from_env()
    if not settings.is_production:
        return []

    errors: list[str] = []
    if "*" in settings.cors_origins:
        errors.append("SQLGUARD_CORS_ORIGINS must not contain wildcard '*' in production.")

    for env_name in (
        "POSTGRES_PASSWORD",
        "SQLGUARD_API_TOKEN",
        "SQLGUARD_ADMIN_BOOTSTRAP_TOKEN",
        "SQLGUARD_SCIM_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
    ):
        val = os.getenv(env_name)
        if val and is_placeholder_secret(val):
            errors.append(f"{env_name} contains an insecure placeholder value.")

    if service == "api":
        if not settings.api_require_auth:
            errors.append("SQLGUARD_API_REQUIRE_AUTH must be true in production.")
        shared_tok = os.getenv("SQLGUARD_API_TOKEN", "").strip()
        if shared_tok and len(shared_tok) < 32:
            errors.append("SQLGUARD_API_TOKEN must be at least 32 characters in production.")

    if service == "ui" and not has_oidc_auth and not has_admin_account:
        boot_tok = os.getenv("SQLGUARD_ADMIN_BOOTSTRAP_TOKEN", "").strip()
        if len(boot_tok) < 24:
            errors.append(
                "No active administrator exists and SQLGUARD_ADMIN_BOOTSTRAP_TOKEN is missing or shorter than 24 characters."
            )

    if errors:
        raise ConfigurationError("Production startup blocked: " + " ".join(errors))
    return []
