"""Centralized configuration for SQLGuard."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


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
    auth_failure_limit: int = 10
    auth_lockout_seconds: int = 300


@dataclass(frozen=True)
class SQLGuardSettings:
    data_dir: str = ".sqlguard_runtime"
    model_path: str | None = None
    llm_provider: str = "openai"
    llm_model: str = "gpt-4o-mini"
    allow_external_llm: bool = True
    redact_literals_for_llm: bool = False
    uncertainty_low: float = 0.30
    uncertainty_high: float = 0.70
    api_require_auth: bool = False
    require_user_database_urls: bool = False
    require_scim_provisioning: bool = False
    audit_required: bool = False
    log_json: bool = True
    limits: SecurityLimits = field(default_factory=SecurityLimits)

    @classmethod
    def from_env(cls) -> "SQLGuardSettings":
        return cls(
            data_dir=os.getenv("SQLGUARD_DATA_DIR", ".sqlguard_runtime"),
            model_path=os.getenv("SQLGUARD_MODEL_PATH"),
            llm_provider=os.getenv("SQLGUARD_LLM_PROVIDER", "openai").strip().lower(),
            llm_model=os.getenv("SQLGUARD_LLM_MODEL", "gpt-4o-mini"),
            allow_external_llm=_bool_env("SQLGUARD_ALLOW_EXTERNAL_LLM", True),
            redact_literals_for_llm=_bool_env("SQLGUARD_REDACT_LLM_LITERALS", False),
            uncertainty_low=_float_env("SQLGUARD_UNCERTAINTY_LOW", 0.30),
            uncertainty_high=_float_env("SQLGUARD_UNCERTAINTY_HIGH", 0.70),
            api_require_auth=_bool_env("SQLGUARD_API_REQUIRE_AUTH", False),
            require_user_database_urls=_bool_env("SQLGUARD_REQUIRE_USER_DATABASE_URLS", False),
            require_scim_provisioning=_bool_env("SQLGUARD_REQUIRE_SCIM_PROVISIONING", False),
            audit_required=_bool_env("SQLGUARD_AUDIT_REQUIRED", False),
            log_json=_bool_env("SQLGUARD_LOG_JSON", True),
            limits=SecurityLimits(
                max_ast_depth=_int_env("SQLGUARD_MAX_AST_DEPTH", 40),
                max_joins=_int_env("SQLGUARD_MAX_JOINS", 10),
                max_subqueries=_int_env("SQLGUARD_MAX_SUBQUERIES", 8),
                max_ctes=_int_env("SQLGUARD_MAX_CTES", 8),
                max_execution_seconds=_float_env("SQLGUARD_MAX_TIMEOUT_SECONDS", 10.0),
                rate_limit_requests=_int_env("SQLGUARD_RATE_LIMIT_REQUESTS", 120),
                rate_limit_window_seconds=_int_env("SQLGUARD_RATE_LIMIT_WINDOW_SECONDS", 60),
                auth_failure_limit=_int_env("SQLGUARD_AUTH_FAILURE_LIMIT", 10),
                auth_lockout_seconds=_int_env("SQLGUARD_AUTH_LOCKOUT_SECONDS", 300),
            ),
        )
