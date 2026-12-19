"""Structured exception hierarchy for SQLGuard."""
from __future__ import annotations


class SQLGuardError(Exception):
    """Base exception for all SQLGuard domain errors."""

    status_code: int = 400
    error_code: str = "sqlguard_error"

    def __init__(self, message: str, *, code: str | None = None, status_code: int | None = None):
        super().__init__(message)
        if code:
            self.error_code = code
        if status_code is not None:
            self.status_code = status_code


class SQLParseError(SQLGuardError, ValueError):
    status_code = 400
    error_code = "sql_parse_error"


class SQLSecurityError(SQLGuardError, ValueError):
    status_code = 403
    error_code = "sql_security_violation"


class SQLComplexityError(SQLGuardError, ValueError):
    status_code = 422
    error_code = "sql_complexity_limit"


class PolicyViolationError(SQLGuardError, PermissionError):
    status_code = 403
    error_code = "policy_violation"


class DatabaseConnectionError(SQLGuardError, RuntimeError):
    status_code = 503
    error_code = "database_connection_error"


class LLMProviderError(SQLGuardError, RuntimeError):
    status_code = 502
    error_code = "llm_provider_error"


class AuthorizationError(SQLGuardError, PermissionError):
    status_code = 401
    error_code = "unauthorized"


class RateLimitError(SQLGuardError, RuntimeError):
    status_code = 429
    error_code = "rate_limit_exceeded"
