"""SQLGuard: enterprise semantic SQL validation, security, and governance platform."""

from .adapters import DatabaseAdapter, create_adapter
from .config import SecurityLimits, SQLGuardSettings
from .core import AnalysisReport, Finding, QueryPreview, SQLGuard, analyze
from .exceptions import (
    AuthorizationError,
    DatabaseConnectionError,
    LLMProviderError,
    PolicyViolationError,
    RateLimitError,
    SQLComplexityError,
    SQLGuardError,
    SQLParseError,
    SQLSecurityError,
)
from .governance import GovernanceStore, QueryPolicy

__all__ = [
    "AnalysisReport",
    "AuthorizationError",
    "DatabaseAdapter",
    "DatabaseConnectionError",
    "Finding",
    "GovernanceStore",
    "LLMProviderError",
    "PolicyViolationError",
    "QueryPolicy",
    "QueryPreview",
    "RateLimitError",
    "SQLComplexityError",
    "SQLGuard",
    "SQLGuardError",
    "SQLGuardSettings",
    "SQLParseError",
    "SQLSecurityError",
    "SecurityLimits",
    "analyze",
    "create_adapter",
]
__version__ = "0.2.0"
