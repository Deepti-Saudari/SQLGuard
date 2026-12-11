"""SQLGuard: practical semantic risk checks for generated SQL."""

from .core import AnalysisReport, SQLGuard, analyze

__all__ = ["AnalysisReport", "SQLGuard", "analyze"]
__version__ = "0.1.0"
