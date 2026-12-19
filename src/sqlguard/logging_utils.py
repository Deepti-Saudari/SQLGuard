"""Structured logging with correlation IDs and secret redaction."""
from __future__ import annotations

import json
import logging
import re
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any


_correlation_id: ContextVar[str | None] = ContextVar("sqlguard_correlation_id", default=None)
_SECRET_PATTERN = re.compile(
    r"(?i)((?:password|passwd|secret|token|api_key|authorization)\s*[=:]\s*['\"]?)([^'\"\s,;]+)"
    r"|(postgresql(?:\+psycopg)?://[^:\s]+:)([^@\s]+)(@)"
)


def set_correlation_id(value: str | None) -> Any:
    return _correlation_id.set(value)


def reset_correlation_id(token: Any) -> None:
    _correlation_id.reset(token)


def get_correlation_id() -> str | None:
    return _correlation_id.get()


def redact_secrets(text: str) -> str:
    def _mask(match: re.Match[str]) -> str:
        if match.group(1):
            return f"{match.group(1)}***REDACTED***"
        return f"{match.group(3)}***REDACTED***{match.group(5)}"

    return _SECRET_PATTERN.sub(_mask, text)


class StructuredJSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }
        cid = get_correlation_id()
        if cid:
            payload["correlation_id"] = cid
        if hasattr(record, "extra_fields") and isinstance(record.extra_fields, dict):
            for key, value in record.extra_fields.items():
                payload[key] = redact_secrets(str(value)) if isinstance(value, str) else value
        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def get_logger(name: str = "sqlguard", *, json_logs: bool = True) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        if json_logs:
            handler.setFormatter(StructuredJSONFormatter())
        else:
            handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger
