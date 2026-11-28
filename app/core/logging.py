"""Structured JSON logging with request correlation and secret redaction."""

import json
import logging
import re
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

request_id_ctx: ContextVar[str | None] = ContextVar("request_id", default=None)

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "password",
        "passwd",
        "secret",
        "token",
        "session_token",
        "access_token",
        "refresh_token",
        "id_token",
        "code_verifier",
        "code",
        "client_secret",
        "csrf_token",
        "x-csrf-token",
    }
)

_DSN_PASSWORD_RE = re.compile(r"(postgresql(?:\+\w+)?://[^:/\s]+:)([^@/\s]+)(@)")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_QUERY_SECRET_RE = re.compile(
    r"([?&](?:code|token|access_token|id_token|refresh_token|secret)=)([^&\s]+)",
    re.IGNORECASE,
)


def sanitize_log_string(value: str) -> str:
    """Redact credentials, bearer tokens, and OAuth codes from arbitrary strings."""
    masked = _DSN_PASSWORD_RE.sub(r"\1***REDACTED***\3", value)
    masked = _BEARER_RE.sub(r"\1***REDACTED***", masked)
    return _QUERY_SECRET_RE.sub(r"\1***REDACTED***", masked)


def sanitize_log_value(key: str | None, value: Any) -> Any:
    """Recursively redact sensitive keys and credential patterns."""
    if key is not None:
        lower_key = key.lower().replace("-", "_")
        if lower_key in SENSITIVE_KEYS or any(
            sensitive in lower_key for sensitive in ("password", "secret", "token", "cookie")
        ):
            return "***REDACTED***"

    if isinstance(value, dict):
        return {str(k): sanitize_log_value(str(k), v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_log_value(None, item) for item in value]
    if isinstance(value, str):
        return sanitize_log_string(value)
    return value


class SensitiveDataFilter(logging.Filter):
    """Logging filter that strips sensitive values before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = sanitize_log_string(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    str(k): sanitize_log_value(str(k), v) for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(sanitize_log_value(None, arg) for arg in record.args)
        return True


class JsonLogFormatter(logging.Formatter):
    """Formats structured log records as single-line JSON payloads."""

    _RESERVED_ATTRS: frozenset[str] = frozenset(
        {
            "args",
            "asctime",
            "created",
            "exc_info",
            "exc_text",
            "filename",
            "funcName",
            "levelname",
            "levelno",
            "lineno",
            "module",
            "msecs",
            "message",
            "msg",
            "name",
            "pathname",
            "process",
            "processName",
            "relativeCreated",
            "stack_info",
            "thread",
            "threadName",
            "taskName",
        }
    )

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "module": record.name,
            "request_id": request_id_ctx.get(),
            "message": sanitize_log_string(record.getMessage()),
        }

        for key, val in record.__dict__.items():
            if key not in self._RESERVED_ATTRS and not key.startswith("_"):
                payload[key] = sanitize_log_value(key, val)

        if record.exc_info:
            payload["exception"] = sanitize_log_string(self.formatException(record.exc_info))

        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(level: str = "INFO", use_json: bool = True) -> None:
    """Configure root application logger with redaction filter."""
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    handler = logging.StreamHandler()
    handler.addFilter(SensitiveDataFilter())
    if use_json:
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))

    root_logger.handlers.clear()
    root_logger.addHandler(handler)
