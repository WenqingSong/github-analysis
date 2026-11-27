"""Structured JSON logging with request correlation and secret scrubbing."""

from __future__ import annotations

import json
import logging
import re
import sys
from contextvars import ContextVar, Token
from datetime import datetime, timezone
from typing import Any, Final

_REQUEST_ID: Final[ContextVar[str]] = ContextVar("repolens_request_id", default="")

#: Patterns applied to every log record. Keep them conservative: false positives
#: only cost readability, false negatives leak secrets.
_SECRET_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"(?i)\b(gh[pousr]_[A-Za-z0-9]{16,})\b"),
    re.compile(r"(?i)\b(AKIA[0-9A-Z]{16})\b"),
    re.compile(r"(?i)\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    re.compile(r"(?i)\b(sk-[A-Za-z0-9]{16,})\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(
        r"(?i)\b([A-Za-z0-9_.-]*"
        r"(?:token|secret|password|passwd|api[_-]?key|authorization)"
        r"[A-Za-z0-9_.-]*)"
        r"(\s*[:=]\s*)"
        r"([^\s,;'\"}]{4,})"
    ),
)

_REDACTED: Final[str] = "<REDACTED>"


def redact_text(text: str) -> str:
    """Scrub likely secrets from arbitrary text (logs, error messages)."""
    if not text:
        return text
    scrubbed = text
    for pattern in _SECRET_PATTERNS:
        if pattern.groups == 3:  # assignment style pattern keeps the key name
            scrubbed = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", scrubbed)
        else:
            scrubbed = pattern.sub(_REDACTED, scrubbed)
    return scrubbed


def set_request_id(request_id: str) -> Token[str]:
    return _REQUEST_ID.set(request_id)


def reset_request_id(token: Token[str]) -> None:
    _REQUEST_ID.reset(token)


def get_request_id() -> str:
    return _REQUEST_ID.get()


class RedactionFilter(logging.Filter):
    """Mutates the record message in place so handlers cannot bypass it."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - defensive
            return True
        record.msg = redact_text(message)
        record.args = ()
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        request_id = getattr(record, "request_id", None) or get_request_id()
        if request_id:
            payload["request_id"] = request_id
        extra = getattr(record, "context", None)
        if isinstance(extra, dict):
            payload.update({str(k): v for k, v in extra.items()})
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Idempotent logging setup for the API process."""
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactionFilter())

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level.upper())

    # uvicorn installs its own handlers; route them through ours.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers = []
        uvicorn_logger.propagate = True


__all__ = [
    "JsonFormatter",
    "RedactionFilter",
    "configure_logging",
    "get_request_id",
    "redact_text",
    "reset_request_id",
    "set_request_id",
]
