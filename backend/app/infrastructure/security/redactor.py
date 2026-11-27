"""HMAC based redaction used by the security scanners (GAP-013).

The global logging filter (:mod:`app.core.logging`) is intentionally
conservative.  This redactor is the stronger, domain-aware layer required
before an ``Evidence`` snippet or a diagnostic message leaves the security
module:

* HMAC-SHA256 with ``EVIDENCE_HMAC_KEY`` for evidence correlation
  (irreversible; 32 hex characters);
* pattern based scrubbing of the credential families BE-04 detects, including
  quoted assignments and URI user-info that the logging filter does not cover;
* no state, no I/O, thread-safe (every call creates its own HMAC object).
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Final

from app.core.config import Settings
from app.core.logging import redact_text

REDACTED: Final[str] = "<REDACTED>"
HASH_HEX_LENGTH: Final[int] = 32

_PRIVATE_KEY_BLOCK: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
    r"-----END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----"
)
_TENCENT_ID: Final[re.Pattern[str]] = re.compile(r"(?<![A-Za-z0-9])AKID[A-Za-z0-9]{20,40}")
_OPENAI_KEY: Final[re.Pattern[str]] = re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}")
_GITHUB_FINE_GRAINED: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}"
)
_GITHUB_TOKEN: Final[re.Pattern[str]] = re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}")
_BEARER: Final[re.Pattern[str]] = re.compile(r"(?i)\b(Bearer)\s+([A-Za-z0-9\-._~+/]{8,}={0,3})")
_URI_USERINFO: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b([a-z][a-z0-9+.\-]*://[^:/\s'\"]*:)([^@\s'\"]{1,200})(@)"
)
_ASSIGNMENT: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(?P<key>[A-Za-z0-9_.-]*"
    r"(?:token|secret|password|passwd|pwd|api[_-]?key|authorization|credential)"
    r"[A-Za-z0-9_.-]*)"
    r"(?P<keyquote>[\"']?)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<quote>[\"']?)"
    r"(?P<value>[^\s\"',;}\]]{3,})"
    r"(?P=quote)"
)

_REDACTORS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_PRIVATE_KEY_BLOCK, "<REDACTED-PRIVATE-KEY>"),
    (_TENCENT_ID, REDACTED),
    (_OPENAI_KEY, REDACTED),
    (_GITHUB_FINE_GRAINED, REDACTED),
    (_GITHUB_TOKEN, REDACTED),
)


def _redact_bearer(match: re.Match[str]) -> str:
    return f"{match.group(1)} {REDACTED}"


def _redact_uri(match: re.Match[str]) -> str:
    return f"{match.group(1)}{REDACTED}{match.group(3)}"


def _redact_assignment(match: re.Match[str]) -> str:
    return (
        f"{match.group('key')}{match.group('keyquote')}{match.group('sep')}"
        f"{match.group('quote')}{REDACTED}{match.group('quote')}"
    )


class HmacRedactor:
    """Concrete :class:`~app.domain.ports.Redactor` implementation."""

    __slots__ = ("_hash_length", "_key")

    def __init__(self, key: bytes | str, *, hash_length: int = HASH_HEX_LENGTH) -> None:
        raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
        if not raw:
            raise ValueError("EVIDENCE_HMAC_KEY must not be empty")
        self._key = raw
        self._hash_length = max(16, min(64, hash_length))

    @classmethod
    def from_settings(cls, settings: Settings) -> HmacRedactor:
        return cls(settings.evidence_hmac_key_bytes)

    def hash_secret(self, value: str) -> str:
        material = (value or "").encode("utf-8", "replace")
        digest = hmac.new(self._key, material, hashlib.sha256).hexdigest()
        return digest[: self._hash_length]

    def redact(self, text: str) -> str:
        if not text:
            return text
        # Specific value patterns run first: the conservative logging filter
        # would otherwise replace "Bearer" alone and leave the token behind.
        scrubbed = text
        for pattern, replacement in _REDACTORS:
            scrubbed = pattern.sub(replacement, scrubbed)
        scrubbed = _BEARER.sub(_redact_bearer, scrubbed)
        scrubbed = _URI_USERINFO.sub(_redact_uri, scrubbed)
        scrubbed = _ASSIGNMENT.sub(_redact_assignment, scrubbed)
        return redact_text(scrubbed)

    def __repr__(self) -> str:  # never expose the key
        return f"HmacRedactor(hash_length={self._hash_length})"


__all__ = ["HASH_HEX_LENGTH", "REDACTED", "HmacRedactor"]
