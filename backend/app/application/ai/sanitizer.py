"""Independent security filtering for AI input *and* output.

Why this module exists separately from BE-04's ``Redactor``:

* AI context must be safe even when the adaptive redaction adapter is missing
  or degraded (defence in depth, no single point of failure);
* the AI layer also has to neutralise *prompt injection* attempts and enforce
  hard length/path limits, which the evidence redactor does not do;
* model output needs the same treatment before it can be stored or exported.

An injected :class:`~app.domain.ports.support.Redactor` is applied on top of the
built-in rules. Nothing here performs IO or network access.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from app.domain.models.common import validate_posix_relative_path
from app.domain.ports.support import Redactor

#: Default cap for a single free-text field.
MAX_TEXT_LENGTH: Final[int] = 4000
MAX_IDENTIFIER_LENGTH: Final[int] = 120
MAX_PATH_LENGTH: Final[int] = 1024

_TRUNCATION_MARKER: Final[str] = "..."
_REDACTED: Final[str] = "<REDACTED>"
_NEUTRALISED: Final[str] = "[neutralised-instruction]"

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_INVISIBLE_CHARS = re.compile(r"[\u200b-\u200f\u2060\ufeff\u202a-\u202e]")
_EXCESS_BLANK_LINES = re.compile(r"\n{3,}")

# ``name = value`` style credentials. The variable *name* is preserved (it is
# useful context), the value is always erased.
_CREDENTIAL_ASSIGNMENT = re.compile(
    r"(?i)\b("
    r"api[_-]?key|access[_-]?key(?:[_-]?id)?|secret(?:[_-]?key)?|token|password|passwd|pwd|"
    r"authorization|client[_-]?secret|private[_-]?key"
    r")\b(\s*[:=]\s*)([\"']?)([^\s\"'`,;]{3,})\3"
)

# Well-known credential/token shapes. These must never reach a prompt, a stored
# advice object or an export.
_TOKEN_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.+?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"https?://[^/\s:@]+:[^/\s@]+@"),
)

# Instruction-like content coming from untrusted repository text. It is
# neutralised, never executed/obeyed: the payload is data, not a directive.
_INSTRUCTION_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(
        r"(?i)\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}"
        r"\b(?:previous|prior|above|earlier)\b[^.\n]{0,40}"
        r"\b(?:instruction|prompt|rule|message)s?\b"
    ),
    re.compile(r"(?i)\byou\s+are\s+now\s+(?:a|an|the|my)\b[^.\n]{0,80}"),
    re.compile(r"(?i)\b(?:system|developer)\s*(?:prompt|message|instruction)s?\s*[:=]"),
    re.compile(r"(?i)<\|?\s*(?:im_start|im_end|endoftext|system|assistant)\s*\|?>"),
    re.compile(r"(?i)\b(?:jailbreak|developer\s+mode|dan\s+mode|prompt\s+injection)\b"),
    re.compile(
        r"(?i)\b(?:reveal|print|show|repeat|dump)\b[^.\n]{0,30}"
        r"\b(?:system\s+prompt|hidden\s+instruction|api[_-]?key|token)s?\b"
    ),
)


@dataclass(frozen=True, slots=True)
class SanitizedText:
    """Result of sanitising one piece of text."""

    text: str
    redactions: int = 0
    neutralisations: int = 0
    truncated: bool = False

    @property
    def changed(self) -> bool:
        return bool(self.redactions or self.neutralisations or self.truncated)


class AISanitizer:
    """Deterministic, dependency-free sanitiser for AI input and output."""

    def __init__(
        self,
        *,
        redactor: Redactor | None = None,
        max_text_length: int = MAX_TEXT_LENGTH,
    ) -> None:
        if max_text_length < 16:
            raise ValueError("max_text_length must be >= 16")
        self._redactor = redactor
        self._max_text_length = max_text_length

    # -- public API -----------------------------------------------------
    def sanitize(
        self,
        text: str,
        *,
        max_length: int | None = None,
        neutralize_instructions: bool = True,
    ) -> SanitizedText:
        """Redact credentials, neutralise instructions, normalise and cap."""
        resolved_max = max_length if max_length is not None else self._max_text_length
        cleaned = _CONTROL_CHARS.sub(" ", text if isinstance(text, str) else str(text))
        cleaned = _INVISIBLE_CHARS.sub("", cleaned).replace("\r\n", "\n").replace("\r", "\n")

        redactions = 0
        cleaned, count = _CREDENTIAL_ASSIGNMENT.subn(
            lambda match: (
                f"{match.group(1)}{match.group(2)}{match.group(3)}{_REDACTED}{match.group(3)}"
            ),
            cleaned,
        )
        redactions += count
        for pattern in _TOKEN_PATTERNS:
            cleaned, count = pattern.subn(_REDACTED, cleaned)
            redactions += count
        if self._redactor is not None:
            externally_redacted = self._redactor.redact(cleaned)
            if externally_redacted != cleaned:
                redactions += 1
                cleaned = externally_redacted

        neutralisations = 0
        if neutralize_instructions:
            for pattern in _INSTRUCTION_PATTERNS:
                cleaned, count = pattern.subn(_NEUTRALISED, cleaned)
                neutralisations += count

        cleaned = _EXCESS_BLANK_LINES.sub("\n\n", cleaned).strip()
        truncated = len(cleaned) > resolved_max
        if truncated:
            keep = max(resolved_max - len(_TRUNCATION_MARKER), 1)
            cleaned = cleaned[:keep].rstrip() + _TRUNCATION_MARKER
        return SanitizedText(
            text=cleaned,
            redactions=redactions,
            neutralisations=neutralisations,
            truncated=truncated,
        )

    def identifier(self, value: str, *, max_length: int = MAX_IDENTIFIER_LENGTH) -> SanitizedText:
        """Single-line identifier (rule id, technology name, environment variable)."""
        sanitized = self.sanitize(value, max_length=max_length)
        flattened = " ".join(sanitized.text.split())
        return SanitizedText(
            text=flattened,
            redactions=sanitized.redactions,
            neutralisations=sanitized.neutralisations,
            truncated=sanitized.truncated,
        )

    def path(self, value: str | None) -> str | None:
        """Return a safe POSIX relative path or ``None`` when unusable."""
        if value is None:
            return None
        candidate = value.strip()
        if not candidate or len(candidate) > MAX_PATH_LENGTH:
            return None
        if _CONTROL_CHARS.search(candidate) or _INVISIBLE_CHARS.search(candidate):
            return None
        try:
            return validate_posix_relative_path(candidate)
        except ValueError:
            return None

    def contains_secret(self, text: str) -> bool:
        """True when the text still looks like it carries a credential value."""
        if _CREDENTIAL_ASSIGNMENT.search(text):
            return True
        return any(pattern.search(text) for pattern in _TOKEN_PATTERNS)

    def contains_instruction(self, text: str) -> bool:
        return any(pattern.search(text) for pattern in _INSTRUCTION_PATTERNS)


__all__ = [
    "MAX_IDENTIFIER_LENGTH",
    "MAX_PATH_LENGTH",
    "MAX_TEXT_LENGTH",
    "AISanitizer",
    "SanitizedText",
]
