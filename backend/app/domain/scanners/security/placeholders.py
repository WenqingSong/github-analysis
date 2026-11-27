"""Placeholder, reference and entropy heuristics for the security rules.

A keyword such as ``sk-``, ``AKID`` or ``Bearer`` is never sufficient evidence:
the value must also look like a real, high-entropy literal. Keeping the policy
in one module guarantees every rule rejects the same non-credentials
(placeholders, empty values, environment references, function calls, type
annotations).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Final

REDACTED: Final[str] = "<REDACTED>"

#: Minimal Shannon entropy for a value to be considered a literal credential.
MIN_ENTROPY: Final[float] = 2.5

_REFERENCE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\$\{[^}\n]{1,120}\}"),
    re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*"),
    re.compile(r"\{\{[^}\n]{1,120}\}\}"),
    re.compile(r"%[A-Za-z_][A-Za-z0-9_]*%"),
    re.compile(r"<[^>\n]{1,120}>"),
    re.compile(r"\[[A-Za-z_][A-Za-z0-9_]*\]"),
    re.compile(
        r"(?i)\b(?:os\.getenv|os\.environ|getenv|process\.env|env\[|system\.getenv|"
        r"os\.Getenv|getpass|keyring|secretsmanager|secretmanager|vault)\b"
    ),
)
_CALL_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][\w.]*\s*\(")
_ATTRIBUTE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)^(?:self|cls|settings|config|conf|options|os|sys|process|env|request|"
    r"kwargs|params|payload|data|body|form)\."
)
_ENV_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_PLACEHOLDER_SEGMENT: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:example|sample|placeholder|dummy|changeme|change_me|"
    r"redacted|your(?:[_-][a-z0-9]+)*|x{3,})(?:[^a-z0-9]|$)"
)
_PLACEHOLDER_WORDS: Final[frozenset[str]] = frozenset(
    {
        "",
        "null",
        "none",
        "nil",
        "undefined",
        "true",
        "false",
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "token",
        "key",
        "apikey",
        "api_key",
        "api-key",
        "bearer",
        "authorization",
        "string",
        "str",
        "bytes",
        "text",
        "bool",
        "int",
        "float",
        "optional",
        "secretstr",
        "redacted",
        "********",
    }
)
_TYPE_WORDS: Final[frozenset[str]] = frozenset(
    {
        "str",
        "int",
        "float",
        "bool",
        "bytes",
        "string",
        "text",
        "optional",
        "secretstr",
        "none",
        "null",
        "undefined",
        "true",
        "false",
        "any",
        "object",
    }
)


def strip_literal(value: str) -> str:
    """Remove one layer of quotes and trailing statement punctuation."""
    text = value.strip().rstrip(";,)]}")
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'`":
        text = text[1:-1].strip()
    return text


def looks_like_expression(value: str) -> bool:
    """True for function calls, attribute chains and environment lookups."""
    text = value.strip()
    if not text:
        return False
    if _CALL_PATTERN.match(text):
        return True
    if _ATTRIBUTE_PATTERN.match(text):
        return True
    if _ENV_NAME_PATTERN.fullmatch(text):
        return True
    return text.lower() in _TYPE_WORDS


def is_env_reference(value: str) -> bool:
    """True when the value is an indirection rather than a literal."""
    text = value.strip()
    if not text:
        return False
    return any(pattern.search(text) for pattern in _REFERENCE_PATTERNS)


def is_placeholder(value: str) -> bool:
    text = strip_literal(value)
    if not text:
        return True
    lowered = text.lower()
    if lowered in _PLACEHOLDER_WORDS:
        return True
    if set(text) <= set("xX*.-_ 0Oo"):
        return True
    if text[0] in "${%<[{" or text[-1] in "}>":
        return True
    if is_env_reference(text):
        return True
    return bool(_PLACEHOLDER_SEGMENT.search(text))


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_literal_secret(
    value: str,
    *,
    min_length: int = 8,
    min_entropy: float = MIN_ENTROPY,
) -> bool:
    """Final gate shared by every credential rule."""
    text = strip_literal(value)
    if len(text) < min_length:
        return False
    if is_placeholder(text) or looks_like_expression(text):
        return False
    return shannon_entropy(text) >= min_entropy


def has_letter_and_digit(value: str) -> bool:
    return any(char.isalpha() for char in value) and any(char.isdigit() for char in value)


def mask_span(line: str, start: int, end: int) -> str:
    """Replace ``line[start:end]`` with a marker without copying the secret."""
    safe_start = max(0, min(start, len(line)))
    safe_end = max(safe_start, min(end, len(line)))
    return f"{line[:safe_start]}{REDACTED}{line[safe_end:]}"


__all__ = [
    "MIN_ENTROPY",
    "REDACTED",
    "has_letter_and_digit",
    "is_env_reference",
    "is_literal_secret",
    "is_placeholder",
    "looks_like_expression",
    "mask_span",
    "shannon_entropy",
    "strip_literal",
]
