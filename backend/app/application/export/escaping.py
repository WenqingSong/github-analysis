"""Markdown escaping for untrusted report content.

Evidence snippets, finding titles and AI text are attacker controlled. They are
rendered as *inert text*:

* control characters are removed and newlines collapsed for inline contexts;
* dangerous URI schemes (``javascript:``, ``data:`` …) are neutralised;
* every Markdown/HTML metacharacter is backslash-escaped so no raw HTML, no
  link, no emphasis and no table break can be produced.

Numeric and version fields are validated by the domain models and are rendered
without escaping.
"""

from __future__ import annotations

import re
from typing import Final

MAX_INLINE_LENGTH: Final[int] = 2000
MAX_BLOCK_LENGTH: Final[int] = 20_000

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_NEWLINES = re.compile(r"\r\n|\r|\n")
_INLINE_WHITESPACE = re.compile(r"[ \t]{2,}")

#: Schemes that must never survive into an exported document.
_BLOCKED_SCHEMES = re.compile(r"(?i)\b(?:javascript|vbscript|data|file|jar|blob)\s*:")
#: Metacharacters that could start HTML, a link, emphasis, a table cell break
#: or a fenced block. ``-``/``+``/``#``/``.`` are safe because inline text never
#: starts a line (block text is rendered as a blockquote).
_MARKDOWN_SPECIALS = re.compile(r"([\\`*_{}\[\]()<>|~$!])")
_TRUNCATION = "..."


def _prepare(text: str, *, max_length: int) -> str:
    cleaned = _CONTROL_CHARS.sub(" ", text if isinstance(text, str) else str(text))
    cleaned = _BLOCKED_SCHEMES.sub("blocked-scheme ", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[: max(max_length - len(_TRUNCATION), 1)].rstrip() + _TRUNCATION
    return cleaned


def escape_inline(text: str, *, max_length: int = MAX_INLINE_LENGTH) -> str:
    """Escape one line of untrusted text for a paragraph or table cell."""
    cleaned = _NEWLINES.sub(" ", _prepare(text, max_length=max_length))
    cleaned = _INLINE_WHITESPACE.sub(" ", cleaned).strip()
    return _MARKDOWN_SPECIALS.sub(r"\\\1", cleaned)


def escape_cell(text: str, *, max_length: int = MAX_INLINE_LENGTH) -> str:
    """Escape text for a Markdown table cell (``|`` is already escaped)."""
    escaped = escape_inline(text, max_length=max_length)
    return escaped.replace("\n", " ")


def escape_blockquote(text: str, *, max_length: int = MAX_BLOCK_LENGTH) -> list[str]:
    """Render untrusted multi-line text as inert blockquote lines."""
    prepared = _prepare(text, max_length=max_length)
    lines = [line.strip() for line in _NEWLINES.split(prepared) if line.strip()]
    return [f"> {escape_inline(line)}" for line in lines]


def escape_code_literal(text: str) -> str:
    """Escape an untrusted value that is *not* wrapped in a code span."""
    return escape_inline(text, max_length=1024)


__all__ = [
    "MAX_BLOCK_LENGTH",
    "MAX_INLINE_LENGTH",
    "escape_blockquote",
    "escape_cell",
    "escape_code_literal",
    "escape_inline",
]
