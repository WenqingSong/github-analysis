"""Text detection, decoding and newline normalisation for snapshots.

Extensions alone are not enough: repositories contain extension-less scripts,
``Dockerfile`` variants, committed ``.env`` files and loosely named config
files. Detection therefore combines a filename/extension hint with a content
sniff of the first bytes. Everything here is pure and allocation bounded.
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass
from typing import Final

#: Number of leading bytes inspected when sniffing an unknown file.
SNIFF_BYTES: Final[int] = 8192

#: Ordered by specificity: UTF-32 LE/BE BOMs start with the UTF-16 LE BOM.
_BOMS: Final[tuple[tuple[bytes, str], ...]] = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)

_ALLOWED_CONTROL: Final[frozenset[int]] = frozenset({0x09, 0x0A, 0x0C, 0x0D})
#: Maximum share of control characters tolerated in textual content.
_MAX_CONTROL_RATIO: Final[float] = 0.02
_MIN_PRINTABLE_RATIO: Final[float] = 0.95


@dataclass(frozen=True, slots=True)
class TextDetection:
    """Outcome of sniffing a byte prefix."""

    is_text: bool
    encoding: str | None


BINARY = TextDetection(False, None)


def _printable_ratio(text: str) -> float:
    if not text:
        return 1.0
    printable = sum(1 for char in text if char.isprintable() or char in "\n\r\t\f\b")
    return printable / len(text)


def _control_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    controls = sum(
        1 for byte in data if (byte < 0x20 and byte not in _ALLOWED_CONTROL) or 0x7F <= byte <= 0x9F
    )
    return controls / len(data)


def _decode_prefix(data: bytes, encoding: str) -> str:
    """Decode a truncated prefix without failing on a split trailing character."""
    decoder = codecs.getincrementaldecoder(encoding)("strict")
    return decoder.decode(data, False)


def _sniff_bomless_utf16(sample: bytes) -> str | None:
    if len(sample) < 4:
        return None
    even_nuls = sample[0::2].count(0)
    odd_nuls = sample[1::2].count(0)
    half = len(sample) / 2
    if odd_nuls >= half * 0.6 and even_nuls <= half * 0.1:
        candidate = "utf-16-le"
    elif even_nuls >= half * 0.6 and odd_nuls <= half * 0.1:
        candidate = "utf-16-be"
    else:
        return None
    try:
        decoded = _decode_prefix(sample, candidate)
    except UnicodeDecodeError:
        return None
    return candidate if _printable_ratio(decoded) >= _MIN_PRINTABLE_RATIO else None


def detect_text(head: bytes) -> TextDetection:
    """Classify a leading byte sample as text (with encoding) or binary."""
    if not head:
        return TextDetection(True, "utf-8")

    for bom, encoding in _BOMS:
        if head.startswith(bom):
            return TextDetection(True, encoding)

    if b"\x00" in head:
        encoding = _sniff_bomless_utf16(head[:4096])
        return TextDetection(True, encoding) if encoding else BINARY

    try:
        _decode_prefix(head, "utf-8")
    except UnicodeDecodeError:
        pass
    else:
        return TextDetection(True, "utf-8")

    if _control_ratio(head) <= _MAX_CONTROL_RATIO:
        try:
            decoded = head.decode("latin-1")
        except UnicodeDecodeError:  # pragma: no cover - latin-1 cannot fail
            return BINARY
        if _printable_ratio(decoded) >= _MIN_PRINTABLE_RATIO:
            return TextDetection(True, "latin-1")
    return BINARY


#: Prefix of ``FileEntry.read_error`` values that mark undecodable text.
DECODE_ERROR_PREFIX: Final[str] = "decode_error:"


def check_decodable(data: bytes, encoding: str | None, *, truncated: bool) -> str | None:
    """Return a short error label when ``data`` is not valid for ``encoding``.

    Only the byte offset is reported: the offending bytes are file content and
    must never reach a log line or an error message.
    """
    resolved = encoding or "utf-8"
    try:
        decoder = codecs.getincrementaldecoder(resolved)
        decoder(errors="strict").decode(data, final=not truncated)
    except UnicodeDecodeError as exc:
        return f"{DECODE_ERROR_PREFIX} {type(exc).__name__} at byte {exc.start}"
    except LookupError:
        return f"{DECODE_ERROR_PREFIX} unknown encoding"
    return None


def normalize_newlines(text: str) -> str:
    """Normalise CRLF/CR to ``\\n`` and drop a decoded BOM character."""
    if text.startswith("\ufeff"):
        text = text[1:]
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text


def decode_bytes(data: bytes, encoding: str | None) -> str:
    """Decode ``data`` using ``encoding`` (or a sniffed guess), never raising."""
    resolved = encoding
    if not resolved:
        resolved = detect_text(data[:SNIFF_BYTES]).encoding or "utf-8"
    try:
        text = data.decode(resolved, errors="replace")
    except LookupError:
        text = data.decode("utf-8", errors="replace")
    return normalize_newlines(text)


def count_lines(text: str) -> int:
    """Number of logical lines in already normalised text."""
    if not text:
        return 0
    total = text.count("\n")
    if not text.endswith("\n"):
        total += 1
    return total


__all__ = [
    "BINARY",
    "DECODE_ERROR_PREFIX",
    "SNIFF_BYTES",
    "TextDetection",
    "check_decodable",
    "count_lines",
    "decode_bytes",
    "detect_text",
    "normalize_newlines",
]
