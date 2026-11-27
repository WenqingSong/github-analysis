"""Custom credential detectors (SEC-001 … SEC-009).

Every detector follows the same contract:

1. find a *candidate* span with a narrow regular expression;
2. reject placeholders, environment references, expressions and low-entropy
   values through :mod:`app.domain.scanners.security.placeholders`;
3. hash the literal with the injected :class:`~app.domain.ports.Redactor`
   before the value can leave this module;
4. build a snippet by masking the exact span (never by copying the raw line),
   then run the redactor over the result as a second line of defence.

Detectors never log, never persist and never return the raw value.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.domain.enums import Confidence, Severity
from app.domain.ports.support import Redactor
from app.domain.scanners.security.context import FileFlags, classify_file
from app.domain.scanners.security.placeholders import (
    REDACTED,
    has_letter_and_digit,
    is_literal_secret,
    is_placeholder,
    mask_span,
    shannon_entropy,
)
from app.domain.scanners.security.rules import (
    SEC_001_OPENAI_KEY,
    SEC_002_TENCENT_SECRET_ID,
    SEC_003_AWS_CREDENTIAL,
    SEC_004_GITHUB_TOKEN,
    SEC_005_BEARER_TOKEN,
    SEC_006_PRIVATE_KEY,
    SEC_008_DB_PASSWORD,
    SEC_009_DB_CONNECTION_STRING,
)

MAX_SNIPPET = 300
MAX_LINE_LENGTH = 8000


@dataclass(frozen=True, slots=True)
class Candidate:
    """One validated custom-rule hit. Carries only redacted material."""

    rule_id: str
    family: str
    path: str
    start_line: int
    end_line: int
    start_column: int
    end_column: int
    secret_hash: str
    severity: Severity
    confidence: Confidence
    snippet: str
    entropy: float


@dataclass(frozen=True, slots=True)
class FileContext:
    path: str
    text: str
    lines: tuple[str, ...]
    flags: FileFlags


@dataclass(frozen=True, slots=True)
class _Hit:
    rule_id: str
    family: str
    start: int
    end: int
    token: str
    severity: Severity
    confidence: Confidence


# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------
_OPENAI_RE = re.compile(r"(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,200}")
_TENCENT_RE = re.compile(r"(?<![A-Za-z0-9])AKID[A-Za-z0-9]{28,40}(?![A-Za-z0-9])")
_AWS_KEY_RE = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![A-Z0-9])")
_AWS_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:aws[_-]?)?secret[_-]?access[_-]?key[\"']?\s*[:=]\s*[\"']?"
    r"([A-Za-z0-9/+=]{40})"
)
_GITHUB_RE = re.compile(
    r"(?<![A-Za-z0-9_])((?:gh[pousr]_[A-Za-z0-9]{36})|(?:github_pat_[A-Za-z0-9_]{82}))"
    r"(?![A-Za-z0-9_])"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{16,}={0,3})")
_BEARER_FIELD_RE = re.compile(
    r"(?i)\bbearer[_-]?token\b\s*[:=]\s*[\"']?([A-Za-z0-9\-._~+/]{16,}={0,3})"
)
_PEM_RE = re.compile(
    r"-----BEGIN (?P<kind>(?:[A-Z0-9]+ )*)PRIVATE KEY(?: BLOCK)?-----(?P<body>.*?)"
    r"-----END (?P=kind)PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL,
)
_DB_KEYWORD = re.compile(
    r"(?i)\b(?:database|db|postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|oracle|redis|"
    r"mongo(?:db)?|jdbc|datasource|connection[ _-]?string)\b"
)
_DB_PASSWORD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"(?P<key>(?:[A-Za-z0-9]+[._-]){0,5}(?:pass(?:word|wd)?|pwd))[\"']?"
    r"\s*(?P<op>:=|=|:)\s*"
    r"(?P<value>\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|[^\s#;,'\"}]{0,200})"
)
_DB_URI_RE = re.compile(
    r"(?i)(?<![\w+])"
    r"(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|"
    r"mssql|sqlserver|oracle|clickhouse)://"
    r"(?P<userinfo>[^@\s/'\"`]{1,200})@(?P<host>[^\s/'\"`]{1,200})"
)
_DB_URI_QUERY_RE = re.compile(r"(?i)[?&;](?:password|pwd)=([^&\s'\"#]{3,200})")
_BASE64_BODY_RE = re.compile(r"[A-Za-z0-9+/=]+")


def build_context(path: str, text: str) -> FileContext:
    return FileContext(
        path=path,
        text=text,
        lines=tuple(text.split("\n")),
        flags=classify_file(path),
    )


def detect_candidates(context: FileContext, redactor: Redactor) -> list[Candidate]:
    """Return every custom-rule hit for one text file."""
    candidates: list[Candidate] = []
    private_key_spans: list[tuple[int, int]] = []

    for match in _PEM_RE.finditer(context.text):
        hit = _private_key_candidate(context, match, redactor)
        if hit is not None:
            candidates.append(hit)
            private_key_spans.append((hit.start_line, hit.end_line))

    for line_number, line in enumerate(context.lines, start=1):
        if not line or len(line) < 8:
            continue
        if len(line) > MAX_LINE_LENGTH:
            line = line[:MAX_LINE_LENGTH]
        if _inside_private_key(line_number, private_key_spans):
            continue
        hits = _line_hits(line)
        for hit in _deduplicate(hits):
            candidate = _to_candidate(context, line_number, line, hit, redactor)
            if candidate is not None:
                candidates.append(candidate)

    candidates.sort(key=lambda item: (item.start_line, item.start_column, item.rule_id))
    return candidates


# ---------------------------------------------------------------------------
# Line level detectors
# ---------------------------------------------------------------------------
def _line_hits(line: str) -> list[_Hit]:
    hits: list[_Hit] = []
    hits.extend(_openai_hits(line))
    hits.extend(_tencent_hits(line))
    hits.extend(_aws_hits(line))
    hits.extend(_github_hits(line))
    hits.extend(_bearer_hits(line))
    hits.extend(_db_password_hits(line))
    hits.extend(_db_uri_hits(line))
    return hits


def _openai_hits(line: str) -> list[_Hit]:
    hits: list[_Hit] = []
    for match in _OPENAI_RE.finditer(line):
        token = match.group(0)
        body = token[3:]
        if len(body) < 20 or not has_letter_and_digit(body):
            continue
        if not is_literal_secret(token, min_length=24, min_entropy=3.2):
            continue
        hits.append(
            _Hit(
                SEC_001_OPENAI_KEY,
                "openai-api-key",
                match.start(),
                match.end(),
                token,
                Severity.CRITICAL,
                Confidence.HIGH,
            )
        )
    return hits


def _tencent_hits(line: str) -> list[_Hit]:
    hits: list[_Hit] = []
    for match in _TENCENT_RE.finditer(line):
        token = match.group(0)
        if not has_letter_and_digit(token[4:]):
            continue
        if not is_literal_secret(token, min_length=32, min_entropy=3.0):
            continue
        hits.append(
            _Hit(
                SEC_002_TENCENT_SECRET_ID,
                "tencent-cloud-secret-id",
                match.start(),
                match.end(),
                token,
                Severity.CRITICAL,
                Confidence.HIGH,
            )
        )
    return hits


def _aws_hits(line: str) -> list[_Hit]:
    hits: list[_Hit] = []
    for match in _AWS_KEY_RE.finditer(line):
        token = match.group(0)
        if "EXAMPLE" in token.upper():
            # Mirrors the Gitleaks server-side allowlist for documentation keys.
            continue
        if not is_literal_secret(token, min_length=20, min_entropy=2.5):
            continue
        hits.append(
            _Hit(
                SEC_003_AWS_CREDENTIAL,
                "aws-access-token",
                match.start(),
                match.end(),
                token,
                Severity.CRITICAL,
                Confidence.HIGH,
            )
        )
    for match in _AWS_SECRET_RE.finditer(line):
        token = match.group(1)
        if "EXAMPLE" in token.upper():
            continue
        if not is_literal_secret(token, min_length=40, min_entropy=3.5):
            continue
        hits.append(
            _Hit(
                SEC_003_AWS_CREDENTIAL,
                "aws-secret-access-key",
                match.start(1),
                match.end(1),
                token,
                Severity.CRITICAL,
                Confidence.HIGH,
            )
        )
    return hits


def _github_hits(line: str) -> list[_Hit]:
    hits: list[_Hit] = []
    for match in _GITHUB_RE.finditer(line):
        token = match.group(1)
        if not is_literal_secret(token, min_length=40, min_entropy=3.0):
            continue
        hits.append(
            _Hit(
                SEC_004_GITHUB_TOKEN,
                "github-token",
                match.start(1),
                match.end(1),
                token,
                Severity.CRITICAL,
                Confidence.HIGH,
            )
        )
    return hits


def _bearer_hits(line: str) -> list[_Hit]:
    hits: list[_Hit] = []
    for pattern in (_BEARER_RE, _BEARER_FIELD_RE):
        for match in pattern.finditer(line):
            token = match.group(1)
            if not is_literal_secret(token, min_length=16, min_entropy=3.0):
                continue
            hits.append(
                _Hit(
                    SEC_005_BEARER_TOKEN,
                    "hardcoded-bearer-token",
                    match.start(1),
                    match.end(1),
                    token,
                    Severity.HIGH,
                    Confidence.HIGH,
                )
            )
    return hits


def _db_password_hits(line: str) -> list[_Hit]:
    hits: list[_Hit] = []
    for match in _DB_PASSWORD_RE.finditer(line):
        key = match.group("key")
        raw_value = match.group("value")
        value_start, value_end = _value_span(raw_value, match.start("value"), match.end("value"))
        token = line[value_start:value_end]
        if not token:
            continue
        lowered_key = key.lower()
        if not _db_context(lowered_key, line):
            continue
        if "://" in token or "@" in token:
            # Connection strings are SEC-009's job; do not double report.
            continue
        if "://" in line and re.search(r"[?&;][A-Za-z0-9_.-]*$", line[: match.start()]):
            # ``?password=`` inside a connection string belongs to SEC-009.
            continue
        if not is_literal_secret(token, min_length=3, min_entropy=2.0):
            continue
        confidence = Confidence.HIGH if _key_has_db_context(lowered_key) else Confidence.MEDIUM
        hits.append(
            _Hit(
                SEC_008_DB_PASSWORD,
                "plaintext-db-password",
                value_start,
                value_end,
                token,
                Severity.HIGH,
                confidence,
            )
        )
    return hits


def _db_uri_hits(line: str) -> list[_Hit]:
    hits: list[_Hit] = []
    for match in _DB_URI_RE.finditer(line):
        userinfo = match.group("userinfo")
        user, separator, password = userinfo.partition(":")
        if not separator or not password:
            continue
        if (user and is_placeholder(user)) or is_placeholder(password):
            continue
        if not is_literal_secret(password, min_length=3, min_entropy=2.0):
            continue
        password_start = match.start("userinfo") + len(user) + 1
        password_end = password_start + len(password)
        severity = (
            Severity.CRITICAL
            if len(password) >= 12 and shannon_entropy(password) >= 3.0
            else Severity.HIGH
        )
        hits.append(
            _Hit(
                SEC_009_DB_CONNECTION_STRING,
                "database-connection-string",
                password_start,
                password_end,
                password,
                severity,
                Confidence.HIGH,
            )
        )
    if "://" not in line:
        return hits
    for match in _DB_URI_QUERY_RE.finditer(line):
        password = match.group(1)
        if not is_literal_secret(password, min_length=3, min_entropy=2.0):
            continue
        severity = (
            Severity.CRITICAL
            if len(password) >= 12 and shannon_entropy(password) >= 3.0
            else Severity.HIGH
        )
        hits.append(
            _Hit(
                SEC_009_DB_CONNECTION_STRING,
                "database-connection-string",
                match.start(1),
                match.end(1),
                password,
                severity,
                Confidence.HIGH,
            )
        )
    return hits


# ---------------------------------------------------------------------------
# Whole text detector
# ---------------------------------------------------------------------------
def _private_key_candidate(
    context: FileContext,
    match: re.Match[str],
    redactor: Redactor,
) -> Candidate | None:
    body = match.group("body")
    compact = re.sub(r"\s+", "", body)
    if len(compact) < 100:
        return None
    if not _BASE64_BODY_RE.fullmatch(compact):
        return None
    if any(marker in compact.upper() for marker in ("EXAMPLE", "REDACTED", "PLACEHOLDER")):
        return None
    if shannon_entropy(compact) < 4.0:
        return None

    start_line = context.text.count("\n", 0, match.start()) + 1
    end_line = context.text.count("\n", 0, match.end()) + 1
    header = context.lines[start_line - 1].strip() if start_line <= len(context.lines) else ""
    snippet = f"{header} [redacted private key body]".strip()
    return _build_candidate(
        context=context,
        rule_id=SEC_006_PRIVATE_KEY,
        family="private-key",
        start_line=start_line,
        end_line=end_line,
        start_column=0,
        end_column=len(header),
        token=compact,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        snippet=snippet,
        redactor=redactor,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _to_candidate(
    context: FileContext,
    line_number: int,
    line: str,
    hit: _Hit,
    redactor: Redactor,
) -> Candidate | None:
    snippet = mask_span(line.strip(), _adjusted_start(line, hit), _adjusted_end(line, hit))
    return _build_candidate(
        context=context,
        rule_id=hit.rule_id,
        family=hit.family,
        start_line=line_number,
        end_line=line_number,
        start_column=hit.start,
        end_column=hit.end,
        token=hit.token,
        severity=hit.severity,
        confidence=_adjust_confidence(hit.confidence, context.flags),
        snippet=snippet,
        redactor=redactor,
    )


def _build_candidate(
    *,
    context: FileContext,
    rule_id: str,
    family: str,
    start_line: int,
    end_line: int,
    start_column: int,
    end_column: int,
    token: str,
    severity: Severity,
    confidence: Confidence,
    snippet: str,
    redactor: Redactor,
) -> Candidate:
    redacted_snippet = redactor.redact(snippet)[:MAX_SNIPPET].strip() or REDACTED
    return Candidate(
        rule_id=rule_id,
        family=family,
        path=context.path,
        start_line=start_line,
        end_line=end_line,
        start_column=start_column,
        end_column=end_column,
        secret_hash=redactor.hash_secret(token),
        severity=severity,
        confidence=confidence,
        snippet=redacted_snippet,
        entropy=round(shannon_entropy(token), 4),
    )


def _adjusted_start(line: str, hit: _Hit) -> int:
    leading = len(line) - len(line.lstrip())
    return max(0, hit.start - leading)


def _adjusted_end(line: str, hit: _Hit) -> int:
    leading = len(line) - len(line.lstrip())
    trailing = len(line.rstrip())
    return max(0, min(hit.end - leading, trailing - leading))


def _adjust_confidence(confidence: Confidence, flags: FileFlags) -> Confidence:
    if not flags.is_low_signal_context:
        return confidence
    if confidence is Confidence.HIGH:
        return Confidence.MEDIUM
    return confidence


def _value_span(raw: str, start: int, end: int) -> tuple[int, int]:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'`":
        return start + 1, end - 1
    return start, end


def _key_has_db_context(key: str) -> bool:
    return bool(_DB_KEYWORD.search(re.sub(r"[._-]+", " ", key)))


def _db_context(key: str, line: str) -> bool:
    return _key_has_db_context(key) or bool(_DB_KEYWORD.search(line))


def _inside_private_key(line_number: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= line_number <= end for start, end in spans)


def _deduplicate(hits: list[_Hit]) -> list[_Hit]:
    ordered = sorted(hits, key=lambda hit: (hit.start, -(hit.end - hit.start)))
    kept: list[_Hit] = []
    for hit in ordered:
        if any(hit.start < other.end and other.start < hit.end for other in kept):
            continue
        kept.append(hit)
    return kept


__all__ = ["MAX_SNIPPET", "Candidate", "FileContext", "build_context", "detect_candidates"]
