"""Canonicalisation used for risk fingerprints.

There is exactly one implementation of the fingerprint formula. BE-04 (secret
engine de-duplication) and BE-05 (authoritative aggregation) must both call
:func:`build_fingerprint` instead of computing their own identity, otherwise the
same secret could be deducted twice.

The fingerprint is intentionally independent of:
* severity / confidence (same risk, re-graded, keeps identity)
* line numbers and scan order
* the producing engine's rule id (normalised to a rule *family*)
"""

from __future__ import annotations

import hashlib
import re

from app.domain.enums import RiskCategory

#: Engine prefixes stripped before building a rule family.
_ENGINE_PREFIXES: tuple[str, ...] = (
    "gitleaks.",
    "gitleaks:",
    "gitleaks-",
    "custom.",
    "custom:",
    "builtin.",
    "builtin:",
    "heuristic.",
)

_NON_ALNUM = re.compile(r"[^a-z0-9]+")
FINGERPRINT_LENGTH = 32


def canonical_path(path: str | None) -> str:
    """Normalise a repository-relative path (POSIX, no leading ``./``)."""
    if not path:
        return ""
    value = path.strip().replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.strip("/")


def canonical_rule_family(rule_id: str) -> str:
    """Map engine specific rule ids to a shared, lowercase family name."""
    value = rule_id.strip().lower()
    for prefix in _ENGINE_PREFIXES:
        if value.startswith(prefix):
            value = value[len(prefix) :]
            break
    return _NON_ALNUM.sub("-", value).strip("-")


def normalized_evidence_identity(
    *,
    evidence_hash: str | None = None,
    normalized_snippet: str | None = None,
    path: str | None = None,
) -> str:
    """Build the fourth fingerprint component.

    Precedence is deliberate: a redacted secret hash is the strongest identity,
    then a normalised snippet, then the path alone (missing-file findings).
    """
    if evidence_hash:
        return f"h:{evidence_hash.lower()}"
    if normalized_snippet:
        digest = hashlib.sha256(normalized_snippet.strip().encode("utf-8")).hexdigest()[:16]
        return f"s:{digest}"
    if path:
        digest = hashlib.sha256(canonical_path(path).encode("utf-8")).hexdigest()[:16]
        return f"p:{digest}"
    return "n:none"


def build_fingerprint(
    *,
    category: RiskCategory | str,
    rule_family: str,
    path: str | None,
    evidence_identity: str,
) -> str:
    """Deterministic 32 hex character fingerprint."""
    category_value = category.value if isinstance(category, RiskCategory) else str(category)
    material = "|".join(
        (
            category_value.upper(),
            canonical_rule_family(rule_family),
            canonical_path(path),
            evidence_identity,
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:FINGERPRINT_LENGTH]


__all__ = [
    "FINGERPRINT_LENGTH",
    "build_fingerprint",
    "canonical_path",
    "canonical_rule_family",
    "normalized_evidence_identity",
]
