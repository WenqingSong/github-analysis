"""Rule canonicalisation and (BE-05) aggregation.

``canonical.py`` is the single implementation of the risk fingerprint formula.
"""

from __future__ import annotations

from app.domain.rules.canonical import (
    FINGERPRINT_LENGTH,
    build_fingerprint,
    canonical_path,
    canonical_rule_family,
    normalized_evidence_identity,
)

__all__ = [
    "FINGERPRINT_LENGTH",
    "build_fingerprint",
    "canonical_path",
    "canonical_rule_family",
    "normalized_evidence_identity",
]
