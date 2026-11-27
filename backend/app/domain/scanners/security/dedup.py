"""Cross-engine de-duplication (custom rules ↔ Gitleaks).

Responsibility boundary (CONTRACTS.md §7.3):

* this module merges findings *inside* the security scanner;
* BE-05 still performs the authoritative global merge by fingerprint.

Correlation never relies on the raw secret: Gitleaks runs with ``--redact``, so
the engine recovers a secret-derived HMAC from the source position when it can
and otherwise returns an opaque location hash.  Matching therefore uses:

1. the secret HMAC (strongest: same literal value);
2. the shared rule family plus the evidence line/range (same position);
3. for ``generic-api-key`` only, a unique custom candidate on the same line.

A match on the *file alone* is never sufficient, so two different credentials in
one file are never merged.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from app.domain.enums import Confidence, FindingSource, Severity
from app.domain.scanners.security.findings import FindingAccumulator
from app.domain.scanners.security.rules import RULES, SEC_010_GITLEAKS, RuleSpec


@dataclass(frozen=True, slots=True)
class EngineHit:
    """One Gitleaks match, already redacted and hashed by the engine."""

    rule_id: str
    family: str
    path: str
    start_line: int
    end_line: int
    secret_hash: str
    snippet: str
    severity: Severity
    confidence: Confidence
    entropy: float | None = None


@dataclass(slots=True)
class MergeReport:
    merged: int = 0
    unmatched: int = 0
    ambiguous: int = 0
    merged_engine_rules: set[str] = field(default_factory=set)
    standalone_engine_rules: set[str] = field(default_factory=set)


def merge_engine_hits(
    accumulators: Sequence[FindingAccumulator],
    hits: Iterable[EngineHit],
) -> tuple[list[FindingAccumulator], MergeReport]:
    """Merge engine hits into custom accumulators; return SEC-010 accumulators.

    The input accumulators are mutated in place (sources/evidence), which is
    safe because the scanner owns them for the duration of one scan.
    """
    report = MergeReport()
    by_hash: dict[tuple[str, str], list[FindingAccumulator]] = {}
    for accumulator in accumulators:
        if accumulator.identity.startswith("h:"):
            by_hash.setdefault((accumulator.path, accumulator.identity[2:]), []).append(accumulator)

    standalone: list[FindingAccumulator] = []
    standalone_index: dict[tuple[str, str, str], FindingAccumulator] = {}

    for hit in sorted(hits, key=lambda item: (item.path, item.start_line, item.rule_id)):
        target = _match_by_hash(by_hash, hit)
        if target is None:
            target = _match_by_position(accumulators, hit)
        if target is not None:
            _merge(target, hit)
            report.merged += 1
            report.merged_engine_rules.add(hit.rule_id)
            continue

        key = (hit.path, hit.family, hit.secret_hash.lower())
        existing = standalone_index.get(key)
        if existing is None:
            existing = _standalone(hit)
            standalone_index[key] = existing
            standalone.append(existing)
            by_hash.setdefault((hit.path, hit.secret_hash.lower()), []).append(existing)
        _merge(existing, hit)
        report.unmatched += 1
        report.standalone_engine_rules.add(hit.rule_id)

    return standalone, report


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------
def _match_by_hash(
    by_hash: dict[tuple[str, str], list[FindingAccumulator]],
    hit: EngineHit,
) -> FindingAccumulator | None:
    candidates = by_hash.get((hit.path, hit.secret_hash.lower()))
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    # Several custom rules found the same literal (e.g. a password also present
    # in a connection string).  Prefer the same family; otherwise stay
    # conservative and do not merge.
    exact = [item for item in candidates if item.family == hit.family]
    return exact[0] if len(exact) == 1 else None


def _match_by_position(
    accumulators: Sequence[FindingAccumulator],
    hit: EngineHit,
) -> FindingAccumulator | None:
    overlapping = [item for item in accumulators if item.path == hit.path and _overlaps(item, hit)]
    if not overlapping:
        return None
    same_family = [item for item in overlapping if item.family == hit.family]
    if len(same_family) == 1:
        return same_family[0]
    # generic-api-key is deliberately broad: a single custom candidate on the
    # line is the same value.  Two or more candidates are ambiguous.
    if hit.family == "generic-api-key" and len(overlapping) == 1:
        return overlapping[0]
    return None


def _overlaps(accumulator: FindingAccumulator, hit: EngineHit) -> bool:
    for evidence in accumulator.evidence:
        if evidence.start_line is None:
            continue
        end = evidence.end_line or evidence.start_line
        if evidence.start_line <= hit.end_line and hit.start_line <= end:
            return True
    return False


# ---------------------------------------------------------------------------
# Accumulators
# ---------------------------------------------------------------------------
def _merge(accumulator: FindingAccumulator, hit: EngineHit) -> None:
    accumulator.add_source(FindingSource.GITLEAKS, engine_rule=hit.rule_id)
    accumulator.raise_grading(hit.severity, hit.confidence)
    # A corroborating engine hit is the *same* occurrence when it points at a
    # location the custom rule already recorded.  Counting it twice would double
    # the deduction for one secret.
    already_recorded = hit.start_line in accumulator.lines
    accumulator.add_evidence(
        path=hit.path,
        start_line=hit.start_line,
        end_line=hit.end_line,
        snippet=hit.snippet,
        evidence_hash=(accumulator.identity[2:] if accumulator.identity.startswith("h:") else None),
        count=not already_recorded,
    )


def _standalone(hit: EngineHit) -> FindingAccumulator:
    spec: RuleSpec = RULES[SEC_010_GITLEAKS]
    description = (
        f"{spec.description} The server-side Gitleaks rule '{hit.rule_id}' matched "
        f"this location; no RepoLens custom rule covers the same value."
    )
    accumulator = FindingAccumulator.for_secret(
        spec,
        path=hit.path,
        secret_hash=hit.secret_hash,
        severity=hit.severity,
        confidence=hit.confidence,
        description=description,
    )
    accumulator.family = hit.family
    return accumulator


__all__ = ["EngineHit", "MergeReport", "merge_engine_hits"]
