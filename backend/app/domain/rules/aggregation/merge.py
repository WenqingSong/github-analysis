"""Deterministic merging of findings that share a fingerprint.

The fingerprint - never the entity UUID - is the de-duplication key: two engines
may report the same risk with different UUIDs, and the same UUID may be reused
for a re-graded finding (CONTRACTS.md §7).

Every decision below is expressed as an explicit total order over the *set* of
input findings, so shuffling scanner output cannot change the merged risk, the
retained entity id or the statistics.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Final
from uuid import UUID

from app.domain.enums import Confidence, FindingSource, RiskCategory, Severity
from app.domain.models.risk import Evidence, Finding

#: Worst-first ranks. Enum declaration order is the frozen severity order.
SEVERITY_RANK: Final[dict[Severity, int]] = {
    severity: index for index, severity in enumerate(Severity)
}
CONFIDENCE_RANK: Final[dict[Confidence, int]] = {
    confidence: index for index, confidence in enumerate(Confidence)
}
CATEGORY_ORDER: Final[dict[RiskCategory, int]] = {
    category: index for index, category in enumerate(RiskCategory)
}

#: Upper bound on retained evidence per risk (CONTRACTS.md §7.4 suggests 20).
MAX_EVIDENCE_PER_FINDING: Final[int] = 20

EvidenceIdentity = tuple[str, int, int, str]


def evidence_identity(evidence: Evidence) -> EvidenceIdentity:
    """Location based identity: path + line range + redacted secret hash.

    Snippets are deliberately excluded: two engines describing the same line with
    different redacted excerpts are one observation and must collapse into one
    evidence entry.
    """
    return (
        evidence.file_path or "",
        evidence.start_line or 0,
        evidence.end_line or 0,
        evidence.evidence_hash or "",
    )


def _richness(evidence: Evidence) -> tuple[int, str, str]:
    """Preference among evidence sharing one identity (richest first)."""
    snippet = evidence.snippet or ""
    return (-len(snippet), snippet, evidence.source_url or "")


def _evidence_order(evidence: Evidence) -> tuple[str, int, int, str, int, str, str]:
    return (*evidence_identity(evidence), *_richness(evidence))


def unique_evidence(items: Iterable[Evidence]) -> tuple[Evidence, ...]:
    """De-duplicate evidence by location, keeping the richest description."""
    best: dict[EvidenceIdentity, Evidence] = {}
    for evidence in items:
        identity = evidence_identity(evidence)
        current = best.get(identity)
        if current is None or _richness(evidence) < _richness(current):
            best[identity] = evidence
    return tuple(sorted(best.values(), key=_evidence_order))


def finding_path(finding: Finding) -> str:
    """Deterministic primary path of a finding ("" when it has no file)."""
    paths = [evidence.file_path for evidence in finding.evidence if evidence.file_path is not None]
    return min(paths) if paths else ""


def preference_key(finding: Finding) -> tuple[int, int, str, str, str, str]:
    """Total order: worst severity, highest confidence, then stable identity.

    The first finding of a group is its *representative*: its severity,
    confidence, title, rule id and entity id survive merging. Resolving both
    attributes from one observed finding avoids fabricating a severity /
    confidence pair that no engine ever reported (which would otherwise be able
    to escalate a LOW-confidence CRITICAL into a security gate trigger).
    """
    return (
        SEVERITY_RANK[finding.severity],
        CONFIDENCE_RANK[finding.confidence],
        finding_path(finding),
        finding.rule_id,
        finding.fingerprint,
        str(finding.id),
    )


def sort_findings(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """Report order: severity -> confidence -> path -> rule id -> fingerprint."""
    return tuple(sorted(findings, key=preference_key))


def merge_occurrences(findings: Sequence[Finding], unique_evidence_count: int) -> int:
    """Occurrence total that never double counts the same observation.

    Findings describing the same evidence set are one observation, even when two
    engines reported it, so their counts are not added: the maximum is used.
    Repeating the *same* finding (same evidence, same count) therefore keeps the
    count unchanged instead of inflating it.

    A description whose evidence set is a subset of another one covers the same
    observations (e.g. one engine fell back to a single location while another
    listed all of them), so it is absorbed instead of added. Only disjoint
    evidence sets are distinct observations and add up.
    """
    per_evidence_set: dict[tuple[EvidenceIdentity, ...], int] = {}
    for finding in findings:
        signature = tuple(sorted(evidence_identity(item) for item in finding.evidence))
        per_evidence_set[signature] = max(
            per_evidence_set.get(signature, 0), finding.occurrence_count
        )

    counted = 0
    absorbed: list[frozenset[EvidenceIdentity]] = []
    # Widest set first: a superset always absorbs a subset, never the reverse.
    for signature in sorted(per_evidence_set, key=lambda item: (-len(item), item)):
        locations = frozenset(signature)
        if any(locations <= covered for covered in absorbed):
            continue
        absorbed.append(locations)
        counted += per_evidence_set[signature]
    return max(unique_evidence_count, counted)


def merge_sources(findings: Iterable[Finding]) -> tuple[FindingSource, ...]:
    """Union of sources in enum declaration order (deterministic, duplicate free)."""
    present = {source for finding in findings for source in finding.sources}
    return tuple(source for source in FindingSource if source in present)


def merge_findings(findings: Sequence[Finding]) -> tuple[Finding, tuple[UUID, ...]]:
    """Merge one fingerprint group.

    Returns the merged finding and every absorbed entity id (including the
    retained one) so the caller can build ``finding_id_map``.
    """
    if not findings:
        raise ValueError("cannot merge an empty finding group")
    ordered = sorted(findings, key=preference_key)
    representative = ordered[0]
    evidence = unique_evidence(item for finding in ordered for item in finding.evidence)
    merged = Finding(
        id=representative.id,
        rule_id=representative.rule_id,
        category=representative.category,
        severity=representative.severity,
        confidence=representative.confidence,
        title=representative.title,
        description=representative.description,
        evidence=evidence[:MAX_EVIDENCE_PER_FINDING],
        remediation=representative.remediation,
        fingerprint=representative.fingerprint,
        occurrence_count=merge_occurrences(ordered, len(evidence)),
        sources=merge_sources(ordered),
    )
    return merged, tuple(finding.id for finding in ordered)


__all__ = [
    "CATEGORY_ORDER",
    "CONFIDENCE_RANK",
    "MAX_EVIDENCE_PER_FINDING",
    "SEVERITY_RANK",
    "evidence_identity",
    "finding_path",
    "merge_findings",
    "merge_occurrences",
    "merge_sources",
    "preference_key",
    "sort_findings",
    "unique_evidence",
]
