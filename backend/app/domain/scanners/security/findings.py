"""Finding accumulation and construction for the security scanner.

All strings cross the :class:`~app.domain.ports.Redactor` before a ``Finding``
is built, and secrets are represented only by their HMAC (``evidence_hash``).
The accumulator is also the de-duplication unit: one semantic secret (same
rule, path and hash) becomes one finding with many evidence locations.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from app.domain.enums import Confidence, FindingSource, RiskCategory, Severity
from app.domain.models.risk import Evidence, Finding
from app.domain.ports.support import Redactor
from app.domain.rules.canonical import build_fingerprint, normalized_evidence_identity
from app.domain.scanners.security.rules import RuleSpec

MAX_EVIDENCE = 20
MAX_TITLE = 200
MAX_DESCRIPTION = 4000
MAX_REMEDIATION = 2000
MAX_SNIPPET = 480

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
CONFIDENCE_ORDER: dict[Confidence, int] = {
    Confidence.HIGH: 0,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 2,
}
_SOURCE_ORDER: dict[FindingSource, int] = {
    FindingSource.GITLEAKS: 0,
    FindingSource.CUSTOM_RULE: 1,
    FindingSource.BUILTIN_RULE: 2,
    FindingSource.HEURISTIC: 3,
}
_NAMESPACE = uuid.UUID("ad3f1a52-4d21-4d0e-9f7c-6b2d3a1c8e04")


@dataclass(slots=True)
class FindingAccumulator:
    """Mutable in-memory accumulator; never persisted as-is."""

    rule_id: str
    family: str
    path: str
    identity: str
    severity: Severity
    confidence: Confidence
    title: str
    description: str
    remediation: str
    sources: set[FindingSource] = field(default_factory=set)
    occurrences: int = 0
    evidence: list[Evidence] = field(default_factory=list)
    lines: set[int] = field(default_factory=set)
    engine_rules: set[str] = field(default_factory=set)

    # -- factories ---------------------------------------------------------
    @classmethod
    def for_secret(
        cls,
        spec: RuleSpec,
        *,
        path: str,
        secret_hash: str,
        severity: Severity,
        confidence: Confidence,
        title: str | None = None,
        description: str | None = None,
    ) -> FindingAccumulator:
        return cls(
            rule_id=spec.rule_id,
            family=spec.family,
            path=path,
            identity=f"h:{secret_hash.lower()}",
            severity=severity,
            confidence=confidence,
            title=title or spec.title,
            description=description or spec.description,
            remediation=spec.remediation,
        )

    @classmethod
    def for_file(
        cls,
        spec: RuleSpec,
        *,
        path: str,
        severity: Severity,
        confidence: Confidence,
        description: str | None = None,
    ) -> FindingAccumulator:
        return cls(
            rule_id=spec.rule_id,
            family=spec.family,
            path=path,
            identity=normalized_evidence_identity(path=path),
            severity=severity,
            confidence=confidence,
            title=spec.title,
            description=description or spec.description,
            remediation=spec.remediation,
        )

    # -- mutation ----------------------------------------------------------
    def add_evidence(
        self,
        *,
        path: str,
        start_line: int | None,
        end_line: int | None = None,
        snippet: str | None = None,
        evidence_hash: str | None = None,
        count: bool = True,
    ) -> None:
        if count:
            self.occurrences += 1
        if start_line is None:
            if not self.evidence:
                self.evidence.append(Evidence(file_path=path, evidence_hash=evidence_hash))
            return
        if start_line in self.lines:
            return
        self.lines.add(start_line)
        if len(self.evidence) >= MAX_EVIDENCE:
            return
        resolved_end = end_line if end_line is not None and end_line >= start_line else start_line
        self.evidence.append(
            Evidence(
                file_path=path,
                start_line=start_line,
                end_line=resolved_end,
                snippet=(snippet or "")[:MAX_SNIPPET] or None,
                evidence_hash=evidence_hash,
            )
        )

    def add_source(self, source: FindingSource, *, engine_rule: str | None = None) -> None:
        self.sources.add(source)
        if engine_rule:
            self.engine_rules.add(engine_rule)

    def raise_grading(self, severity: Severity, confidence: Confidence) -> None:
        if SEVERITY_ORDER[severity] < SEVERITY_ORDER[self.severity]:
            self.severity = severity
        if CONFIDENCE_ORDER[confidence] < CONFIDENCE_ORDER[self.confidence]:
            self.confidence = confidence

    # -- materialisation ---------------------------------------------------
    def build(self, redactor: Redactor) -> Finding:
        fingerprint = build_fingerprint(
            category=RiskCategory.SECURITY,
            rule_family=self.family,
            path=self.path,
            evidence_identity=self.identity,
        )
        sources = tuple(sorted(self.sources or {FindingSource.CUSTOM_RULE}, key=_source_key))
        return Finding(
            id=uuid.uuid5(_NAMESPACE, f"security/{self.rule_id}/{fingerprint}"),
            rule_id=self.rule_id,
            category=RiskCategory.SECURITY,
            severity=self.severity,
            confidence=self.confidence,
            title=redactor.redact(self.title)[:MAX_TITLE],
            description=redactor.redact(self.description)[:MAX_DESCRIPTION],
            evidence=tuple(self.evidence) or (Evidence(file_path=self.path),),
            remediation=redactor.redact(self.remediation)[:MAX_REMEDIATION],
            fingerprint=fingerprint,
            occurrence_count=max(self.occurrences, len(self.evidence)),
            sources=sources,
        )


def sanitize_path(path: str, redactor: Redactor) -> str:
    """Return a redacted but still path-shaped repository path.

    A credential can appear in a file name (``ghp_xxx.env``).  When a segment
    changes under redaction it is replaced by ``REDACTED`` plus the original
    extension, so the evidence stays readable without exposing the value.
    """
    cleaned: list[str] = []
    for segment in path.replace("\\", "/").split("/"):
        if not segment:
            continue
        redacted = redactor.redact(segment)
        if redacted != segment:
            _stem, dot, extension = segment.rpartition(".")
            leaf = f"REDACTED.{extension}" if dot and 0 < len(extension) <= 8 else "REDACTED"
            redacted = leaf
        cleaned.append(redacted)
    return "/".join(cleaned) or "REDACTED"


def _source_key(source: FindingSource) -> int:
    return _SOURCE_ORDER[source]


__all__ = [
    "CONFIDENCE_ORDER",
    "MAX_EVIDENCE",
    "SEVERITY_ORDER",
    "FindingAccumulator",
    "sanitize_path",
]
