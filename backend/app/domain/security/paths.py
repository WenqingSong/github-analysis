"""Shared path-level credential redaction (BE-AUD-003 / BE-FIX-03).

A credential can be committed as part of a *file name* (``sk-…py``). BE-04
already redacts such a path inside the security scanner
(:func:`app.domain.scanners.security.findings.sanitize_path`). Every other
producer of externally visible paths (portability, platform, completeness,
technology detection) and every consumer (persistence, REST API, exports, AI
context) must apply the *same* rule, so this module **wraps that single
implementation** instead of re-declaring credential patterns.

Boundary (see ``docs/development/BE-FIX-03_REPORT.md``):

* internal identities keep the original path — ``FileInventory`` paths,
  ``FileReader`` access, ``Finding.fingerprint`` and ``Evidence.evidence_hash``
  are computed *before* redaction, so redaction can never cause two findings to
  collide;
* everything that leaves the process (persisted rows, API payloads, exports, AI
  prompts) carries the redacted path;
* directory structure is preserved (``src/REDACTED.py``), only the credential
  segment itself is erased, so evidence stays readable and safe.

The sanitiser is idempotent: redacting an already redacted value is a no-op.
"""

from __future__ import annotations

from pydantic import BaseModel

from app.domain.models.report import Report
from app.domain.models.risk import Evidence, Finding
from app.domain.models.scanning import RuleResult
from app.domain.models.scoring import ScanCoverage
from app.domain.models.technology import DependencyManifest, DetectedProject, Technology
from app.domain.ports.support import Redactor
from app.domain.scanners.security.findings import (
    sanitize_path as _be04_sanitize_path,
)


def sanitize_path(path: str | None, redactor: Redactor) -> str | None:
    """Redact every path segment that carries a credential.

    Delegates to the BE-04 implementation so there is exactly one rule set.
    """
    if path is None:
        return None
    return _be04_sanitize_path(path, redactor)


def _rebuild[ModelT: BaseModel](model: ModelT, changes: dict[str, object]) -> ModelT:
    """Return a validated copy of ``model`` with ``changes`` applied.

    ``model_validate`` is used instead of ``model_copy`` so the public models
    (and their invariants) stay the only constructor of record.
    """
    payload = model.model_dump(mode="python")
    payload.update(changes)
    return type(model).model_validate(payload)


class PathSanitizer:
    """Redactor-bound sanitiser for every externally visible path or label."""

    __slots__ = ("_redactor",)

    def __init__(self, redactor: Redactor) -> None:
        if redactor is None:
            raise TypeError("PathSanitizer requires a Redactor")
        self._redactor = redactor

    # -- primitives --------------------------------------------------------
    def path(self, path: str | None) -> str | None:
        """Redacted but still path-shaped value (``None`` stays ``None``)."""
        return sanitize_path(path, self._redactor)

    def text(self, value: str | None) -> str | None:
        """Free text (titles, descriptions) scrubbed with the same redactor."""
        if value is None:
            return None
        return self._redactor.redact(value)

    def is_sensitive(self, path: str) -> bool:
        """True when redaction would change ``path`` (i.e. it carries a value)."""
        return sanitize_path(path, self._redactor) != path

    # -- models ------------------------------------------------------------
    def evidence(self, evidence: Evidence) -> Evidence:
        safe_path = self.path(evidence.file_path)
        safe_snippet = self.text(evidence.snippet)
        if safe_path == evidence.file_path and safe_snippet == evidence.snippet:
            return evidence
        return _rebuild(
            evidence,
            {"file_path": safe_path, "snippet": safe_snippet},
        )

    def finding(self, finding: Finding) -> Finding:
        evidence = tuple(self.evidence(item) for item in finding.evidence)
        title = self.text(finding.title) or finding.title
        description = self.text(finding.description) or finding.description
        remediation = self.text(finding.remediation)
        if (
            evidence == finding.evidence
            and title == finding.title
            and description == finding.description
            and remediation == finding.remediation
        ):
            return finding
        return _rebuild(
            finding,
            {
                "evidence": evidence,
                "title": title,
                "description": description,
                "remediation": remediation,
            },
        )

    def manifest(self, manifest: DependencyManifest) -> DependencyManifest:
        safe_path = self.path(manifest.path) or manifest.path
        safe_error = self.text(manifest.parse_error)
        if safe_path == manifest.path and safe_error == manifest.parse_error:
            return manifest
        return _rebuild(manifest, {"path": safe_path, "parse_error": safe_error})

    def technology(self, technology: Technology) -> Technology:
        name = self.text(technology.name) or technology.name
        version = self.text(technology.version)
        evidence_paths = tuple(
            safe for path in technology.evidence_paths if (safe := self.path(path)) is not None
        )
        if (
            name == technology.name
            and version == technology.version
            and evidence_paths == technology.evidence_paths
        ):
            return technology
        return _rebuild(
            technology,
            {"name": name, "version": version, "evidence_paths": evidence_paths},
        )

    def project(self, project: DetectedProject) -> DetectedProject:
        root_path = project.root_path
        if root_path:
            root_path = self.path(root_path) or root_path
        name = self.text(project.name) or project.name
        manifests = tuple(self.manifest(item) for item in project.manifests)
        entrypoints = tuple(
            safe for path in project.entrypoints if (safe := self.path(path)) is not None
        )
        technologies = tuple(self.technology(item) for item in project.technologies)
        if (
            root_path == project.root_path
            and name == project.name
            and manifests == project.manifests
            and entrypoints == project.entrypoints
            and technologies == project.technologies
        ):
            return project
        return _rebuild(
            project,
            {
                "root_path": root_path,
                "name": name,
                "manifests": manifests,
                "entrypoints": entrypoints,
                "technologies": technologies,
            },
        )

    def coverage(self, coverage: ScanCoverage) -> ScanCoverage:
        limitations = tuple(self.text(item) or item for item in coverage.limitations)
        if limitations == coverage.limitations:
            return coverage
        return _rebuild(coverage, {"limitations": limitations})

    def rule_result(self, result: RuleResult) -> RuleResult:
        """Rule messages can name the manifest or file they refer to."""
        message = self.text(result.message) or result.message
        if message == result.message:
            return result
        return _rebuild(result, {"message": message})

    def report(self, report: Report) -> Report:
        """Return a report whose every externally visible path is redacted."""
        findings = tuple(self.finding(item) for item in report.findings)
        technologies = tuple(self.technology(item) for item in report.technologies)
        projects = tuple(self.project(item) for item in report.projects)
        coverage = self.coverage(report.coverage)
        rule_results = tuple(self.rule_result(item) for item in report.rule_results)
        if (
            findings == report.findings
            and technologies == report.technologies
            and projects == report.projects
            and coverage == report.coverage
            and rule_results == report.rule_results
        ):
            return report
        return _rebuild(
            report,
            {
                "findings": findings,
                "technologies": technologies,
                "projects": projects,
                "coverage": coverage,
                "rule_results": rule_results,
            },
        )


__all__ = ["PathSanitizer", "sanitize_path"]
