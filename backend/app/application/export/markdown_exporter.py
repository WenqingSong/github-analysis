"""Markdown report exporter.

Human readable rendering of the same data the JSON exporter emits. Sections:

1. repository information (fixed commit SHA, ids, timestamps);
2. scan scope and limitations (explicit partial-scan banner);
3. readiness score (never recomputed);
4. dimension scores;
5. risk statistics;
6. main risks with remediation hints and redacted evidence;
7. score deductions;
8. AI advice with an explicit source/simulation marker;
9. versions and provenance.

All untrusted text (evidence, titles, AI output) is escaped by
:mod:`app.application.export.escaping`, so the document cannot contain raw HTML,
executable links or table-break injections. No network, no snapshot access.
"""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal
from typing import Final

from app.application.export.escaping import (
    escape_blockquote,
    escape_cell,
)
from app.application.export.json_exporter import AdviceResolver
from app.domain.enums import (
    Confidence,
    CoverageStatus,
    ExportFormat,
    RiskCategory,
    Severity,
)
from app.domain.models.ai import AIAdvice
from app.domain.models.report import Report
from app.domain.models.risk import Finding

_SEVERITY_ORDER: Final[dict[Severity, int]] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_CONFIDENCE_ORDER: Final[dict[Confidence, int]] = {
    Confidence.HIGH: 0,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 2,
}
_MAX_FINDINGS: Final[int] = 20
_EMPTY: Final[str] = "n/a"


def _utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _decimal(value: Decimal | int | float) -> str:
    return f"{Decimal(value).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)}"


def _ratio(value: Decimal) -> str:
    percentage = (Decimal(value) * Decimal("100")).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    return f"{percentage}%"


def _finding_sort_key(finding: Finding) -> tuple[int, int, str, str]:
    path = next(
        (evidence.file_path for evidence in finding.evidence if evidence.file_path is not None),
        "",
    )
    return (
        _SEVERITY_ORDER[finding.severity],
        _CONFIDENCE_ORDER[finding.confidence],
        path,
        finding.rule_id,
    )


class MarkdownReportExporter:
    """``ReportExporter`` implementation for ``format=markdown``."""

    exporter_id = "report-markdown"
    format = ExportFormat.markdown
    media_type = "text/markdown; charset=utf-8"

    def __init__(
        self,
        *,
        advice: AIAdvice | None = None,
        advice_resolver: AdviceResolver | None = None,
        max_findings: int = _MAX_FINDINGS,
    ) -> None:
        if max_findings < 1:
            raise ValueError("max_findings must be >= 1")
        self._advice = advice
        self._advice_resolver = advice_resolver
        self._max_findings = max_findings

    def export(self, report: Report) -> str:
        lines: list[str] = ["# RepoLens Repository Readiness Report", ""]
        lines.extend(self._partial_banner(report))
        lines.extend(self._repository_section(report))
        lines.extend(self._scope_section(report))
        lines.extend(self._score_section(report))
        lines.extend(self._dimension_section(report))
        lines.extend(self._risk_section(report))
        lines.extend(self._findings_section(report))
        lines.extend(self._deduction_section(report))
        lines.extend(self._ai_section(report))
        lines.extend(self._version_section(report))
        return "\n".join(lines).rstrip() + "\n"

    # -- sections --------------------------------------------------------
    @staticmethod
    def _partial_banner(report: Report) -> list[str]:
        if report.coverage.status is CoverageStatus.COMPLETE:
            return []
        lines = [
            "> **Partial scan.** Coverage is "
            f"{report.coverage.status.value}: "
            f"{report.coverage.unscanned_files} of "
            f"{report.coverage.eligible_files} eligible files were not scanned. "
            "This report therefore carries no official readiness score and supports no "
            "absolute security conclusion.",
            "",
        ]
        return lines

    @staticmethod
    def _repository_section(report: Report) -> list[str]:
        return [
            "## 1. Repository",
            "",
            "| Field | Value |",
            "| --- | --- |",
            f"| Repository ID | {report.repository_id} |",
            f"| Provider | {report.provider.value} |",
            f"| Provider repository ID | {report.provider_repository_id} |",
            f"| Branch | {escape_cell(report.branch) if report.branch else _EMPTY} |",
            f"| Commit SHA | {report.commit_sha} |",
            f"| Report ID | {report.id} |",
            f"| Scan task ID | {report.task_id} |",
            f"| Report generated at | {_utc(report.created_at)} |",
            f"| AI status | {report.ai_status.value} |",
            "",
        ]

    @staticmethod
    def _scope_section(report: Report) -> list[str]:
        coverage = report.coverage
        lines = [
            "## 2. Scan Scope and Limitations",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Coverage status | {coverage.status.value} |",
            f"| Total files | {coverage.total_files} |",
            f"| Eligible files | {coverage.eligible_files} |",
            f"| Scanned files | {coverage.scanned_files} |",
            f"| Excluded files | {coverage.excluded_files} |",
            f"| Unscanned files | {coverage.unscanned_files} |",
            f"| Coverage ratio | {_ratio(coverage.coverage_ratio)} |",
            "",
        ]
        if coverage.engine_statuses:
            lines.extend(["| Engine | Status |", "| --- | --- |"])
            for name, status in sorted(coverage.engine_statuses.items()):
                lines.append(f"| {escape_cell(name)} | {status.value} |")
            lines.append("")
        if coverage.skipped_reasons:
            lines.extend(["| Skipped reason | Files |", "| --- | --- |"])
            for reason, count in sorted(coverage.skipped_reasons.items()):
                lines.append(f"| {reason} | {count} |")
            lines.append("")
        if coverage.limitations:
            lines.append("**Recorded limitations**")
            lines.append("")
            for limitation in coverage.limitations:
                lines.append(f"- {escape_cell(limitation)}")
            lines.append("")
        lines.extend(
            [
                "Results cover only the committed content of the scanned commit. Uncommitted "
                "files, ignored files and git history are outside the scope of this report.",
                "",
            ]
        )
        return lines

    @staticmethod
    def _score_section(report: Report) -> list[str]:
        score = report.score
        final = f"{score.final_score} / 100" if score.final_score is not None else "not available"
        raw = _decimal(score.raw_score) if score.raw_score is not None else _EMPTY
        gate = (
            f"triggered ({escape_cell(score.security_gate_reason or 'no reason recorded')})"
            if score.security_gate_triggered
            else "not triggered"
        )
        lines = [
            "## 3. Readiness Score",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Readiness level | {score.readiness_level.value} |",
            f"| Final score | {final} |",
            f"| Raw score | {raw} |",
            f"| Provisional | {'yes' if score.provisional else 'no'} |",
            f"| Security gate | {gate} |",
            "",
        ]
        if score.provisional:
            lines.extend(
                [
                    "The deterministic engine deliberately produced no official score because "
                    "the scan was incomplete. No score is invented by this export.",
                    "",
                ]
            )
        return lines

    @staticmethod
    def _dimension_section(report: Report) -> list[str]:
        lines = [
            "## 4. Dimension Scores",
            "",
            "| Dimension | Weight | Effective weight | Deduction | Score |",
            "| --- | --- | --- | --- | --- |",
        ]
        for dimension in report.score.dimensions:
            score = _decimal(dimension.score) if dimension.score is not None else _EMPTY
            if not dimension.applicable:
                lines.append(
                    f"| {dimension.category.value} | {_decimal(dimension.weight)} "
                    f"| not applicable | - | {_EMPTY} |"
                )
                continue
            lines.append(
                f"| {dimension.category.value} | {_decimal(dimension.weight)} "
                f"| {_decimal(dimension.effective_weight)} | {_decimal(dimension.deduction)} "
                f"| {score} |"
            )
        lines.append("")
        return lines

    @staticmethod
    def _risk_section(report: Report) -> list[str]:
        summary = report.risk_summary
        lines = [
            "## 5. Risk Summary",
            "",
            f"Total findings: **{summary.total_findings}** "
            f"(deduplicated: {summary.deduplicated_count}, "
            f"critical with high confidence: {summary.critical_high_confidence_count}).",
            "",
            "| Severity | Count |",
            "| --- | --- |",
        ]
        for severity in Severity:
            lines.append(f"| {severity.value} | {summary.by_severity.get(severity, 0)} |")
        lines.extend(["", "| Category | Count |", "| --- | --- |"])
        for category in RiskCategory:
            lines.append(f"| {category.value} | {summary.by_category.get(category, 0)} |")
        lines.append("")
        return lines

    def _findings_section(self, report: Report) -> list[str]:
        findings = sorted(report.findings, key=_finding_sort_key)
        lines = ["## 6. Main Risks and Remediation", ""]
        if not findings:
            lines.extend(["No findings were reported by the executed rules.", ""])
            return lines
        shown = findings[: self._max_findings]
        for index, finding in enumerate(shown, start=1):
            lines.append(
                f"### 6.{index} [{finding.severity.value}] {finding.rule_id} - "
                f"{escape_cell(finding.title)}"
            )
            lines.append("")
            lines.extend(
                [
                    f"- Category: {finding.category.value}",
                    f"- Confidence: {finding.confidence.value}",
                    f"- Occurrences: {finding.occurrence_count}",
                    f"- Fingerprint: {finding.fingerprint}",
                ]
            )
            description = escape_cell(finding.description)
            if description:
                lines.append(f"- Description: {description}")
            evidence_lines: list[str] = []
            for evidence in finding.evidence:
                location = escape_cell(evidence.file_path) if evidence.file_path else "repository"
                if evidence.start_line is not None:
                    if evidence.end_line is not None and evidence.end_line != evidence.start_line:
                        location = f"{location} lines {evidence.start_line}-{evidence.end_line}"
                    else:
                        location = f"{location} line {evidence.start_line}"
                if evidence.snippet:
                    location = (
                        f"{location} (snippet: {escape_cell(evidence.snippet, max_length=160)})"
                    )
                evidence_lines.append(location)
            if evidence_lines:
                lines.append("- Evidence:")
                lines.extend(f"  - {item}" for item in evidence_lines)
            if finding.remediation:
                lines.append(f"- Suggested remediation: {escape_cell(finding.remediation)}")
            lines.append("")
        if len(findings) > len(shown):
            lines.extend(
                [
                    f"{len(findings) - len(shown)} further finding(s) are available through the "
                    "findings API and the JSON export.",
                    "",
                ]
            )
        return lines

    @staticmethod
    def _deduction_section(report: Report) -> list[str]:
        deductions = report.score.deductions
        lines = ["## 7. Score Deductions", ""]
        if not deductions:
            lines.extend(["No deductions were recorded.", ""])
            return lines
        lines.extend(
            [
                "| Rule | Category | Severity | Confidence | Occurrences | Unit "
                "| Raw | Applied | Capped |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for deduction in deductions:
            lines.append(
                f"| {deduction.rule_id} | {deduction.category.value} "
                f"| {deduction.severity.value} | {deduction.confidence.value} "
                f"| {deduction.occurrence_count} | {_decimal(deduction.unit_deduction)} "
                f"| {_decimal(deduction.raw_deduction)} | {_decimal(deduction.applied_deduction)} "
                f"| {'yes' if deduction.capped else 'no'} |"
            )
        lines.append("")
        return lines

    def _ai_section(self, report: Report) -> list[str]:
        lines = ["## 8. AI Advice", ""]
        advice = self._advice
        if advice is None and self._advice_resolver is not None:
            advice = self._advice_resolver(report)
        if advice is None:
            lines.extend(
                [
                    "No AI advice has been generated for this report "
                    f"(status: {report.ai_status.value}).",
                    "",
                ]
            )
            return lines
        if advice.report_id != report.id:
            raise ValueError("AI advice does not belong to this report")

        simulated = "yes" if advice.simulated else "no"
        lines.extend(
            [
                "| Field | Value |",
                "| --- | --- |",
                f"| Status | {advice.status.value} |",
                f"| Provider mode | {advice.provider_mode.value} |",
                f"| Model | {escape_cell(advice.model)} |",
                f"| Simulated | {simulated} |",
                f"| Prompt version | {advice.prompt_version} |",
                f"| Generated at | {_utc(advice.created_at)} |",
                "",
            ]
        )
        if advice.simulated:
            lines.extend(
                [
                    "> **Simulated output.** This advice was produced by the RepoLens mock "
                    "provider, not by a real language model. It must not be presented as "
                    "model generated analysis.",
                    "",
                ]
            )
        else:
            lines.extend(
                [
                    "> This advice was produced by a configured model provider. It does not "
                    "modify the deterministic score.",
                    "",
                ]
            )

        if advice.error_code:
            lines.extend(
                [
                    f"Error code: {advice.error_code}",
                    "",
                ]
            )
        if advice.summary:
            lines.append("**Summary**")
            lines.append("")
            lines.extend(escape_blockquote(advice.summary))
            lines.append("")

        environment = advice.recommended_environment
        if environment is not None:
            lines.extend(["**Recommended environment**", "", "| Item | Value |", "| --- | --- |"])
            lines.append(
                f"| Language runtime | {escape_cell(environment.language_runtime) if environment.language_runtime else _EMPTY} |"
            )
            lines.append(
                f"| Package manager | {escape_cell(environment.package_manager) if environment.package_manager else _EMPTY} |"
            )
            lines.append(
                f"| System dependencies | {escape_cell(', '.join(environment.system_dependencies)) or _EMPTY} |"
            )
            lines.append(
                f"| Environment variables (names) | {escape_cell(', '.join(environment.env_variables)) or _EMPTY} |"
            )
            lines.append(
                f"| Setup commands | {escape_cell(', '.join(environment.setup_commands)) or _EMPTY} |"
            )
            if environment.notes:
                lines.append(f"| Notes | {escape_cell(environment.notes)} |")
            lines.append("")

        if advice.remediation_plan:
            lines.extend(["**Remediation plan**", ""])
            for index, item in enumerate(advice.remediation_plan, start=1):
                lines.append(f"{index}. **[{item.priority.value}]** {escape_cell(item.title)}")
                lines.append(f"   - {escape_cell(item.description)}")
                if item.related_finding_ids:
                    ids = ", ".join(str(finding_id) for finding_id in item.related_finding_ids)
                    lines.append(f"   - Related findings: {escape_cell(ids)}")
                if item.affected_files:
                    files = ", ".join(item.affected_files)
                    lines.append(f"   - Affected files: {escape_cell(files)}")
            lines.append("")

        if advice.coding_prompt:
            lines.extend(["**Remediation brief for a coding agent**", ""])
            lines.extend(escape_blockquote(advice.coding_prompt))
            lines.append("")

        if advice.limitations:
            lines.extend(["**Limitations**", ""])
            for limitation in advice.limitations:
                lines.append(f"- {escape_cell(limitation)}")
            lines.append("")
        return lines

    @staticmethod
    def _version_section(report: Report) -> list[str]:
        return [
            "## 9. Versions and Provenance",
            "",
            "| Field | Value |",
            "| --- | --- |",
            f"| Commit SHA | {report.commit_sha} |",
            f"| Schema version | {report.schema_version} |",
            f"| Engine version | {report.engine_version} |",
            f"| Rule version | {report.rule_version} |",
            f"| Scoring version | {report.scoring_version} |",
            f"| Scan policy version | {report.scan_policy_version} |",
            f"| Scan config hash | {report.scan_config_hash} |",
            f"| Generated at | {_utc(report.created_at)} |",
            "",
        ]


__all__ = ["MarkdownReportExporter"]
