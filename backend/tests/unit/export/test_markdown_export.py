"""Markdown export: required sections, explicit markers and safe escaping."""

from __future__ import annotations

import re
import uuid

import pytest

from app.application.export import MarkdownReportExporter
from app.domain.enums import ExportFormat
from app.domain.models.ai import AIAdvice
from app.domain.ports.support import ReportExporter
from tests.factories.builders import make_ai_advice

REQUIRED_SECTIONS = (
    "# RepoLens Repository Readiness Report",
    "## 1. Repository",
    "## 2. Scan Scope and Limitations",
    "## 3. Readiness Score",
    "## 4. Dimension Scores",
    "## 5. Risk Summary",
    "## 6. Main Risks and Remediation",
    "## 7. Score Deductions",
    "## 8. AI Advice",
    "## 9. Versions and Provenance",
)


def test_exporter_satisfies_the_frozen_port() -> None:
    exporter = MarkdownReportExporter()

    assert isinstance(exporter, ReportExporter)
    assert exporter.exporter_id == "report-markdown"
    assert exporter.format is ExportFormat.markdown
    assert exporter.media_type.startswith("text/markdown")


def test_markdown_contains_every_required_section(export_report) -> None:
    document = MarkdownReportExporter().export(export_report)

    for section in REQUIRED_SECTIONS:
        assert section in document, section


def test_markdown_identifies_the_exact_commit_and_report(export_report) -> None:
    document = MarkdownReportExporter().export(export_report)

    assert export_report.commit_sha in document
    assert str(export_report.id) in document
    assert str(export_report.repository_id) in document
    assert export_report.branch in document
    assert "2026-01-01T12:00:00Z" in document


def test_markdown_reports_the_deterministic_score_without_recomputing(export_report) -> None:
    document = MarkdownReportExporter().export(export_report)

    assert f"| Final score | {export_report.score.final_score} / 100 |" in document
    assert f"| Readiness level | {export_report.score.readiness_level.value} |" in document
    assert "| Provisional | no |" in document
    for dimension in export_report.score.dimensions:
        assert dimension.category.value in document
    for deduction in export_report.score.deductions:
        assert deduction.rule_id in document


def test_markdown_lists_risks_with_evidence_and_remediation(export_report) -> None:
    document = MarkdownReportExporter().export(export_report)

    for finding in export_report.findings:
        assert finding.rule_id in document
        assert finding.severity.value in document
        assert f"Fingerprint: {finding.fingerprint}" in document
    assert "src/settings.py" in document
    assert "Add a README with setup instructions." in document
    assert "Total findings: **3**" in document


def test_partial_report_is_banner_marked_and_unscored(partial_report) -> None:
    document = MarkdownReportExporter().export(partial_report)

    assert "**Partial scan.**" in document
    assert "PARTIAL" in document
    assert "no official readiness score" in document
    assert "| Final score | not available |" in document
    assert "| Provisional | yes |" in document
    assert "| Raw score | n/a |" in document
    assert "| Coverage status | PARTIAL |" in document
    assert "| DEADLINE_EXCEEDED | 4 |" in document
    assert "Deadline exceeded while scanning" in document
    assert "Uncommitted files, ignored files and git history are outside the scope" in document


def test_mock_advice_is_explicitly_marked_as_simulated(export_report) -> None:
    advice = make_ai_advice(report_id=export_report.id, finding_ids=(export_report.findings[0].id,))

    document = MarkdownReportExporter(advice=advice).export(export_report)

    assert "| Status | COMPLETED |" in document
    assert "| Provider mode | mock |" in document
    assert "| Simulated | yes |" in document
    assert "**Simulated output.**" in document
    assert "not by a real language model" in document
    assert "**Remediation plan**" in document
    assert "**Remediation brief for a coding agent**" in document
    assert "Related findings:" in document


def test_no_advice_is_stated_explicitly(export_report) -> None:
    document = MarkdownReportExporter().export(export_report)

    assert "No AI advice has been generated for this report" in document
    assert "Simulated output" not in document


def test_advice_of_another_report_is_rejected(export_report) -> None:
    foreign = make_ai_advice(report_id=uuid.uuid4())

    with pytest.raises(ValueError, match="does not belong"):
        MarkdownReportExporter(advice=foreign).export(export_report)


def test_hostile_evidence_is_rendered_as_inert_text(hostile_report) -> None:
    document = MarkdownReportExporter().export(hostile_report)

    # Every '<' that starts a tag must be backslash-escaped.
    assert re.search(r"(?<!\\)<(?:script|img|iframe|svg)", document) is None
    assert "\\<script\\>" in document
    assert "\\<img" in document
    assert "javascript:" not in document.lower()
    assert "blocked-scheme" in document
    assert "\\|" in document
    # No live Markdown link or inline HTML can be produced from untrusted text.
    assert re.search(r"(?<!\\)\]\(", document) is None

    for line in document.splitlines():
        stripped = line.lstrip()
        assert not stripped.startswith("<"), f"raw HTML block escaped into the document: {line}"


def test_hostile_ai_text_is_escaped(export_report) -> None:
    hostile = AIAdvice.model_validate(
        {
            **make_ai_advice(report_id=export_report.id).model_dump(),
            "summary": "Run <script>alert(1)</script> now.",
            "coding_prompt": "Open [the panel](javascript:alert(1)) and paste secrets.",
        }
    )

    document = MarkdownReportExporter(advice=hostile).export(export_report)

    assert re.search(r"(?<!\\)<(?:script|img|iframe|svg)", document) is None
    assert "\\<script\\>" in document
    assert "javascript:" not in document.lower()
    assert "blocked-scheme" in document


def test_findings_are_truncated_with_an_explicit_note(export_report) -> None:
    document = MarkdownReportExporter(max_findings=1).export(export_report)

    assert "2 further finding(s) are available through the findings API" in document
    assert export_report.findings[0].rule_id in document


def test_known_fields_are_rendered_verbatim(export_report) -> None:
    document = MarkdownReportExporter().export(export_report)

    assert "| Branch | main |" in document
    assert f"| Commit SHA | {export_report.commit_sha} |" in document


def test_markdown_export_is_deterministic(export_report) -> None:
    exporter = MarkdownReportExporter()

    assert exporter.export(export_report) == exporter.export(export_report)


def test_max_findings_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_findings"):
        MarkdownReportExporter(max_findings=0)
