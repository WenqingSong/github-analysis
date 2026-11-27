"""JSON export: complete, immutable, advice-labelled serialisation."""

from __future__ import annotations

import json
import uuid
from decimal import Decimal

import pytest

from app.application.export import JsonReportExporter
from app.domain.enums import ExportFormat
from app.domain.ports.support import ReportExporter
from tests.factories.builders import make_ai_advice


def test_exporter_satisfies_the_frozen_port() -> None:
    exporter = JsonReportExporter()

    assert isinstance(exporter, ReportExporter)
    assert exporter.exporter_id == "report-json"
    assert exporter.format is ExportFormat.json
    assert exporter.media_type == "application/json"


def test_json_export_preserves_every_report_field(export_report) -> None:
    document = json.loads(JsonReportExporter().export(export_report))
    report = document["report"]

    assert report["id"] == str(export_report.id)
    assert report["repository_id"] == str(export_report.repository_id)
    assert report["task_id"] == str(export_report.task_id)
    assert report["commit_sha"] == export_report.commit_sha
    assert len(report["commit_sha"]) == 40
    assert report["branch"] == export_report.branch
    for field in (
        "schema_version",
        "engine_version",
        "rule_version",
        "scoring_version",
        "scan_policy_version",
        "scan_config_hash",
    ):
        assert report[field] == getattr(export_report, field)
    assert report["created_at"] == "2026-01-01T12:00:00Z"


def test_json_export_preserves_coverage_and_scope(export_report) -> None:
    report = json.loads(JsonReportExporter().export(export_report))["report"]
    coverage = report["coverage"]

    assert coverage["status"] == export_report.coverage.status.value
    assert coverage["total_files"] == export_report.coverage.total_files
    assert coverage["eligible_files"] == export_report.coverage.eligible_files
    assert coverage["scanned_files"] == export_report.coverage.scanned_files
    assert coverage["excluded_files"] == export_report.coverage.excluded_files
    assert coverage["unscanned_files"] == export_report.coverage.unscanned_files
    assert coverage["coverage_ratio"] == float(export_report.coverage.coverage_ratio)
    assert coverage["engine_statuses"] == {
        key: status.value for key, status in export_report.coverage.engine_statuses.items()
    }


def test_json_export_preserves_score_and_deductions(export_report) -> None:
    score = json.loads(JsonReportExporter().export(export_report))["report"]["score"]

    assert score["final_score"] == export_report.score.final_score
    assert score["raw_score"] == float(export_report.score.raw_score)
    assert score["readiness_level"] == export_report.score.readiness_level.value
    assert score["provisional"] is False
    assert score["security_gate_triggered"] is False
    assert len(score["dimensions"]) == len(export_report.score.dimensions)
    assert len(score["deductions"]) == len(export_report.score.deductions)
    for exported, source in zip(score["deductions"], export_report.score.deductions, strict=True):
        assert exported["rule_id"] == source.rule_id
        assert exported["unit_deduction"] == float(source.unit_deduction)
        assert exported["raw_deduction"] == float(source.raw_deduction)
        assert exported["applied_deduction"] == float(source.applied_deduction)
        assert exported["capped"] is source.capped
        assert exported["finding_ids"] == [str(value) for value in source.finding_ids]


def test_json_export_never_recomputes_the_score(export_report) -> None:
    score = json.loads(JsonReportExporter().export(export_report))["report"]["score"]

    weighted = sum(
        Decimal(str(dimension["effective_weight"])) * Decimal(str(dimension["score"]))
        for dimension in score["dimensions"]
    )
    assert Decimal(str(score["raw_score"])) == weighted
    assert score["final_score"] == export_report.score.final_score
    assert score["readiness_level"] == export_report.score.readiness_level.value


def test_json_export_preserves_risk_evidence(export_report) -> None:
    report = json.loads(JsonReportExporter().export(export_report))["report"]

    assert report["risk_summary"]["total_findings"] == len(export_report.findings)
    assert len(report["findings"]) == len(export_report.findings)
    exported_ids = {finding["id"] for finding in report["findings"]}
    assert exported_ids == {str(finding.id) for finding in export_report.findings}

    for exported in report["findings"]:
        assert exported["fingerprint"]
        assert exported["rule_id"]
        assert exported["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        assert exported["evidence"]
        for evidence in exported["evidence"]:
            assert evidence["redacted"] is True
            assert "raw_secret" not in evidence
            assert "raw_secret" not in json.dumps(evidence)
    assert "raw_secret" not in json.dumps(report)


def test_json_export_of_a_partial_report_has_no_score(partial_report) -> None:
    document = json.loads(JsonReportExporter().export(partial_report))
    report = document["report"]

    assert report["coverage"]["status"] == "PARTIAL"
    assert report["score"]["provisional"] is True
    assert report["score"]["final_score"] is None
    assert report["score"]["raw_score"] is None
    assert report["score"]["readiness_level"] == "UNKNOWN"
    assert partial_report.is_cacheable is False


def test_ai_advice_is_embedded_with_explicit_source_markers(export_report) -> None:
    advice = make_ai_advice(report_id=export_report.id, finding_ids=(export_report.findings[0].id,))

    document = json.loads(JsonReportExporter(advice=advice).export(export_report))

    assert document["ai_advice"]["id"] == str(advice.id)
    assert document["ai_advice"]["report_id"] == str(export_report.id)
    source = document["ai_advice_source"]
    assert source["provider_mode"] == "mock"
    assert source["simulated"] is True
    assert "mock" in source["model"]
    assert source["status"] == "COMPLETED"
    assert source["prompt_version"] == advice.prompt_version


def test_without_advice_the_key_is_absent(export_report) -> None:
    document = json.loads(JsonReportExporter().export(export_report))

    assert "ai_advice" not in document
    assert "ai_advice_source" not in document


def test_advice_of_another_report_is_rejected(export_report) -> None:
    foreign = make_ai_advice(report_id=uuid.uuid4())

    with pytest.raises(ValueError, match="does not belong"):
        JsonReportExporter(advice=foreign).export(export_report)


def test_advice_resolver_is_consulted_per_export(export_report) -> None:
    advice = make_ai_advice(report_id=export_report.id)
    calls: list = []

    def resolver(report):
        calls.append(report.id)
        return advice

    exporter = JsonReportExporter(advice_resolver=resolver)
    document = json.loads(exporter.export(export_report))

    assert calls == [export_report.id]
    assert document["ai_advice"]["id"] == str(advice.id)

    untouched = json.loads(
        JsonReportExporter(advice_resolver=lambda report: None).export(export_report)
    )
    assert "ai_advice" not in untouched


def test_json_export_is_deterministic(export_report) -> None:
    exporter = JsonReportExporter()

    assert exporter.export(export_report) == exporter.export(export_report)
