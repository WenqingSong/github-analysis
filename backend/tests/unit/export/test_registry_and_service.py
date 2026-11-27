"""Export registry plus the BE-07 collaboration seam (ReportService)."""

from __future__ import annotations

import json
import re
import uuid

import pytest

import app.application.orchestration  # noqa: F401  (BE-07 package import order)
from app.application.ai import AIAdvisorService, AIConfig
from app.application.export import (
    ExportResult,
    JsonReportExporter,
    MarkdownReportExporter,
    ReportExportRegistry,
)
from app.application.services.report_service import ReportService
from app.core.errors import AppError, ErrorCode
from app.domain.enums import AIMode, AIStatus, ExportFormat
from app.domain.ports.support import ReportExporter
from app.infrastructure.llm import ProviderFactory
from tests.fakes.fakes import FakeAIAdviceStore, FakeClock, FakeReportStore


def test_registry_exposes_the_two_frozen_formats() -> None:
    registry = ReportExportRegistry()

    assert registry.formats == (ExportFormat.json, ExportFormat.markdown)
    for format_, exporter_type in (
        (ExportFormat.json, JsonReportExporter),
        (ExportFormat.markdown, MarkdownReportExporter),
    ):
        exporter = registry.get_exporter(format_)
        assert isinstance(exporter, exporter_type)
        assert isinstance(exporter, ReportExporter)


def test_registry_accepts_string_formats() -> None:
    registry = ReportExportRegistry()

    assert registry.get_exporter("json").format is ExportFormat.json
    assert registry.get_exporter(" MARKDOWN ").format is ExportFormat.markdown


def test_registry_rejects_unknown_formats() -> None:
    registry = ReportExportRegistry()

    with pytest.raises(AppError) as excinfo:
        registry.get_exporter("pdf")

    assert excinfo.value.code is ErrorCode.EXPORT_UNSUPPORTED
    assert excinfo.value.http_status == 422


def test_registry_reports_missing_exporters(export_report) -> None:
    registry = ReportExportRegistry(factories={})

    with pytest.raises(AppError) as excinfo:
        registry.export(export_report, ExportFormat.json)

    assert excinfo.value.code is ErrorCode.EXPORT_UNSUPPORTED


def test_registry_returns_media_type_and_safe_filename(export_report) -> None:
    registry = ReportExportRegistry()

    json_result = registry.export(export_report, ExportFormat.json)
    markdown_result = registry.export(export_report, ExportFormat.markdown)

    assert isinstance(json_result, ExportResult)
    assert json_result.media_type == "application/json"
    assert markdown_result.media_type.startswith("text/markdown")
    for result, suffix in ((json_result, "json"), (markdown_result, "md")):
        assert re.fullmatch(
            rf"repolens-report-[0-9a-f]{{7}}-[0-9a-f]{{8}}\.{suffix}", result.filename
        ), result.filename
        assert export_report.commit_sha.startswith(result.filename.split("-")[2])
    assert json.loads(json_result.content)["report"]["commit_sha"] == export_report.commit_sha


def test_registry_binds_advice_at_export_time(export_report) -> None:
    from tests.factories.builders import make_ai_advice

    advice = make_ai_advice(report_id=export_report.id)
    registry = ReportExportRegistry(advice_resolver=lambda report: advice)

    result = registry.export(export_report, ExportFormat.markdown)

    assert "| Simulated | yes |" in result.content
    assert "Simulated output" in result.content


def _build_report_service(report, *, scenario: str = "success", formats=None):
    """Wire BE-08 into BE-07's ``ReportService`` exactly as BE-09 would."""
    reports = FakeReportStore()
    reports.save(report)
    advice_store = FakeAIAdviceStore()
    advisor = AIAdvisorService(
        provider_resolver=ProviderFactory(mock_scenario=scenario),
        advice_store=advice_store,
        clock=FakeClock(),
        config=AIConfig(),
    )
    registry = ReportExportRegistry(
        advice_resolver=lambda item: advice_store.get_latest(item.id, mode=AIMode.mock)
    )
    selected = formats or (ExportFormat.json, ExportFormat.markdown)
    service = ReportService(
        reports=reports,
        findings=reports,
        ai_advice=advice_store,
        advisor=advisor,
        exporters=[registry.get_exporter(format_) for format_ in selected],
    )
    return service, reports, advice_store


async def test_report_service_generates_and_exports_advice(export_report) -> None:
    service, reports, advice_store = _build_report_service(export_report)

    advice = await service.request_advice(export_report.id)
    stored = await service.get_advice(export_report.id)

    assert advice.status is AIStatus.COMPLETED
    assert stored.id == advice.id
    assert len(advice_store.items) == 1

    markdown = await service.export(export_report.id, ExportFormat.markdown)
    assert markdown.filename.endswith(".md")
    assert "| Provider mode | mock |" in markdown.content
    assert "Simulated output" in markdown.content

    payload = json.loads((await service.export(export_report.id, ExportFormat.json)).content)
    assert payload["ai_advice"]["id"] == str(advice.id)
    assert payload["ai_advice_source"]["simulated"] is True
    # The report is never modified by AI advice generation.
    assert reports.get(export_report.id).ai_status is AIStatus.NOT_REQUESTED


async def test_report_service_maps_ai_failure_without_breaking_the_report(export_report) -> None:
    service, reports, _ = _build_report_service(export_report, scenario="provider_error")

    with pytest.raises(AppError) as excinfo:
        await service.request_advice(export_report.id)

    assert excinfo.value.code is ErrorCode.AI_PROVIDER_FAILED
    assert excinfo.value.http_status == 502
    assert reports.get(export_report.id) is not None
    assert reports.get(export_report.id).score.final_score == export_report.score.final_score

    # The failed advice is still exportable, labelled as a failed mock attempt.
    markdown = await service.export(export_report.id, ExportFormat.markdown)
    assert "| Status | FAILED |" in markdown.content
    assert "AI_PROVIDER_FAILED" in markdown.content
    assert "| Provider mode | mock |" in markdown.content
    assert "Simulated output" in markdown.content


async def test_report_service_rejects_unregistered_export_format(export_report) -> None:
    service, _, _ = _build_report_service(export_report, formats=(ExportFormat.json,))

    with pytest.raises(AppError) as excinfo:
        await service.export(export_report.id, ExportFormat.markdown)

    assert excinfo.value.code is ErrorCode.EXPORT_UNSUPPORTED


async def test_export_of_an_unknown_report_is_a_not_found() -> None:
    from tests.factories.builders import make_report

    service, _, _ = _build_report_service(make_report())

    with pytest.raises(AppError) as excinfo:
        await service.export(uuid.uuid4(), ExportFormat.json)

    assert excinfo.value.code is ErrorCode.REPORT_NOT_FOUND
