"""Acceptance test 13: every port is implemented by a test double."""

from __future__ import annotations

import uuid

from app.domain.ports import (
    AIAdviceStore,
    Clock,
    FileReader,
    FindingStore,
    LLMProvider,
    Redactor,
    ReportCache,
    ReportExporter,
    ReportStore,
    RepositoryProvider,
    RepositoryStore,
    RiskAggregator,
    Scanner,
    ScanPipeline,
    ScanTaskStore,
    ScoreEngine,
    SecretEngine,
    SnapshotAccess,
    TechnologyDetector,
)
from tests.factories import (
    make_ai_advice,
    make_coverage,
    make_inventory,
    make_metadata,
    make_repository_ref,
    make_scan_task,
    make_scanner_result,
    make_score,
    make_snapshot,
)
from tests.fakes import (
    FakeAIAdviceStore,
    FakeClock,
    FakeLLMProvider,
    FakeRedactor,
    FakeReportCache,
    FakeReportStore,
    FakeRepositoryProvider,
    FakeRepositoryStore,
    FakeRiskAggregator,
    FakeScanner,
    FakeScanPipeline,
    FakeScanTaskStore,
    FakeScoreEngine,
    FakeSecretEngine,
    FakeTechnologyDetector,
    InMemoryFileReader,
    make_aggregation_outcome,
)


def test_repository_provider_fake() -> None:
    fake = FakeRepositoryProvider(
        ref=make_repository_ref(), metadata=make_metadata(), snapshot=make_snapshot()
    )
    assert isinstance(fake, RepositoryProvider)
    repository_ref = fake.validate_url("https://github.com/acme/demo-service")
    assert repository_ref.full_name == "acme/demo-service"


def test_file_reader_fake() -> None:
    reader = InMemoryFileReader({"a.py": "print(1)\n"})
    assert isinstance(reader, FileReader)
    assert reader.read_text("a.py").startswith("print")


def test_scanner_and_detector_fakes(scan_context) -> None:
    scanner = FakeScanner(make_scanner_result())
    assert isinstance(scanner, Scanner)
    assert scanner.scan(scan_context).scanner_id == "completeness"

    detector = FakeTechnologyDetector(scan_context.technology)
    assert isinstance(detector, TechnologyDetector)
    assert detector.detect(scan_context.inventory, scan_context.reader).project_count == 1


def test_aggregator_and_score_fakes() -> None:
    outcome = make_aggregation_outcome(coverage=make_coverage())
    assert isinstance(FakeRiskAggregator(outcome), RiskAggregator)
    assert isinstance(FakeScoreEngine(make_score()), ScoreEngine)


def test_persistence_fakes() -> None:
    repository_store = FakeRepositoryStore()
    assert isinstance(repository_store, RepositoryStore)
    assert repository_store.upsert(make_metadata()).provider_repository_id == 424242

    task_store = FakeScanTaskStore()
    assert isinstance(task_store, ScanTaskStore)
    task = make_scan_task()
    task_store.create(task)
    assert task_store.get(task.id) == task

    report_store = FakeReportStore()
    assert isinstance(report_store, ReportStore)
    assert isinstance(report_store, FindingStore)

    advice_store = FakeAIAdviceStore()
    assert isinstance(advice_store, AIAdviceStore)
    advice_store.save(make_ai_advice())

    assert isinstance(FakeReportCache(), ReportCache)


def test_support_fakes(scan_context) -> None:
    assert isinstance(FakeSecretEngine(), SecretEngine)
    assert isinstance(FakeRedactor(), Redactor)
    assert isinstance(FakeLLMProvider(), LLMProvider)
    assert isinstance(FakeScanPipeline(), ScanPipeline)
    assert isinstance(FakeClock(), Clock)


def test_secret_engine_reports_unavailability() -> None:
    engine = FakeSecretEngine(available=False, error="binary missing")
    result = engine.scan(make_inventory(), InMemoryFileReader({}))
    assert result.available is False
    assert result.error == "binary missing"
    assert result.matches == ()


def test_scan_pipeline_fake_is_async() -> None:
    import asyncio

    pipeline = FakeScanPipeline()
    task_id = uuid.uuid4()
    asyncio.run(pipeline.run(task_id))
    assert pipeline.started == [task_id]


def test_snapshot_access_port_is_declared() -> None:
    assert hasattr(SnapshotAccess, "reader_for")
    assert hasattr(SnapshotAccess, "release")


def test_report_exporter_port_is_declared() -> None:
    assert hasattr(ReportExporter, "export")
