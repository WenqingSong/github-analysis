"""Public test doubles (import from ``tests.fakes``)."""

from __future__ import annotations

from tests.fakes.fakes import (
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
    make_secret_match,
)

__all__ = [
    "FakeAIAdviceStore",
    "FakeClock",
    "FakeLLMProvider",
    "FakeRedactor",
    "FakeReportCache",
    "FakeReportStore",
    "FakeRepositoryProvider",
    "FakeRepositoryStore",
    "FakeRiskAggregator",
    "FakeScanPipeline",
    "FakeScanTaskStore",
    "FakeScanner",
    "FakeScoreEngine",
    "FakeSecretEngine",
    "FakeTechnologyDetector",
    "InMemoryFileReader",
    "make_aggregation_outcome",
    "make_secret_match",
]
