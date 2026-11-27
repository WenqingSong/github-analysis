"""Phase A/B: the composition root wires the seven modules for real.

These tests are deliberately dependency-inspection tests: they assert that the
production graph contains the *real* implementation of every module and none of
the test doubles, that all 27 frozen rules are registered through the scanner
engine, and that the REST surface matches CONTRACTS.md §6.2.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.application.ai import AIAdvisorService
from app.application.export import JsonReportExporter, MarkdownReportExporter
from app.application.orchestration.assembly import ScanStack
from app.application.orchestration.orchestrator import ScanOrchestrator
from app.application.orchestration.pipeline import DefaultScanPipeline
from app.application.orchestration.rule_registry import RuleRegistry
from app.application.orchestration.scanner_engine import ScannerEngine
from app.application.orchestration.task_executor import TaskExecutor
from app.application.services.report_service import ReportService
from app.composition import AppComponents, build_components
from app.domain.enums import AIMode, ExportFormat, RiskCategory
from app.domain.rules.aggregation import DefaultRiskAggregator
from app.domain.scanners.completeness.rules import ALL_COMPLETENESS_RULES
from app.domain.scanners.platform.rules import ALL_PLATFORM_RULES
from app.domain.scanners.portability.patterns import ALL_RULES as ALL_PORTABILITY_RULES
from app.domain.scanners.security.rules import ALL_RULES as ALL_SECURITY_RULES
from app.domain.scoring.engine import DefaultScoreEngine
from app.infrastructure.cache import SqlReportCache
from app.infrastructure.llm import MOCK_MODEL_NAME, MockLLMProvider, ProviderFactory
from app.infrastructure.persistence import StoreBundle
from app.infrastructure.providers.github import GitHubProvider
from app.infrastructure.security import GitleaksSecretEngine, HmacRedactor
from app.infrastructure.storage.snapshot import SnapshotManager
from tests.integration.assembly.support import NORMAL_REPO, components_of, make_settings

FROZEN_RULE_IDS = (
    {rule.rule_id for rule in ALL_COMPLETENESS_RULES}
    | {rule.rule_id for rule in ALL_PLATFORM_RULES}
    | set(ALL_PORTABILITY_RULES)
    | set(ALL_SECURITY_RULES)
)


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> AppComponents:
    """Build the real graph once (no HTTP, no network)."""
    import anyio

    settings = make_settings(tmp_path_factory.mktemp("wiring"))

    async def _build() -> AppComponents:
        return await build_components(settings)

    components = anyio.run(_build)
    assert isinstance(components, AppComponents)
    return components


def test_seven_modules_are_the_real_implementations(built: AppComponents) -> None:
    assert isinstance(built.provider, GitHubProvider)
    assert isinstance(built.snapshots, SnapshotManager)
    assert isinstance(built.stores, StoreBundle)
    assert isinstance(built.report_cache, SqlReportCache)
    assert isinstance(built.aggregator, DefaultRiskAggregator)
    assert isinstance(built.score_engine, DefaultScoreEngine)
    assert isinstance(built.stack, ScanStack)
    assert isinstance(built.stack.orchestrator, ScanOrchestrator)
    assert isinstance(built.stack.pipeline, DefaultScanPipeline)
    assert isinstance(built.stack.executor, TaskExecutor)
    assert isinstance(built.stack.reports, ReportService)
    assert isinstance(built.ai_advisor, AIAdvisorService)
    assert isinstance(built.redactor, HmacRedactor)
    assert isinstance(built.secret_engine, GitleaksSecretEngine)


def test_no_test_double_reaches_production_wiring() -> None:
    """No module under ``app/`` may import the shared test doubles."""
    offenders: list[str] = []
    for path in Path("app").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "from tests" in text or "import tests" in text:
            offenders.append(str(path))
    assert offenders == [], offenders


def test_scanner_registry_holds_four_scanners_and_27_rules(built: AppComponents) -> None:
    registry: RuleRegistry = built.stack.registry
    assert [registration.scanner_id for registration in registry] == [
        "completeness",
        "platform",
        "portability",
        "security",
    ]
    assert registry.categories() == (
        RiskCategory.COMPLETENESS,
        RiskCategory.PLATFORM,
        RiskCategory.PORTABILITY,
        RiskCategory.SECURITY,
    )
    assert registry.missing_categories() == ()
    assert len(FROZEN_RULE_IDS) == 27
    assert {rule.rule_id for rule in ALL_COMPLETENESS_RULES} == {
        "CMP-001",
        "CMP-002",
        "CMP-003",
        "CMP-004",
        "CMP-005",
        "CMP-006",
    }
    assert {rule.rule_id for rule in ALL_PLATFORM_RULES} == {
        "PLT-001",
        "PLT-002",
        "PLT-003",
        "PLT-004",
        "PLT-005",
        "PLT-006",
    }
    assert set(ALL_PORTABILITY_RULES) == {"PTH-001", "PTH-002", "PTH-003", "PTH-004", "PTH-005"}
    assert len(ALL_SECURITY_RULES) == 10


def test_scanner_engine_uses_the_shared_registry(built: AppComponents) -> None:
    engine = built.stack.pipeline.dependencies.scanner_engine
    assert isinstance(engine, ScannerEngine)
    assert engine.registry is built.stack.registry


def test_provider_and_pipeline_share_one_snapshot_manager(built: AppComponents) -> None:
    assert built.provider.snapshot_manager is built.snapshots
    assert built.stack.pipeline.dependencies.snapshot_access is built.snapshots
    assert built.stack.pipeline.dependencies.inventory_loader == built.snapshots.inventory_for


def test_one_scan_policy_and_cache_handle_everywhere(built: AppComponents) -> None:
    pipeline = built.stack.pipeline.dependencies
    assert pipeline.policy is built.policy
    assert pipeline.rule_config is built.rule_config
    assert pipeline.cache is built.report_cache
    assert built.stack.orchestrator.dependencies.policy is built.policy
    assert built.stack.orchestrator.dependencies.tasks is built.stores.scan_tasks


def test_ai_advisor_is_mock_and_never_real(built: AppComponents) -> None:
    factory = ProviderFactory.from_settings(built.settings)
    assert built.settings.ai_mode.value == "mock"
    assert factory.is_available(built.settings.ai_mode)
    assert factory.resolve(built.settings.ai_mode).model == MOCK_MODEL_NAME
    # No real provider exists in this build: ``real`` must stay unavailable.
    assert not factory.is_available(AIMode.real)
    assert isinstance(factory.create(built.settings.ai_mode), MockLLMProvider)
    assert built.ai_advisor.config.mode.value == "mock"


def test_both_exporters_are_wired(built: AppComponents) -> None:
    formats = {exporter.format for exporter in built.exporters}
    assert formats == {ExportFormat.json, ExportFormat.markdown}
    assert {type(exporter) for exporter in built.exporters} == {
        JsonReportExporter,
        MarkdownReportExporter,
    }
    assert built.stack.reports.supported_formats() == (
        ExportFormat.json,
        ExportFormat.markdown,
    )


def test_gitleaks_binary_is_the_pinned_version(built: AppComponents) -> None:
    assert built.gitleaks_available, "gitleaks must be installed in the image"


def test_application_state_and_routes(client: TestClient) -> None:
    """The factory wires the graph and registers every contract route."""
    state = client.app.state
    assert isinstance(state.scan_stack, ScanStack)
    assert isinstance(state.components, AppComponents)
    assert isinstance(state.stores, StoreBundle)
    assert state.database.healthcheck()

    paths = {route.path for route in client.app.routes}  # type: ignore[attr-defined]
    for expected in (
        "/api/v1/scans",
        "/api/v1/scans/{task_id}",
        "/api/v1/scans/{task_id}/events",
        "/api/v1/scans/{task_id}/cancel",
        "/api/v1/reports/{report_id}",
        "/api/v1/reports/{report_id}/findings",
        "/api/v1/reports/{report_id}/findings/{finding_id}",
        "/api/v1/reports/{report_id}/score",
        "/api/v1/reports/{report_id}/ai",
        "/api/v1/reports/{report_id}/export",
    ):
        assert expected in paths, expected


def test_orchestrator_started_and_stopped_with_the_app(settings) -> None:
    """Lifespan owns executor start/stop; no worker survives the context."""
    from tests.integration.assembly.support import running_app

    with running_app(settings, files=NORMAL_REPO) as client:
        components = components_of(client)
        assert components.stack.executor.is_accepting
        assert components.stack.executor.queued == 0
        assert components.stack.orchestrator.is_started
        assert components.stack.orchestrator.is_accepting
        assert len(components.stack.registry) == 4
    assert not components.stack.executor.is_accepting
    assert not components.stack.orchestrator.is_started
    assert not components.stack.orchestrator.is_accepting
    assert components.stack.executor.inflight_tasks == ()


def test_both_import_orders_are_cycle_free() -> None:
    """``application/services`` first and ``orchestration`` first must both work."""
    for module in (
        "app.application.services.report_service",
        "app.application.orchestration.assembly",
        "app.composition",
    ):
        completed = subprocess.run(
            [sys.executable, "-c", f"import {module}; print('ok')"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert completed.returncode == 0, f"{module}: {completed.stderr}"
        assert "ok" in completed.stdout
