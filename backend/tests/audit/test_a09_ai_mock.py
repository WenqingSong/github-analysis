"""A09 — AI mock business behaviour and the BE-11 seam.

No real provider, no network: every test either uses ``AI_MODE=mock`` through
the HTTP API or constructs ``AIAdvisorService`` with a recording mock.
"""

from __future__ import annotations

import asyncio
import json
import socket
from contextlib import contextmanager
from uuid import UUID, uuid4

import pytest

from app.application.ai.config import AIConfig
from app.application.ai.provider_resolver import ProviderIdentity
from app.application.ai.service import AIAdvisorService
from app.core.clock import SystemClock
from app.domain.enums import AIMode
from app.domain.models.ai import LLMRequest, LLMResponse
from app.domain.models.risk import Evidence, Finding
from app.infrastructure.llm.factory import ProviderFactory
from app.infrastructure.llm.mock_provider import MOCK_MODEL_NAME, MockLLMProvider
from tests.integration.assembly.support import (
    HARDCODED_PATH_REPO,
    SECRETS_REPO,
    components_of,
    get_report,
    make_settings,
    running_app,
    scan_once,
)

API = "/api/v1"


@contextmanager
def _scanning_app(
    tmp_path, *, ai_mode="mock", scenario="success", files=SECRETS_REPO, expect="COMPLETED"
):
    settings = make_settings(tmp_path, ai_mode=ai_mode, ai_mock_scenario=scenario)
    with running_app(settings, files=files) as client:
        _task, report = scan_once(client, expect=expect)
        yield client, report


# ---------------------------------------------------------------------------
# HTTP contract
# ---------------------------------------------------------------------------
def test_mock_advice_is_explicitly_simulated(tmp_path):
    with _scanning_app(tmp_path) as (client, report):
        response = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert response.status_code == 200, response.text
        advice = response.json()["data"]

        assert advice["status"] == "COMPLETED"
        assert advice["provider_mode"] == "mock"
        assert advice["simulated"] is True
        assert advice["model"] == MOCK_MODEL_NAME
        assert advice["prompt_version"]
        assert advice["report_id"] == report["id"]
        assert advice["summary"]

        finding_ids = {finding["id"] for finding in report["findings"]}
        referenced = {
            str(finding_id)
            for item in advice["remediation_plan"]
            for finding_id in item["related_finding_ids"]
        }
        assert referenced <= finding_ids
        assert referenced, "the mock must reference real findings"
        allowed_files = {
            evidence["file_path"]
            for finding in report["findings"]
            for evidence in finding["evidence"]
            if evidence.get("file_path")
        }
        for item in advice["remediation_plan"]:
            assert set(item["affected_files"]) <= allowed_files

        stored = client.get(f"{API}/reports/{report['id']}/ai")
        assert stored.status_code == 200
        assert stored.json()["data"]["id"] == advice["id"]
        missing_mode = client.get(f"{API}/reports/{report['id']}/ai?mode=real")
        assert missing_mode.json()["code"] == "NOT_FOUND"


def test_ai_never_changes_the_report_or_the_score(tmp_path):
    with _scanning_app(tmp_path) as (client, report):
        response = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert response.status_code == 200
        assert get_report(client, report["id"]) == report
        score_after = client.get(f"{API}/reports/{report['id']}/score").json()["data"]
        assert score_after == report["score"]


def test_repeated_request_returns_the_same_advice(tmp_path):
    with _scanning_app(tmp_path) as (client, report):
        first = client.post(f"{API}/reports/{report['id']}/ai", json={})
        second = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert second.status_code == 200
        assert second.json()["data"]["id"] == first.json()["data"]["id"]
        forced = client.post(f"{API}/reports/{report['id']}/ai", json={"force_regenerate": True})
        assert forced.status_code == 200
        assert forced.json()["data"]["id"] == first.json()["data"]["id"]


@pytest.mark.parametrize("scenario", ["provider_error", "timeout", "rate_limited"])
def test_provider_failures_are_reported_as_ai_provider_failed(tmp_path, scenario):
    with _scanning_app(tmp_path, scenario=scenario) as (client, report):
        response = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert response.status_code == 502, response.text
        assert response.json()["code"] == "AI_PROVIDER_FAILED"
        assert client.get(f"{API}/reports/{report['id']}").status_code == 200
        stored = client.get(f"{API}/reports/{report['id']}/ai")
        assert stored.status_code == 200
        assert stored.json()["data"]["status"] == "FAILED"
        assert stored.json()["data"]["summary"] == ""


@pytest.mark.parametrize("scenario", ["invalid_json", "invalid_schema", "hallucination"])
def test_invalid_responses_are_rejected(tmp_path, scenario):
    with _scanning_app(tmp_path, scenario=scenario) as (client, report):
        response = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert response.status_code == 502, response.text
        assert response.json()["code"] == "AI_RESPONSE_INVALID"
        stored = client.get(f"{API}/reports/{report['id']}/ai").json()["data"]
        assert stored["status"] == "FAILED"
        assert stored["remediation_plan"] == []


def test_disabled_and_real_modes_are_not_configured(tmp_path):
    with _scanning_app(tmp_path, ai_mode="disabled") as (client, report):
        disabled = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert disabled.status_code == 503
        assert disabled.json()["code"] == "AI_NOT_CONFIGURED"

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    with _scanning_app(real_dir, ai_mode="real") as (client, report):
        real = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert real.status_code == 503
        assert real.json()["code"] == "AI_NOT_CONFIGURED"
        stored = client.get(f"{API}/reports/{report['id']}/ai").json()["data"]
        assert stored["provider_mode"] == "real"
        assert stored["simulated"] is False
        assert stored["summary"] == ""
        assert any("mock" in text.lower() for text in stored["limitations"])


def test_partial_scan_advice_declares_the_limitation(tmp_path):
    broken = {
        "README.md": (
            "# Broken\n\n## Installation\n\npip install -e .\n\n## Usage\n\npython app.py\n"
        ),
        "pyproject.toml": '[project\nname = "broken"\n',
        "app.py": "print('x')\n",
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=broken) as client:
        _task, report = scan_once(client, expect="PARTIAL")
        response = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert response.status_code == 200, response.text
        advice = response.json()["data"]
        assert advice["limitations"]
        assert any("coverage" in text.lower() for text in advice["limitations"])


# ---------------------------------------------------------------------------
# Service level: concurrency, cache isolation, output sanitisation, BE-11
# ---------------------------------------------------------------------------
class RecordingMockProvider(MockLLMProvider):
    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.seen: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.seen.append(request)
        return await super().generate(request)


class StubRealProvider:
    """Minimal valid real-mode provider used to prove the BE-11 seam."""

    mode = AIMode.real
    provider = "stub-real"

    def __init__(self) -> None:
        self.seen: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.seen.append(request)
        payload = {
            "summary": "Deterministic findings were reviewed by the configured provider.",
            "recommended_environment": None,
            "remediation_plan": [],
            "coding_prompt": None,
            "limitations": ["Stub provider used by the audit."],
        }
        return LLMResponse(
            request_id=request.request_id,
            provider="stub-real",
            model="stub-real-1",
            provider_mode=AIMode.real,
            simulated=False,
            text=json.dumps(payload),
            finish_reason="stop",
            latency_ms=1.0,
        )


class SingleProviderResolver:
    def __init__(self, provider, *, mode: AIMode = AIMode.mock, model="mock-audit"):
        self._provider = provider
        self._mode = mode
        self._model = model

    def resolve(self, mode: AIMode) -> ProviderIdentity:
        return ProviderIdentity(provider=self._provider.provider, model=self._model, mode=mode)

    def is_available(self, mode: AIMode) -> bool:
        return mode is self._mode

    def create(self, mode: AIMode):
        if mode is not self._mode:
            raise AssertionError(f"unexpected mode {mode}")
        return self._provider


def _service(client, provider, *, mode: AIMode = AIMode.mock) -> AIAdvisorService:
    components = components_of(client)
    return AIAdvisorService(
        provider_resolver=SingleProviderResolver(provider, mode=mode),
        advice_store=components.stores.ai_advice,
        clock=SystemClock(),
        config=AIConfig(mode=mode, max_retries=0),
        redactor=components.redactor,
    )


def test_duplicate_generation_calls_the_provider_once(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client)
        stored = components_of(client).stores.reports.get(UUID(report["id"]))
        provider = RecordingMockProvider()
        service = _service(client, provider)

        async def _run_twice():
            return await service.generate(stored), await service.generate(stored)

        first, second = asyncio.run(_run_twice())
    assert first.id == second.id
    assert len(provider.seen) == 1


def test_concurrent_generation_is_serialised(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client)
        stored = components_of(client).stores.reports.get(UUID(report["id"]))
        provider = RecordingMockProvider()
        service = _service(client, provider)

        async def _run():
            return await asyncio.gather(
                service.generate(stored), service.generate(stored), service.generate(stored)
            )

        results = asyncio.run(_run())
    assert {advice.id for advice in results} == {results[0].id}
    assert len(provider.seen) == 1


def test_mock_and_real_advice_are_isolated(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client)
        components = components_of(client)
        stored = components.stores.reports.get(UUID(report["id"]))

        mock_service = _service(client, RecordingMockProvider())
        mock_advice = asyncio.run(mock_service.generate(stored))

        real_service = _service(client, StubRealProvider(), mode=AIMode.real)
        real_advice = asyncio.run(real_service.generate(stored))

        assert mock_advice.id != real_advice.id
        assert mock_advice.provider_mode is AIMode.mock
        assert real_advice.provider_mode is AIMode.real
        assert real_advice.simulated is False
        assert mock_advice.simulated is True
        latest_mock = components.stores.ai_advice.get_latest(stored.id, mode=AIMode.mock)
        latest_real = components.stores.ai_advice.get_latest(stored.id, mode=AIMode.real)
        assert latest_mock.id == mock_advice.id
        assert latest_real.id == real_advice.id


def test_model_output_is_sanitised_before_storage(tmp_path):
    marker = "sk-" + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2"
    settings = make_settings(tmp_path)
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client)
        components = components_of(client)
        stored = components.stores.reports.get(UUID(report["id"]))
        template = stored.findings[0]
        poisoned = Finding(
            id=uuid4(),
            rule_id=template.rule_id,
            category=template.category,
            severity=template.severity,
            confidence=template.confidence,
            title=f"Leaked credential {marker}",
            description=template.description,
            evidence=(Evidence(file_path="app.py", start_line=1),),
            fingerprint="f" * 32,
            occurrence_count=1,
            sources=template.sources,
        )
        report_with_poison = stored.model_copy(update={"findings": (*stored.findings, poisoned)})
        provider = RecordingMockProvider()
        service = _service(client, provider)
        advice = asyncio.run(service.generate(report_with_poison))
    assert marker not in json.dumps(advice.model_dump(mode="json"))
    assert any("redact" in text.lower() for text in advice.limitations), advice.limitations


def test_real_provider_seam_is_ready_for_be11():
    factory = ProviderFactory(real_provider=StubRealProvider(), real_model="stub-real-1")
    assert factory.is_available(AIMode.real) is True
    identity = factory.resolve(AIMode.real)
    assert identity.provider == "stub-real"
    assert factory.create(AIMode.real).provider == "stub-real"
    unavailable = ProviderFactory()
    assert unavailable.is_available(AIMode.real) is False


def test_mock_flow_performs_zero_network_requests(tmp_path, monkeypatch):
    def _forbidden(*_args, **_kwargs):
        raise AssertionError("a network connection was attempted")

    monkeypatch.setattr(socket.socket, "connect", _forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)

    with _scanning_app(tmp_path, files=HARDCODED_PATH_REPO) as (client, report):
        response = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert response.status_code == 200
        assert response.json()["data"]["provider_mode"] == "mock"
