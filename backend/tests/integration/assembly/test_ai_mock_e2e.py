"""Phase E5: real AI advisor business path in ``AI_MODE=mock``.

The advisor, context builder, prompt builder, validator, cache, mock transport and
advice store are the production implementations. A local socket guard proves that
no outbound LLM call is attempted.
"""

from __future__ import annotations

import socket
from pathlib import Path
from uuid import UUID

import pytest

from app.infrastructure.llm import MOCK_MODEL_NAME
from tests.integration.assembly.support import (
    NORMAL_REPO,
    SECRETS_REPO,
    components_of,
    make_settings,
    running_app,
    scan_once,
)


@pytest.fixture(autouse=True)
def no_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any attempt to open a socket fails the test (AI must stay local)."""

    def _blocked(*args: object, **kwargs: object) -> None:
        raise AssertionError("outbound network access is forbidden in AI mock mode")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


@pytest.fixture(scope="module")
def ai_client(tmp_path_factory: pytest.TempPathFactory):
    settings = make_settings(tmp_path_factory.mktemp("ai-mock"))
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")
        yield client, report


def test_mock_advice_is_generated_from_a_persisted_report(ai_client) -> None:
    client, report = ai_client
    response = client.post(f"/api/v1/reports/{report['id']}/ai", json={})
    assert response.status_code == 200, response.text
    advice = response.json()["data"]

    assert advice["report_id"] == report["id"]
    assert advice["status"] == "COMPLETED"
    assert advice["provider_mode"] == "mock"
    assert advice["simulated"] is True
    assert advice["model"] == MOCK_MODEL_NAME
    assert "mock" in advice["model"]
    assert advice["summary"]
    assert advice["prompt_version"] == "1.0.0"

    # Every referenced finding must exist in this report (no hallucination).
    finding_ids = {finding["id"] for finding in report["findings"]}
    referenced = {
        finding_id
        for item in advice["remediation_plan"]
        for finding_id in item["related_finding_ids"]
    }
    assert referenced
    assert referenced <= finding_ids, referenced - finding_ids

    # Mock advice never claims to be real model output.
    assert any("simulated" in limitation.lower() for limitation in advice["limitations"])


def test_advice_is_persisted_and_reused(ai_client) -> None:
    client, report = ai_client
    first = client.post(f"/api/v1/reports/{report['id']}/ai", json={}).json()["data"]

    fetched = client.get(f"/api/v1/reports/{report['id']}/ai")
    assert fetched.status_code == 200
    assert fetched.json()["data"]["id"] == first["id"]

    repeated = client.post(f"/api/v1/reports/{report['id']}/ai", json={})
    assert repeated.status_code == 200
    assert repeated.json()["data"]["id"] == first["id"]

    components = components_of(client)
    page = components.stores.ai_advice.list_by_report(UUID(report["id"]))
    assert page.total == 1
    assert str(page.items[0].id) == first["id"]
    assert page.items[0].provider_mode.value == "mock"


def test_ai_failure_does_not_touch_the_report(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, ai_mock_scenario="provider_error")
    with running_app(settings, files=NORMAL_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")
        before = client.get(f"/api/v1/reports/{report['id']}").json()["data"]

        response = client.post(f"/api/v1/reports/{report['id']}/ai", json={})
        assert response.status_code == 502, response.text
        assert response.json()["code"] == "AI_PROVIDER_FAILED"
        assert response.json()["request_id"]

        after = client.get(f"/api/v1/reports/{report['id']}").json()["data"]
        assert after == before

        # The failure is stored for observability, and it never becomes advice.
        latest = client.get(f"/api/v1/reports/{report['id']}/ai")
        assert latest.status_code == 200
        failed = latest.json()["data"]
        assert failed["status"] == "FAILED"
        assert failed["error_code"] == "AI_PROVIDER_FAILED"
        assert failed["summary"] == ""


def test_ai_mode_disabled_keeps_the_report_usable(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, ai_mode="disabled")
    with running_app(settings, files=NORMAL_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")
        response = client.post(f"/api/v1/reports/{report['id']}/ai", json={})
        assert response.status_code == 503
        assert response.json()["code"] == "AI_NOT_CONFIGURED"

        # Core reporting is unaffected by the AI mode.
        assert client.get(f"/api/v1/reports/{report['id']}").status_code == 200
        assert client.get(f"/api/v1/reports/{report['id']}/score").status_code == 200


def test_real_mode_is_explicitly_unavailable(tmp_path: Path) -> None:
    """``AI_MODE=real`` must refuse rather than impersonate a real model."""
    settings = make_settings(tmp_path, ai_mode="real")
    with running_app(settings, files=NORMAL_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")
        response = client.post(f"/api/v1/reports/{report['id']}/ai", json={})
        assert response.status_code == 503
        assert response.json()["code"] == "AI_NOT_CONFIGURED"

        advice = client.get(f"/api/v1/reports/{report['id']}/ai").json()["data"]
        assert advice["provider_mode"] == "real"
        assert advice["status"] == "FAILED"
        assert advice["simulated"] is False
        assert advice["summary"] == ""
        assert advice["remediation_plan"] == []
        assert any(
            "no mock" in limitation.lower() or "not configured" in limitation.lower()
            for limitation in advice["limitations"]
        ), advice["limitations"]
        # Core reporting is untouched by the AI mode.
        assert client.get(f"/api/v1/reports/{report['id']}").json()["data"] == report


def test_partial_report_advice_declares_the_coverage_limit(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(
        settings, files=NORMAL_REPO, gitleaks_binary="/nonexistent/gitleaks"
    ) as client:
        _, report = scan_once(client, expect="PARTIAL")
        advice = client.post(f"/api/v1/reports/{report['id']}/ai", json={}).json()["data"]

    assert advice["status"] == "COMPLETED"
    assert advice["provider_mode"] == "mock"
    joined = " ".join(advice["limitations"]).lower()
    # An incomplete scan must be declared as such in the advice itself.
    assert "partial" in joined or "incomplete" in joined or "coverage" in joined


def test_ai_route_rejects_unknown_reports(ai_client) -> None:
    client, _ = ai_client
    missing = "00000000-0000-0000-0000-000000000002"
    assert client.post(f"/api/v1/reports/{missing}/ai", json={}).status_code == 404
    assert client.get(f"/api/v1/reports/{missing}/ai").status_code == 404
