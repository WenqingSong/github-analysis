"""POST/GET /scans contract, error envelopes and queue admission."""

from __future__ import annotations

import threading
import uuid

import pytest
from fastapi.testclient import TestClient

from app.application.orchestration.runtime import ScanLimits
from app.core.errors import AppError, ErrorCode
from tests.integration.api.conftest import (
    build_app,
    get_task,
    submit_scan,
    wait_for_terminal,
    wait_until,
)
from tests.unit.orchestration.support import (
    FakeSnapshotAccess,
    GatedScanner,
    IncrementingProvider,
    build_bundle,
    make_scanner_results,
)

SCAN_URL = "https://github.com/acme/demo-service"


@pytest.mark.integration
def test_create_scan_returns_202_and_completes(client: TestClient, gate) -> None:
    gate.set()
    response = client.post("/api/v1/scans", json={"repository_url": SCAN_URL})

    assert response.status_code == 202
    body = response.json()
    assert body["code"] == "OK"
    assert body["message"] == "success"
    assert uuid.UUID(body["request_id"])
    assert response.headers["X-Request-ID"] == body["request_id"]
    accepted = body["data"]
    assert accepted["status"] == "QUEUED"
    assert accepted["progress"] == 0

    task = wait_for_terminal(client, accepted["task_id"])
    assert task["status"] == "COMPLETED"
    assert task["progress"] == 100
    assert task["report_id"] is not None
    assert task["cache_hit"] is False
    assert task["started_at"].endswith("Z")
    assert task["finished_at"].endswith("Z")


@pytest.mark.integration
def test_request_id_header_is_reused(client: TestClient, gate) -> None:
    gate.set()
    request_id = str(uuid.uuid4())
    response = client.post(
        "/api/v1/scans",
        json={"repository_url": SCAN_URL},
        headers={"X-Request-ID": request_id},
    )
    assert response.status_code == 202
    assert response.json()["request_id"] == request_id


@pytest.mark.integration
@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("http://github.com/acme/demo-service", ErrorCode.INVALID_REQUEST),
        ("https://gitlab.com/acme/demo-service", ErrorCode.UNSUPPORTED_PROVIDER),
        ("https://github.com/acme", ErrorCode.INVALID_REQUEST),
        ("not-a-url", ErrorCode.INVALID_REQUEST),
    ],
)
def test_invalid_url_is_rejected_with_422(client: TestClient, url: str, code: ErrorCode) -> None:
    response = client.post("/api/v1/scans", json={"repository_url": url})

    assert response.status_code == 422
    body = response.json()
    assert body["code"] == code.value
    assert body["data"] is None


@pytest.mark.integration
def test_provider_validation_error_keeps_its_own_code(client: TestClient, bundle) -> None:
    def _reject(url: str):
        raise AppError(ErrorCode.INVALID_REPOSITORY_URL, "owner is not a valid GitHub login")

    bundle.provider.validate_url = _reject  # type: ignore[method-assign]
    response = client.post(
        "/api/v1/scans",
        json={"repository_url": "https://github.com/In_valid/repo"},
    )

    assert response.status_code == 422
    assert response.json()["code"] == ErrorCode.INVALID_REPOSITORY_URL.value


@pytest.mark.integration
def test_private_repository_returns_404(client: TestClient, bundle) -> None:
    bundle.provider.metadata = bundle.provider.metadata.model_copy(update={"is_private": True})
    response = client.post("/api/v1/scans", json={"repository_url": SCAN_URL})

    assert response.status_code == 404
    assert response.json()["code"] == ErrorCode.REPOSITORY_NOT_FOUND.value


@pytest.mark.integration
def test_get_unknown_task_returns_404_envelope(client: TestClient) -> None:
    response = client.get(f"/api/v1/scans/{uuid.uuid4()}")

    assert response.status_code == 404
    body = response.json()
    assert body["code"] == ErrorCode.SCAN_NOT_FOUND.value
    assert body["message"] == "Scan task does not exist"
    assert body["data"] is None


@pytest.mark.integration
def test_malformed_task_id_returns_422(client: TestClient) -> None:
    response = client.get("/api/v1/scans/not-a-uuid")

    assert response.status_code == 422
    assert response.json()["code"] == ErrorCode.INVALID_REQUEST.value


@pytest.mark.integration
def test_cache_hit_is_exposed_on_the_task(client: TestClient, gate) -> None:
    gate.set()
    first = submit_scan(client)
    first_task = wait_for_terminal(client, first["task_id"])

    second = submit_scan(client)
    second_task = get_task(client, second["task_id"])

    assert second_task["status"] == "COMPLETED"
    assert second_task["cache_hit"] is True
    assert second_task["report_id"] == first_task["report_id"]


@pytest.mark.integration
def test_cancel_terminal_task_returns_409(client: TestClient, gate) -> None:
    gate.set()
    accepted = submit_scan(client)
    wait_for_terminal(client, accepted["task_id"])

    response = client.post(f"/api/v1/scans/{accepted['task_id']}/cancel")

    assert response.status_code == 409
    body = response.json()
    assert body["code"] == ErrorCode.SCAN_NOT_CANCELLABLE.value
    assert body["data"] is None


@pytest.mark.integration
def test_cancel_running_task_reaches_cancelled(client: TestClient, gate, entered) -> None:
    accepted = submit_scan(client)
    wait_until(entered.is_set)

    response = client.post(f"/api/v1/scans/{accepted['task_id']}/cancel")
    assert response.status_code == 202

    task = wait_for_terminal(client, accepted["task_id"])
    assert task["status"] == "CANCELLED"
    assert task["report_id"] is None
    gate.set()


@pytest.mark.integration
def test_queue_full_returns_429(api_settings, exporters) -> None:
    gate = threading.Event()
    entered = threading.Event()
    bundle = build_bundle(
        settings=api_settings,
        provider=IncrementingProvider(),
        scanners=[
            GatedScanner(result, gate=gate, on_enter=entered.set)
            for result in make_scanner_results().values()
        ],
        snapshot_access=FakeSnapshotAccess(),
        exporters=exporters,
        limits=ScanLimits(
            timeout_seconds=30,
            max_concurrent=1,
            max_queued=1,
            heartbeat_seconds=0.05,
            shutdown_grace_seconds=1.0,
        ),
    )
    with TestClient(build_app(bundle, api_settings)) as local_client:
        first = submit_scan(local_client)
        wait_until(entered.is_set)
        second = submit_scan(local_client)
        assert second["task_id"] != first["task_id"]

        rejected = local_client.post("/api/v1/scans", json={"repository_url": SCAN_URL})
        gate.set()

    assert rejected.status_code == 429
    assert rejected.json()["code"] == ErrorCode.SCAN_QUEUE_FULL.value
    assert rejected.json()["data"] is None


@pytest.mark.integration
def test_openapi_exposes_only_implemented_routes(client: TestClient, api_app) -> None:
    spec = api_app.openapi()
    paths = set(spec["paths"])
    assert "/api/v1/scans" in paths
    assert "/api/v1/scans/{task_id}" in paths
    assert "/api/v1/scans/{task_id}/events" in paths
    assert "/api/v1/reports/{report_id}" in paths
    assert "/api/v1/reports/{report_id}/findings" in paths
    assert "/api/v1/reports/{report_id}/findings/{finding_id}" in paths
    assert "/api/v1/reports/{report_id}/score" in paths
    assert "/api/v1/reports/{report_id}/ai" in paths
    assert "/api/v1/reports/{report_id}/export" in paths
    # P2 routes are not implemented and must not appear.
    assert "/api/v1/reports/compare" not in paths
    assert "/api/v1/repositories/{repository_id}/reports" not in paths
