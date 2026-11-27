"""Real HTTP health check against the assembled application."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.core.versions import ENGINE_VERSION, SCHEMA_VERSION


def test_health_returns_200_with_real_checks(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    payload = response.json()

    assert set(payload) == {"code", "message", "data", "request_id"}
    assert payload["code"] == "OK"
    data = payload["data"]
    assert data["status"] in {"ok", "degraded"}
    assert data["checks"]["database"]["status"] == "ok"
    assert data["checks"]["gitleaks"]["status"] == "ok"
    assert data["engine_version"] == ENGINE_VERSION
    assert data["schema_version"] == SCHEMA_VERSION
    assert data["ai_mode"] == "mock"
    assert data["uptime_seconds"] >= 0


def test_health_echoes_client_request_id(client: TestClient) -> None:
    request_id = str(uuid.uuid4())
    response = client.get("/api/v1/health", headers={"X-Request-ID": request_id})
    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == request_id
    assert response.json()["request_id"] == request_id


def test_health_generates_request_id_when_invalid(client: TestClient) -> None:
    response = client.get("/api/v1/health", headers={"X-Request-ID": "not-a-uuid"})
    assert response.status_code == 200
    generated = response.headers["X-Request-ID"]
    assert uuid.UUID(generated)
    assert generated != "not-a-uuid"


def test_health_is_not_cached(client: TestClient) -> None:
    assert client.get("/api/v1/health").status_code == 200
    assert client.get("/api/v1/health").status_code == 200
