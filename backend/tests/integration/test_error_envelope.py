"""Unified error handling over real HTTP."""

from __future__ import annotations

from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.main import create_app


def _assert_envelope(payload: dict) -> None:
    assert set(payload) == {"code", "message", "data", "request_id"}
    assert payload["data"] is None
    assert payload["code"] != "OK"


def test_unknown_route_returns_not_found_envelope(client: TestClient) -> None:
    response = client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    payload = response.json()
    _assert_envelope(payload)
    assert payload["code"] == "NOT_FOUND"


def test_wrong_method_returns_method_not_allowed(client: TestClient) -> None:
    response = client.post("/api/v1/health")
    assert response.status_code == 405
    assert response.json()["code"] == "METHOD_NOT_ALLOWED"


def test_validation_error_is_enveloped(settings: Settings) -> None:
    app = create_app(settings)

    class Body(BaseModel):
        value: int

    @app.post("/_test/echo")
    def echo(body: Body) -> dict[str, int]:
        return {"value": body.value}

    with TestClient(app) as test_client:
        response = test_client.post("/_test/echo", json={"value": "not-an-int"})

    assert response.status_code == 422
    payload = response.json()
    _assert_envelope(payload)
    assert payload["code"] == "INVALID_REQUEST"


def test_app_error_uses_declared_status(settings: Settings) -> None:
    app = create_app(settings)

    @app.get("/_test/boom")
    def boom() -> None:
        raise AppError(ErrorCode.REPORT_NOT_FOUND)

    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.get("/_test/boom")

    assert response.status_code == 404
    payload = response.json()
    _assert_envelope(payload)
    assert payload["code"] == "REPORT_NOT_FOUND"


def test_unexpected_error_is_enveloped(settings: Settings) -> None:
    app = create_app(settings)

    @app.get("/_test/crash")
    def crash() -> None:
        raise RuntimeError("unexpected")

    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.get("/_test/crash")

    assert response.status_code == 500
    payload = response.json()
    _assert_envelope(payload)
    assert payload["code"] == "INTERNAL_ERROR"
    assert "unexpected" not in payload["message"]
