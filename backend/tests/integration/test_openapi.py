"""OpenAPI document availability and shape."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.api.router import API_PREFIX
from app.core.versions import ENGINE_VERSION


def test_openapi_available(client: TestClient) -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["version"] == ENGINE_VERSION
    assert "paths" in schema
    assert f"{API_PREFIX}/health" in schema["paths"]


def test_health_operation_is_documented(client: TestClient) -> None:
    schema = client.get("/openapi.json").json()
    operation = schema["paths"][f"{API_PREFIX}/health"]["get"]
    assert operation["summary"] == "Health check"
    assert "200" in operation["responses"]


def test_docs_page_available(client: TestClient) -> None:
    assert client.get("/docs").status_code == 200


#: Every business route CONTRACTS.md §6.2 lists as implemented in this build.
EXPECTED_BUSINESS_ROUTES = {
    f"{API_PREFIX}/scans",
    f"{API_PREFIX}/scans/{{task_id}}",
    f"{API_PREFIX}/scans/{{task_id}}/events",
    f"{API_PREFIX}/scans/{{task_id}}/cancel",
    f"{API_PREFIX}/reports/{{report_id}}",
    f"{API_PREFIX}/reports/{{report_id}}/findings",
    f"{API_PREFIX}/reports/{{report_id}}/findings/{{finding_id}}",
    f"{API_PREFIX}/reports/{{report_id}}/score",
    f"{API_PREFIX}/reports/{{report_id}}/ai",
    f"{API_PREFIX}/reports/{{report_id}}/export",
}


def test_business_routes_are_registered_and_real(client: TestClient) -> None:
    """Every documented business route exists, and nothing unimplemented leaks."""
    schema = client.get("/openapi.json").json()
    documented = set(schema["paths"])

    assert documented >= EXPECTED_BUSINESS_ROUTES
    # P2 routes are not implemented in this build and must not be advertised.
    assert f"{API_PREFIX}/repositories/{{repository_id}}/reports" not in documented
    assert f"{API_PREFIX}/reports/compare" not in documented


def test_no_route_is_documented_without_a_handler(client: TestClient) -> None:
    """A documented path must resolve to a registered handler (no fake routes)."""
    schema = client.get("/openapi.json").json()
    registered = {
        getattr(route, "path", None)
        for route in client.app.routes  # type: ignore[attr-defined]
    }
    for path in schema["paths"]:
        assert path in registered, f"{path} is documented but not mounted"


def test_openapi_has_no_duplicate_operation_ids(client: TestClient) -> None:
    """Routes are mounted exactly once (no duplicate prefixes or double include)."""
    schema = client.get("/openapi.json").json()
    operation_ids = [
        operation["operationId"]
        for path in schema["paths"].values()
        for operation in path.values()
        if isinstance(operation, dict) and "operationId" in operation
    ]
    assert len(operation_ids) == len(set(operation_ids))
