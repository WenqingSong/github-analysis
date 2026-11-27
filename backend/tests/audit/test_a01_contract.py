"""A01 — frozen contract compliance (CONTRACTS.md).

Black-box checks against the real assembled application. Each assertion is
derived from ``docs/development/CONTRACTS.md`` (V1.0 FROZEN), not from the
implementation.
"""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal
from uuid import uuid4

import pytest

from tests.integration.assembly.support import (
    NORMAL_REPO,
    make_settings,
    running_app,
    scan_once,
)

API = "/api/v1"
EXPECTED_ROUTES = {
    ("get", "/api/v1/health"),
    ("post", "/api/v1/scans"),
    ("get", "/api/v1/scans/{task_id}"),
    ("post", "/api/v1/scans/{task_id}/cancel"),
    ("get", "/api/v1/scans/{task_id}/events"),
    ("get", "/api/v1/reports/{report_id}"),
    ("get", "/api/v1/reports/{report_id}/findings"),
    ("get", "/api/v1/reports/{report_id}/findings/{finding_id}"),
    ("get", "/api/v1/reports/{report_id}/score"),
    ("post", "/api/v1/reports/{report_id}/ai"),
    ("get", "/api/v1/reports/{report_id}/ai"),
    ("get", "/api/v1/reports/{report_id}/export"),
}
UNIMPLEMENTED_P2 = {"/api/v1/repositories/{id}/reports", "/api/v1/reports/compare"}
#: Every URL form below is rejected; the *code* is captured separately because
#: the frozen DTO pre-validates the shape before the provider runs.
REJECTED_URLS = [
    "http://github.com/owner/repo",
    "https://github.com/owner",
    "https://github.com/owner/repo/tree/main",
    "https://github.com.evil.example/owner/repo",
    "https://user:token@github.com/owner/repo",
    "https://github.com:8443/owner/repo",
    "https://github.com/owner/../etc",
]


@pytest.fixture(scope="module")
def scanned(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("a01")
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        task, report = scan_once(client)
        yield client, task, report


def _envelope(payload: dict) -> None:
    assert set(payload) == {"code", "message", "data", "request_id"}, payload
    assert isinstance(payload["code"], str)


def test_openapi_exposes_exactly_the_frozen_routes(scanned):
    client, _, _ = scanned
    document = client.get("/openapi.json").json()
    operations = {
        (method.lower(), path)
        for path, item in document["paths"].items()
        for method in item
        if method.lower() in {"get", "post", "put", "patch", "delete"}
    }
    assert operations == EXPECTED_ROUTES
    assert len(document["paths"]) == 11
    assert len(operations) == 12
    operation_ids = [
        operation["operationId"]
        for item in document["paths"].values()
        for operation in item.values()
        if isinstance(operation, dict) and "operationId" in operation
    ]
    assert len(operation_ids) == len(set(operation_ids))
    for path in UNIMPLEMENTED_P2:
        assert path not in document["paths"]


def test_success_and_error_use_the_same_envelope(scanned):
    client, task, report = scanned
    _envelope(client.get(f"{API}/health").json())
    _envelope(client.get(f"{API}/scans/{task['id']}").json())
    _envelope(client.get(f"{API}/reports/{report['id']}").json())

    missing = client.get(f"{API}/scans/{uuid4()}")
    assert missing.status_code == 404
    payload = missing.json()
    _envelope(payload)
    assert payload["code"] == "SCAN_NOT_FOUND"
    assert payload["data"] is None
    assert payload["message"]


def test_request_id_header_is_echoed_and_generated(scanned):
    client, _, _ = scanned
    provided = str(uuid4())
    response = client.get(f"{API}/health", headers={"X-Request-ID": provided})
    assert response.headers["X-Request-ID"] == provided
    assert response.json()["request_id"] == provided

    generated = client.get(f"{API}/health", headers={"X-Request-ID": "not-a-uuid"})
    echoed = generated.headers["X-Request-ID"]
    assert echoed != "not-a-uuid"
    assert generated.json()["request_id"] == echoed


def test_error_code_and_status_matrix(scanned):
    client, task, report = scanned
    cases = [
        ("get", f"{API}/scans/{uuid4()}", None, 404, "SCAN_NOT_FOUND"),
        ("get", f"{API}/reports/{uuid4()}", None, 404, "REPORT_NOT_FOUND"),
        (
            "get",
            f"{API}/reports/{report['id']}/findings/{uuid4()}",
            None,
            404,
            "FINDING_NOT_FOUND",
        ),
        ("get", f"{API}/scans/not-a-uuid", None, 422, "INVALID_REQUEST"),
        ("get", f"{API}/reports/{uuid4()}/score", None, 404, "REPORT_NOT_FOUND"),
        ("post", f"{API}/reports/{uuid4()}/ai", {}, 404, "REPORT_NOT_FOUND"),
        ("get", f"{API}/scans/{task['id']}/cancel", None, 405, "METHOD_NOT_ALLOWED"),
        ("get", "/api/v1/does-not-exist", None, 404, "NOT_FOUND"),
    ]
    for method, url, body, status, code in cases:
        response = (
            getattr(client, method)(url)
            if body is None
            else getattr(client, method)(url, json=body)
        )
        assert response.status_code == status, (url, response.text)
        payload = response.json()
        _envelope(payload)
        assert payload["code"] == code, (url, payload)
        assert payload["data"] is None
        assert response.headers.get("X-Request-ID")


def test_cancel_terminal_task_is_conflict(scanned):
    client, task, _ = scanned
    response = client.post(f"{API}/scans/{task['id']}/cancel")
    assert response.status_code == 409
    payload = response.json()
    assert payload["code"] == "SCAN_NOT_CANCELLABLE"
    assert payload["data"] is None


def test_findings_query_validation_and_pagination(scanned):
    client, _, report = scanned
    base = f"{API}/reports/{report['id']}/findings"

    for query in (
        "?page=0",
        "?page_size=0",
        "?page_size=101",
        "?severity=SEVERE",
        "?category=UNKNOWN",
        "?confidence=CERTAIN",
    ):
        response = client.get(base + query)
        assert response.status_code == 422, (query, response.text)
        assert response.json()["code"] == "INVALID_REQUEST"

    page = client.get(base + "?page=1&page_size=1").json()["data"]
    assert set(page) == {"items", "total", "page", "page_size", "total_pages"}
    assert page["page"] == 1 and page["page_size"] == 1
    expected_pages = -(-page["total"] // page["page_size"]) if page["total"] else 0
    assert page["total_pages"] == expected_pages
    assert len(page["items"]) <= 1

    beyond = client.get(base + "?page=999").json()["data"]
    assert beyond["items"] == []
    assert beyond["page"] == 999


def test_export_contract(scanned):
    client, _, report = scanned
    base = f"{API}/reports/{report['id']}/export"

    as_json = client.get(base + "?format=json")
    assert as_json.status_code == 200
    assert as_json.headers["content-type"].startswith("application/json")
    assert "attachment" in as_json.headers["content-disposition"]
    assert as_json.headers["content-disposition"].endswith('.json"')
    document = as_json.json()
    # ``ai_advice``/``ai_advice_source`` are optional (only present once advice
    # exists); the report itself is always the top-level payload.
    assert "report" in document
    assert "ai_advice" not in document

    as_markdown = client.get(base + "?format=markdown")
    assert as_markdown.status_code == 200
    assert as_markdown.headers["content-type"].startswith("text/markdown")
    assert as_markdown.headers["content-disposition"].endswith('.md"')
    assert as_markdown.text.startswith("# RepoLens Repository Readiness Report")

    unsupported = client.get(base + "?format=pdf")
    assert unsupported.status_code == 422
    assert unsupported.json()["code"] == "INVALID_REQUEST"

    unknown = client.get(f"{API}/reports/{uuid4()}/export?format=json")
    assert unknown.status_code == 404
    assert unknown.json()["code"] == "REPORT_NOT_FOUND"


def test_ai_not_requested_is_distinguishable_from_missing_report(scanned):
    client, _, report = scanned
    no_advice = client.get(f"{API}/reports/{report['id']}/ai")
    assert no_advice.status_code == 404
    assert no_advice.json()["code"] == "NOT_FOUND"

    no_report = client.get(f"{API}/reports/{uuid4()}/ai")
    assert no_report.status_code == 404
    assert no_report.json()["code"] == "REPORT_NOT_FOUND"


def test_report_payload_matches_the_frozen_schema(scanned):
    _, task, report = scanned
    for field in (
        "id",
        "repository_id",
        "task_id",
        "provider",
        "provider_repository_id",
        "commit_sha",
        "schema_version",
        "engine_version",
        "rule_version",
        "scoring_version",
        "scan_policy_version",
        "scan_config_hash",
        "technologies",
        "projects",
        "coverage",
        "score",
        "risk_summary",
        "rule_results",
        "findings",
        "ai_status",
        "created_at",
    ):
        assert field in report, field
    assert report["provider"] == "github"
    assert len(report["commit_sha"]) == 40
    assert report["ai_status"] == "NOT_REQUESTED"
    assert report["created_at"].endswith("Z")
    assert report["coverage"]["total_files"] == (
        report["coverage"]["eligible_files"] + report["coverage"]["excluded_files"]
    )
    assert report["coverage"]["eligible_files"] == (
        report["coverage"]["scanned_files"] + report["coverage"]["unscanned_files"]
    )
    assert report["risk_summary"]["total_findings"] == len(report["findings"])

    score = report["score"]
    weights = sum(Decimal(str(d["weight"])) for d in score["dimensions"])
    assert weights == Decimal("1.00")
    applicable = [d for d in score["dimensions"] if d["applicable"]]
    effective = sum(Decimal(str(d["effective_weight"])) for d in applicable)
    assert effective == Decimal("1.0000")
    expected_raw = sum(
        Decimal(str(d["effective_weight"])) * Decimal(str(d["score"])) for d in applicable
    )
    assert abs(Decimal(str(score["raw_score"])) - expected_raw) <= Decimal("0.01")
    expected_final = int(expected_raw.quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    if score["security_gate_triggered"]:
        expected_final = min(expected_final, 59)
    assert score["final_score"] == expected_final
    assert task["report_id"] == report["id"]
    assert task["progress"] == 100


def test_rule_results_cover_all_27_registered_rules(scanned):
    _, _, report = scanned
    rule_ids = {item["rule_id"] for item in report["rule_results"]}
    expected = {f"CMP-00{i}" for i in range(1, 7)}
    expected |= {f"PLT-00{i}" for i in range(1, 7)}
    expected |= {f"PTH-00{i}" for i in range(1, 6)}
    expected |= {f"SEC-00{i}" for i in range(1, 10)} | {"SEC-010"}
    assert rule_ids == expected
    for item in report["rule_results"]:
        assert item["status"] in {"PASS", "FAIL", "NOT_APPLICABLE", "NOT_EVALUATED"}
        if item["status"] == "FAIL":
            assert item["severity"] and item["confidence"] and item["evidence_count"] >= 1
        else:
            assert item["severity"] is None and item["confidence"] is None


def test_scan_task_dto_fields(scanned):
    _, task, _ = scanned
    for field in (
        "id",
        "repository_id",
        "commit_sha",
        "status",
        "progress",
        "current_stage",
        "report_id",
        "cache_hit",
        "error_code",
        "error_message",
        "created_at",
        "started_at",
        "finished_at",
    ):
        assert field in task, field
    assert task["status"] == "COMPLETED"
    assert task["started_at"] and task["finished_at"]


def test_every_dangerous_url_form_is_rejected(tmp_path):
    """All forms are rejected with 422; the code is recorded, not asserted here."""
    settings = make_settings(tmp_path)
    observed: dict[str, str] = {}
    with running_app(settings, files=NORMAL_REPO) as client:
        for url in REJECTED_URLS:
            response = client.post(f"{API}/scans", json={"repository_url": url})
            assert response.status_code == 422, (url, response.text)
            payload = response.json()
            _envelope(payload)
            observed[url] = payload["code"]
    assert all(
        code.endswith(("INVALID_REQUEST", "INVALID_REPOSITORY_URL", "UNSUPPORTED_PROVIDER"))
        for code in observed.values()
    ), observed


def test_unsupported_provider_error_code_is_reachable(tmp_path):
    """CONTRACTS §6.4: a non-GitHub host must surface ``UNSUPPORTED_PROVIDER``."""
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        response = client.post(
            f"{API}/scans", json={"repository_url": "https://gitlab.com/owner/repo"}
        )
    assert response.status_code == 422
    assert response.json()["code"] == "UNSUPPORTED_PROVIDER", response.json()
