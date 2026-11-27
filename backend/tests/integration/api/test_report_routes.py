"""Report, finding, score, AI and export routes."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.core.errors import AppError, ErrorCode
from app.domain.enums import (
    AIMode,
    AIStatus,
    Confidence,
    ExportFormat,
    RiskCategory,
    Severity,
)
from app.domain.models.ai import AIAdvice
from tests.factories.builders import FIXED_TIME, make_finding
from tests.integration.api.conftest import (
    build_app,
    submit_scan,
    wait_for_terminal,
)
from tests.unit.orchestration.support import (
    FakeAIAdvisor,
    FakeSnapshotAccess,
    GatedScanner,
    StubExporter,
    build_bundle,
    make_scanner_results,
)

SCAN_URL = "https://github.com/acme/demo-service"


def _findings():
    return {
        RiskCategory.SECURITY: (
            make_finding(
                rule_id="SEC-001",
                category=RiskCategory.SECURITY,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                title="AWS key committed",
                path=".env",
            ),
            make_finding(
                rule_id="SEC-002",
                category=RiskCategory.SECURITY,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                title="Weak TLS settings",
                path="deploy/nginx.conf",
            ),
        ),
        RiskCategory.COMPLETENESS: (
            make_finding(
                rule_id="COMP-001",
                category=RiskCategory.COMPLETENESS,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="No LICENSE file",
                path="LICENSE",
            ),
        ),
        RiskCategory.PLATFORM: (
            make_finding(
                rule_id="PLAT-001",
                category=RiskCategory.PLATFORM,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="No CI pipeline",
                path=".github/workflows/ci.yml",
            ),
        ),
        RiskCategory.PORTABILITY: (
            make_finding(
                rule_id="PORT-001",
                category=RiskCategory.PORTABILITY,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                title="Hardcoded path",
                path="app/config.py",
            ),
        ),
    }


def _bundle_with_findings(api_settings, exporters, *, advisor=None):
    findings = _findings()
    results = make_scanner_results(findings=findings)
    return build_bundle(
        settings=api_settings,
        scanners=[GatedScanner(result) for result in results.values()],
        snapshot_access=FakeSnapshotAccess(),
        advisor=advisor,
        exporters=exporters,
    )


@pytest.fixture()
def report_client(api_settings, exporters):
    bundle = _bundle_with_findings(api_settings, exporters)
    with TestClient(build_app(bundle, api_settings)) as client:
        accepted = submit_scan(client)
        task = wait_for_terminal(client, accepted["task_id"])
        assert task["status"] == "COMPLETED", task
        yield client, task["report_id"], bundle


@pytest.mark.integration
def test_report_round_trip(report_client) -> None:
    client, report_id, _ = report_client
    response = client.get(f"/api/v1/reports/{report_id}")

    assert response.status_code == 200
    body = response.json()
    assert body["code"] == "OK"
    report = body["data"]
    assert report["id"] == report_id
    assert len(report["findings"]) == 5
    assert report["coverage"]["status"] == "COMPLETE"
    assert report["score"]["final_score"] is not None
    assert report["risk_summary"]["total_findings"] == 5


@pytest.mark.integration
def test_findings_pagination_and_ordering(report_client) -> None:
    client, report_id, _ = report_client
    response = client.get(
        f"/api/v1/reports/{report_id}/findings", params={"page": 1, "page_size": 2}
    )

    assert response.status_code == 200
    page = response.json()["data"]
    assert page["total"] == 5
    assert page["page"] == 1
    assert page["page_size"] == 2
    assert page["total_pages"] == 3
    assert len(page["items"]) == 2
    assert page["items"][0]["severity"] == "CRITICAL"
    assert page["items"][1]["severity"] == "HIGH"

    second = client.get(
        f"/api/v1/reports/{report_id}/findings", params={"page": 2, "page_size": 2}
    ).json()["data"]
    ids = {item["id"] for item in page["items"]} | {item["id"] for item in second["items"]}
    assert len(ids) == 4


@pytest.mark.integration
@pytest.mark.parametrize(
    ("params", "expected_total"),
    [
        ({"severity": "CRITICAL"}, 1),
        ({"category": "SECURITY"}, 2),
        ({"confidence": "HIGH"}, 4),
        ({"severity": "LOW", "category": "PORTABILITY"}, 1),
    ],
)
def test_findings_filters(report_client, params, expected_total) -> None:
    client, report_id, _ = report_client
    page = client.get(f"/api/v1/reports/{report_id}/findings", params=params).json()["data"]
    assert page["total"] == expected_total


@pytest.mark.integration
def test_finding_detail_and_missing_finding(report_client) -> None:
    client, report_id, _ = report_client
    first = client.get(f"/api/v1/reports/{report_id}/findings").json()["data"]["items"][0]

    detail = client.get(f"/api/v1/reports/{report_id}/findings/{first['id']}")
    assert detail.status_code == 200
    assert detail.json()["data"]["fingerprint"] == first["fingerprint"]

    missing = client.get(f"/api/v1/reports/{report_id}/findings/{uuid.uuid4()}")
    assert missing.status_code == 404
    assert missing.json()["code"] == ErrorCode.FINDING_NOT_FOUND.value


@pytest.mark.integration
def test_score_endpoint(report_client) -> None:
    client, report_id, _ = report_client
    response = client.get(f"/api/v1/reports/{report_id}/score")

    assert response.status_code == 200
    score = response.json()["data"]
    assert score["readiness_level"] in {"READY", "MOSTLY_READY", "NEEDS_REMEDIATION", "NOT_READY"}
    assert len(score["dimensions"]) == 4


@pytest.mark.integration
def test_unknown_report_returns_404_for_every_sub_resource(client: TestClient) -> None:
    report_id = uuid.uuid4()
    for path in (
        "",
        "/findings",
        "/score",
        "/ai",
    ):
        response = client.get(f"/api/v1/reports/{report_id}{path}")
        assert response.status_code == 404, path
        assert response.json()["code"] == ErrorCode.REPORT_NOT_FOUND.value, path


@pytest.mark.integration
def test_unknown_report_export_returns_404(client: TestClient) -> None:
    response = client.get(f"/api/v1/reports/{uuid.uuid4()}/export")
    assert response.status_code == 404
    assert response.json()["code"] == ErrorCode.REPORT_NOT_FOUND.value


@pytest.mark.integration
def test_ai_advice_is_generated_then_readable(report_client) -> None:
    client, report_id, bundle = report_client

    before = client.get(f"/api/v1/reports/{report_id}/ai")
    assert before.status_code == 404
    assert before.json()["code"] == ErrorCode.NOT_FOUND.value

    created = client.post(f"/api/v1/reports/{report_id}/ai", json={"force_regenerate": False})
    assert created.status_code == 200
    advice = created.json()["data"]
    assert advice["status"] == "COMPLETED"
    assert advice["simulated"] is True
    assert advice["provider_mode"] == "mock"
    assert uuid.UUID(advice["report_id"]) == uuid.UUID(report_id)

    fetched = client.get(f"/api/v1/reports/{report_id}/ai")
    assert fetched.status_code == 200
    assert fetched.json()["data"]["id"] == advice["id"]

    # ``force_regenerate`` is delegated to the BE-08 advisor, which owns reuse.
    client.post(f"/api/v1/reports/{report_id}/ai", json={})
    assert bundle.advisor.calls[-1][1] is False
    client.post(f"/api/v1/reports/{report_id}/ai", json={"force_regenerate": True})
    assert bundle.advisor.calls[-1][1] is True


@pytest.mark.integration
def test_ai_advice_request_without_body_is_accepted(report_client) -> None:
    client, report_id, _ = report_client
    response = client.post(f"/api/v1/reports/{report_id}/ai")
    assert response.status_code == 200
    assert response.json()["data"]["status"] == "COMPLETED"


def _failed_advice(report_id: uuid.UUID) -> AIAdvice:
    return AIAdvice(
        id=uuid.uuid4(),
        report_id=report_id,
        status=AIStatus.FAILED,
        model="mock-model-1",
        prompt_version="1.0.0",
        provider_mode=AIMode.mock,
        simulated=True,
        error_code=ErrorCode.AI_PROVIDER_FAILED.value,
        created_at=FIXED_TIME,
    )


@pytest.mark.integration
def test_ai_failure_does_not_break_the_report(api_settings, exporters) -> None:
    class FailingAdvisor(FakeAIAdvisor):
        async def generate(self, report, *, force_regenerate: bool = False):
            self.calls.append((report.id, force_regenerate))
            return _failed_advice(report.id)

    bundle = _bundle_with_findings(api_settings, exporters, advisor=FailingAdvisor(store=None))
    with TestClient(build_app(bundle, api_settings)) as client:
        accepted = submit_scan(client)
        task = wait_for_terminal(client, accepted["task_id"])
        report_id = task["report_id"]

        response = client.post(f"/api/v1/reports/{report_id}/ai", json={})
        assert response.status_code == 502
        assert response.json()["code"] == ErrorCode.AI_PROVIDER_FAILED.value

        # The core report is untouched and still queryable.
        report = client.get(f"/api/v1/reports/{report_id}")
        assert report.status_code == 200
        assert report.json()["data"]["id"] == report_id
        score = client.get(f"/api/v1/reports/{report_id}/score")
        assert score.status_code == 200


@pytest.mark.integration
def test_ai_not_configured_maps_to_503(api_settings, exporters) -> None:
    advisor = FakeAIAdvisor(error=AppError(ErrorCode.AI_NOT_CONFIGURED))
    bundle = _bundle_with_findings(api_settings, exporters, advisor=advisor)
    with TestClient(build_app(bundle, api_settings)) as client:
        accepted = submit_scan(client)
        task = wait_for_terminal(client, accepted["task_id"])
        response = client.post(f"/api/v1/reports/{task['report_id']}/ai", json={})

    assert response.status_code == 503
    assert response.json()["code"] == ErrorCode.AI_NOT_CONFIGURED.value


@pytest.mark.integration
def test_export_json_is_a_file_not_an_envelope(report_client) -> None:
    client, report_id, _ = report_client
    response = client.get(f"/api/v1/reports/{report_id}/export", params={"format": "json"})

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["content-disposition"].startswith("attachment;")
    assert report_id in response.headers["content-disposition"]
    assert response.text.startswith('{"report":')
    assert '"code":' not in response.text


@pytest.mark.integration
def test_export_markdown(report_client) -> None:
    client, report_id, _ = report_client
    response = client.get(f"/api/v1/reports/{report_id}/export", params={"format": "markdown"})

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/markdown")
    assert response.headers["content-disposition"].endswith('.md"')


@pytest.mark.integration
def test_export_default_format_is_json(report_client) -> None:
    client, report_id, _ = report_client
    response = client.get(f"/api/v1/reports/{report_id}/export")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")


@pytest.mark.integration
def test_unsupported_export_format(api_settings) -> None:
    bundle = _bundle_with_findings(
        api_settings,
        (StubExporter(ExportFormat.json, media_type="application/json"),),
    )
    with TestClient(build_app(bundle, api_settings)) as client:
        accepted = submit_scan(client)
        task = wait_for_terminal(client, accepted["task_id"])
        response = client.get(
            f"/api/v1/reports/{task['report_id']}/export", params={"format": "markdown"}
        )

    assert response.status_code == 422
    assert response.json()["code"] == ErrorCode.EXPORT_UNSUPPORTED.value


@pytest.mark.integration
def test_unknown_export_format_is_a_validation_error(report_client) -> None:
    client, report_id, _ = report_client
    response = client.get(f"/api/v1/reports/{report_id}/export", params={"format": "pdf"})

    assert response.status_code == 422
    assert response.json()["code"] == ErrorCode.INVALID_REQUEST.value
