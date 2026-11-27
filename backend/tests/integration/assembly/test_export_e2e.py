"""Phase E6: JSON and Markdown export through the HTTP API."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.integration.assembly.support import (
    FAKE_AWS_KEY,
    FAKE_DB_PASSWORD,
    FAKE_GITHUB_TOKEN,
    FAKE_OPENAI_KEY,
    NORMAL_REPO,
    SECRETS_REPO,
    make_settings,
    running_app,
    scan_once,
)

SECRET_VALUES = (FAKE_AWS_KEY, FAKE_OPENAI_KEY, FAKE_GITHUB_TOKEN, FAKE_DB_PASSWORD)


@pytest.fixture(scope="module")
def export_client(tmp_path_factory: pytest.TempPathFactory):
    settings = make_settings(tmp_path_factory.mktemp("export"))
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")
        advice = client.post(f"/api/v1/reports/{report['id']}/ai", json={}).json()["data"]
        yield client, report, advice


def test_json_export_is_a_file_with_the_full_report(export_client) -> None:
    client, report, advice = export_client
    response = client.get(f"/api/v1/reports/{report['id']}/export", params={"format": "json"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    disposition = response.headers["content-disposition"]
    assert disposition.startswith("attachment;")
    # Filename is server-generated from the commit SHA and the report id only.
    assert report["commit_sha"][:7] in disposition
    assert disposition.rstrip('"').endswith(".json")

    document = json.loads(response.text)
    exported = document["report"]
    assert exported["id"] == report["id"]
    assert exported["commit_sha"] == report["commit_sha"]
    assert exported["rule_version"] == report["rule_version"]
    assert exported["scoring_version"] == report["scoring_version"]
    assert exported["scan_config_hash"] == report["scan_config_hash"]
    assert exported["score"]["final_score"] == report["score"]["final_score"]
    assert exported["score"]["deductions"] == report["score"]["deductions"]
    assert exported["findings"] == report["findings"]

    # AI provenance is explicit and identifies simulated output.
    source = document["ai_advice_source"]
    assert source["provider_mode"] == "mock"
    assert source["simulated"] is True
    assert source["status"] == "COMPLETED"
    assert document["ai_advice"]["id"] == advice["id"]

    for value in SECRET_VALUES:
        assert value not in response.text


def test_markdown_export_contains_the_score_and_risk_sections(export_client) -> None:
    client, report, _ = export_client
    response = client.get(f"/api/v1/reports/{report['id']}/export", params={"format": "markdown"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/markdown")
    assert response.headers["content-disposition"].startswith("attachment;")

    body = response.text
    assert report["commit_sha"] in body
    assert report["rule_version"] in body
    assert str(report["score"]["final_score"]) in body
    assert "NOT_READY" in body
    # Simulated advice must be labelled in the rendered document.
    assert "simulated" in body.lower()
    assert "mock" in body.lower()
    # Findings and their remediation are listed.
    assert "SEC-003" in body or "SEC-001" in body
    assert report["findings"][0]["fingerprint"] in body
    for value in SECRET_VALUES:
        assert value not in body


def test_unsupported_export_format_is_rejected(export_client) -> None:
    client, report, _ = export_client
    unsupported = client.get(f"/api/v1/reports/{report['id']}/export", params={"format": "pdf"})
    assert unsupported.status_code == 422
    assert unsupported.json()["code"] == "INVALID_REQUEST"

    unknown_report = client.get(
        "/api/v1/reports/00000000-0000-0000-0000-000000000003/export",
        params={"format": "json"},
    )
    assert unknown_report.status_code == 404
    assert unknown_report.json()["code"] == "REPORT_NOT_FOUND"


def test_partial_report_export_states_the_limitation(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(
        settings, files=NORMAL_REPO, gitleaks_binary="/nonexistent/gitleaks"
    ) as client:
        _, report = scan_once(client, expect="PARTIAL")
        markdown = client.get(
            f"/api/v1/reports/{report['id']}/export", params={"format": "markdown"}
        ).text
        document = json.loads(
            client.get(f"/api/v1/reports/{report['id']}/export", params={"format": "json"}).text
        )

    assert document["report"]["coverage"]["status"] == "PARTIAL"
    assert document["report"]["score"]["final_score"] is None
    assert "partial" in markdown.lower()
    assert "provisional" in markdown.lower()


def test_export_without_advice_is_still_complete(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")
        document = json.loads(
            client.get(f"/api/v1/reports/{report['id']}/export", params={"format": "json"}).text
        )

    assert "ai_advice" not in document
    assert document["report"]["id"] == report["id"]
    assert document["report"]["risk_summary"]["total_findings"] == len(
        document["report"]["findings"]
    )
