"""Phase E2: fixture end-to-end scans through the real pipeline.

Scenario coverage (BE-09 §E2 A-G): normal project, incomplete project, four
Windows script types, hardcoded paths, synthetic credentials, monorepo, and a
degraded engine (Gitleaks unavailable).

Only the network layer is replaced; archive reading, the file inventory, the
technology detector, the four scanners, the real Gitleaks binary, risk
aggregation, deterministic scoring, SQLite persistence and the report API are the
production implementations.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.versions import SCHEMA_VERSION
from app.domain.enums import CoverageStatus, ScanStatus
from tests.integration.assembly.support import (
    HARDCODED_PATH_REPO,
    INCOMPLETE_REPO,
    MONOREPO_REPO,
    NORMAL_REPO,
    SECRETS_REPO,
    WINDOWS_SCRIPTS_REPO,
    get_task,
    make_settings,
    running_app,
    scan_once,
    submit_scan,
    wait_for_terminal,
)

FROZEN_RULE_IDS = {
    "CMP-001",
    "CMP-002",
    "CMP-003",
    "CMP-004",
    "CMP-005",
    "CMP-006",
    "PLT-001",
    "PLT-002",
    "PLT-003",
    "PLT-004",
    "PLT-005",
    "PLT-006",
    "PTH-001",
    "PTH-002",
    "PTH-003",
    "PTH-004",
    "PTH-005",
    "SEC-001",
    "SEC-002",
    "SEC-003",
    "SEC-004",
    "SEC-005",
    "SEC-006",
    "SEC-007",
    "SEC-008",
    "SEC-009",
    "SEC-010",
}


@pytest.fixture(scope="module")
def normal_client(tmp_path_factory: pytest.TempPathFactory):
    settings = make_settings(tmp_path_factory.mktemp("e2e-normal"))
    with running_app(settings, files=NORMAL_REPO) as client:
        yield client


# ---------------------------------------------------------------------------
# A. normal project
# ---------------------------------------------------------------------------
def test_normal_project_completes_with_a_full_real_scan(
    normal_client: TestClient,
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    task, report = scan_once(normal_client, expect=ScanStatus.COMPLETED.value)

    # Task ↔ report linkage (single writer, immutable report).
    assert task["report_id"] == report["id"]
    assert task["commit_sha"] == report["commit_sha"]
    assert task["progress"] == 100
    assert task["cache_hit"] is False
    assert task["error_code"] is None

    # A fixed commit SHA anchors the whole scan.
    assert len(report["commit_sha"]) == 40
    assert report["commit_sha"].isalnum()

    # Real coverage, both engines OK.
    assert report["coverage"]["status"] == CoverageStatus.COMPLETE.value
    assert report["coverage"]["unscanned_files"] == 0
    assert report["coverage"]["coverage_ratio"] == 1.0
    assert report["coverage"]["engine_statuses"]["gitleaks"] == "OK"
    assert report["coverage"]["engine_statuses"]["builtin"] == "OK"

    # Every frozen rule has a real execution path (a result row, not a fabricated one).
    assert {result["rule_id"] for result in report["rule_results"]} == FROZEN_RULE_IDS

    # Technology detection really ran.
    names = {technology["name"] for technology in report["technologies"]}
    assert {"Python", "FastAPI", "Docker"} <= names
    assert [project["kind"] for project in report["projects"]] == ["APPLICATION"]

    # Deterministic score present because coverage is complete.
    assert report["score"]["provisional"] is False
    assert isinstance(report["score"]["final_score"], int)
    assert report["score"]["readiness_level"] in {"READY", "MOSTLY_READY"}
    assert report["score"]["security_gate_triggered"] is False

    # Versions travel with the report and participate in the cache key.
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["engine_version"] == "1.0.0"
    assert report["rule_version"] == "1.0.0"
    assert report["scoring_version"] == "1.0.0"
    assert report["scan_policy_version"] == "1.0.0"
    assert len(report["scan_config_hash"]) == 64


def test_scan_releases_temporary_snapshot_resources(normal_client: TestClient) -> None:
    components = normal_client.app.state.components
    work_dir = Path(components.settings.work_dir)
    assert components.snapshots.managed_count == 0
    for name in ("snapshots", "tmp"):
        directory = work_dir / name
        if directory.exists():
            assert list(directory.iterdir()) == [], f"{name} still holds {list(directory)}"


def test_sse_returns_the_terminal_frame_for_a_finished_task(normal_client: TestClient) -> None:
    accepted = submit_scan(normal_client)
    task_id = accepted["task_id"]
    task = wait_for_terminal(normal_client, task_id)
    assert task["status"] == "COMPLETED"

    with normal_client.stream("GET", f"/api/v1/scans/{task_id}/events") as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        assert response.headers["cache-control"] == "no-cache, no-transform"
        assert response.headers["x-accel-buffering"] == "no"
        body = "".join(response.iter_text())

    frames = [frame for frame in body.split("\n\n") if frame.strip()]
    assert len(frames) == 1, body
    frame = frames[0]
    assert "event: scan.completed" in frame
    assert f'"report_id":"{task["report_id"]}"' in frame.replace(" ", "")
    assert '"status":"COMPLETED"' in frame.replace(" ", "")


def test_unknown_task_and_report_have_distinct_error_codes(normal_client: TestClient) -> None:
    missing = "00000000-0000-0000-0000-000000000001"
    task_response = normal_client.get(f"/api/v1/scans/{missing}")
    assert task_response.status_code == 404
    assert task_response.json()["code"] == "SCAN_NOT_FOUND"
    assert task_response.json()["request_id"]

    report_response = normal_client.get(f"/api/v1/reports/{missing}")
    assert report_response.status_code == 404
    assert report_response.json()["code"] == "REPORT_NOT_FOUND"


# ---------------------------------------------------------------------------
# B. incomplete project
# ---------------------------------------------------------------------------
def test_incomplete_project_reports_completeness_findings(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=INCOMPLETE_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")

    by_rule = {finding["rule_id"]: finding for finding in report["findings"]}
    assert "CMP-001" in by_rule, report["findings"]
    assert "CMP-004" in by_rule, report["findings"]
    assert by_rule["CMP-001"]["severity"] == "HIGH"
    assert by_rule["CMP-001"]["evidence"] == [] or all(
        item["redacted"] for item in by_rule["CMP-001"]["evidence"]
    )
    assert report["risk_summary"]["by_category"]["COMPLETENESS"] == 2
    # 100 - (20 + 20) = 60 on COMPLETENESS x 0.30 weight => 88.
    assert report["score"]["final_score"] == 88
    assert report["score"]["readiness_level"] == "MOSTLY_READY"
    assert report["risk_summary"]["highest_severity"] == "HIGH"


# ---------------------------------------------------------------------------
# C. four Windows script types
# ---------------------------------------------------------------------------
def test_all_four_windows_script_types_are_detected(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=WINDOWS_SCRIPTS_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")

    rules = {finding["rule_id"] for finding in report["findings"]}
    assert {"PLT-001", "PLT-002", "PLT-003", "PLT-004"} <= rules, rules
    paths = {
        evidence["file_path"]
        for finding in report["findings"]
        for evidence in finding["evidence"]
        if evidence["file_path"]
    }
    assert "scripts/setup.bat" in paths
    assert "scripts/build.cmd" in paths
    assert "scripts/start.ps1" in paths
    assert "scripts/cleanup.vbs" in paths
    assert report["risk_summary"]["by_category"]["PLATFORM"] >= 4
    # PLATFORM deductions only: 0.20 x 44 = 8.8 => raw 91.20 => final 91.
    assert report["score"]["final_score"] == 91


# ---------------------------------------------------------------------------
# D. hardcoded absolute paths
# ---------------------------------------------------------------------------
def test_hardcoded_paths_are_reported_per_platform(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")

    rules = {finding["rule_id"] for finding in report["findings"]}
    assert {"PTH-001", "PTH-002", "PTH-003", "PTH-004"} <= rules, rules
    assert report["risk_summary"]["by_category"]["PORTABILITY"] >= 4
    for finding in report["findings"]:
        if finding["rule_id"].startswith("PTH-"):
            assert finding["confidence"] == "HIGH"
            assert finding["evidence"], finding
            assert all(item["redacted"] for item in finding["evidence"])


# ---------------------------------------------------------------------------
# E. synthetic credentials
# ---------------------------------------------------------------------------
def test_synthetic_credentials_trigger_the_security_gate(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")

    security_rules = {
        finding["rule_id"] for finding in report["findings"] if finding["category"] == "SECURITY"
    }
    assert {"SEC-001", "SEC-003", "SEC-004", "SEC-009"} <= security_rules, security_rules
    assert report["risk_summary"]["critical_high_confidence_count"] >= 4

    score = report["score"]
    assert score["security_gate_triggered"] is True
    assert score["security_gate_reason"]
    assert score["final_score"] is not None and score["final_score"] <= 59
    assert score["readiness_level"] == "NOT_READY"
    # raw is preserved so the gate's effect stays auditable.
    assert score["raw_score"] is not None and score["raw_score"] > score["final_score"]


# ---------------------------------------------------------------------------
# F. monorepo
# ---------------------------------------------------------------------------
def test_monorepo_detects_multiple_projects_and_languages(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=MONOREPO_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")

    roots = {project["root_path"] for project in report["projects"]}
    assert "" in roots
    assert {"packages/api", "packages/web", "services/report"} <= roots, roots
    languages = {
        technology["name"]
        for technology in report["technologies"]
        if technology["kind"] == "LANGUAGE"
    }
    assert {"JavaScript", "Python"} <= languages, languages
    assert report["score"]["final_score"] == 100
    assert report["score"]["readiness_level"] == "READY"


# ---------------------------------------------------------------------------
# G. degraded engine (Gitleaks unavailable)
# ---------------------------------------------------------------------------
def test_scan_without_gitleaks_is_partial_and_unscored(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(
        settings, files=NORMAL_REPO, gitleaks_binary="/nonexistent/gitleaks"
    ) as client:
        task, report = scan_once(client, expect="PARTIAL")

    assert task["status"] == "PARTIAL"
    assert task["report_id"]
    assert report["coverage"]["status"] == CoverageStatus.PARTIAL.value
    assert report["coverage"]["engine_statuses"]["gitleaks"] == "UNAVAILABLE"
    assert any("gitleaks" in limitation for limitation in report["coverage"]["limitations"]), (
        report["coverage"]["limitations"]
    )
    assert "SEC-010" in {
        result["rule_id"]
        for result in report["rule_results"]
        if result["status"] == "NOT_EVALUATED"
    }
    # A partial scan never produces an official score (CONTRACTS §5.2 step 10).
    assert report["score"]["final_score"] is None
    assert report["score"]["raw_score"] is None
    assert report["score"]["readiness_level"] == "UNKNOWN"
    assert report["score"]["provisional"] is True
    # Custom rules still ran and are reported as completed work.
    assert {
        "SEC-001",
        "SEC-002",
        "SEC-003",
        "SEC-004",
        "SEC-005",
        "SEC-006",
        "SEC-007",
        "SEC-008",
        "SEC-009",
    } <= {result["rule_id"] for result in report["rule_results"]}


def test_task_reaches_terminal_state_only_through_the_pipeline(normal_client: TestClient) -> None:
    accepted = submit_scan(normal_client)
    task = wait_for_terminal(normal_client, accepted["task_id"])
    assert task["status"] in {"COMPLETED", "PARTIAL"}
    # Terminal tasks are immutable: no further transition is accepted.
    assert get_task(normal_client, accepted["task_id"])["status"] == task["status"]
