"""Phase E3: risk aggregation, deductions and deterministic scoring through HTTP.

Everything here reads a report produced by a real scan; the test only re-does the
arithmetic that CONTRACTS.md §5.2 fixes (never a second scoring implementation).
"""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from app.domain.scoring.constants import CATEGORY_WEIGHTS, SECURITY_SCORE_CAP
from tests.integration.assembly.support import (
    NORMAL_REPO,
    SECRETS_REPO,
    make_settings,
    running_app,
    scan_once,
)


def dec(value: object) -> Decimal:
    """Decimals travel as JSON numbers; parse via ``str`` to avoid float noise."""
    return Decimal(str(value))


@pytest.fixture(scope="module")
def secrets_report(tmp_path_factory: pytest.TempPathFactory) -> dict:
    settings = make_settings(tmp_path_factory.mktemp("scoring-secrets"))
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")
        return report


@pytest.fixture(scope="module")
def repeated_reports(tmp_path_factory: pytest.TempPathFactory) -> dict:
    settings = make_settings(tmp_path_factory.mktemp("scoring-repeat"))
    with running_app(settings, files=NORMAL_REPO) as client:
        first_task, first = scan_once(client, expect="COMPLETED")
        second_task, second = scan_once(client, expect="COMPLETED", force_rescan=True)
        assert first["id"] != second["id"]
        assert first_task["commit_sha"] == second_task["commit_sha"]
        return {"first": first, "second": second}


def test_risk_summary_matches_the_finding_list(secrets_report: dict) -> None:
    findings = secrets_report["findings"]
    summary = secrets_report["risk_summary"]

    assert summary["total_findings"] == len(findings)
    assert sum(summary["by_severity"].values()) == len(findings)
    assert sum(summary["by_category"].values()) == len(findings)
    severities = [finding["severity"] for finding in findings]
    for severity, count in summary["by_severity"].items():
        assert severities.count(severity) == count
    assert summary["highest_severity"] == "CRITICAL"


def test_one_domain_finding_id_and_fingerprint_per_risk(secrets_report: dict) -> None:
    ids = [finding["id"] for finding in secrets_report["findings"]]
    fingerprints = [finding["fingerprint"] for finding in secrets_report["findings"]]
    assert len(ids) == len(set(ids))
    assert len(fingerprints) == len(set(fingerprints))
    for finding in secrets_report["findings"]:
        assert len(finding["fingerprint"]) == 32
        assert finding["occurrence_count"] >= len(finding["evidence"])


def test_cross_engine_secret_is_merged_not_double_counted(secrets_report: dict) -> None:
    """The synthetic AWS key is hit by Gitleaks *and* by the custom rule."""
    aws = [finding for finding in secrets_report["findings"] if finding["rule_id"] == "SEC-003"]
    assert len(aws) == 1, [finding["rule_id"] for finding in secrets_report["findings"]]
    merged = aws[0]
    assert set(merged["sources"]) == {"GITLEAKS", "CUSTOM_RULE"}, merged["sources"]
    merged_locations = {
        (evidence["file_path"], evidence["start_line"]) for evidence in merged["evidence"]
    }
    assert merged_locations
    # No ``gitleaks.*`` twin claims the same location (that would double-deduct).
    twins = [
        finding
        for finding in secrets_report["findings"]
        if finding["rule_id"].startswith("gitleaks.")
        and merged_locations
        & {(evidence["file_path"], evidence["start_line"]) for evidence in finding["evidence"]}
    ]
    assert twins == [], [finding["rule_id"] for finding in twins]


def test_every_deduction_traces_back_to_a_real_finding(secrets_report: dict) -> None:
    finding_ids = {finding["id"] for finding in secrets_report["findings"]}
    deductions = secrets_report["score"]["deductions"]
    assert deductions, "a report with findings must explain its deductions"
    for deduction in deductions:
        assert deduction["finding_ids"], deduction
        assert set(deduction["finding_ids"]) <= finding_ids
        assert dec(deduction["applied_deduction"]) == min(
            dec(deduction["raw_deduction"]), 2 * dec(deduction["unit_deduction"])
        )
        assert deduction["capped"] == (
            dec(deduction["applied_deduction"]) < dec(deduction["raw_deduction"])
        )


def test_dimension_deductions_recompute_the_raw_score(secrets_report: dict) -> None:
    score = secrets_report["score"]
    dimensions = {dimension["category"]: dimension for dimension in score["dimensions"]}
    assert set(dimensions) == {"COMPLETENESS", "PLATFORM", "PORTABILITY", "SECURITY"}

    weighted = Decimal("0")
    for category, weight in CATEGORY_WEIGHTS.items():
        dimension = dimensions[category]
        assert dec(dimension["weight"]) == weight
        if dimension["applicable"]:
            assert dec(dimension["score"]) == max(
                Decimal("0"), Decimal("100") - dec(dimension["deduction"])
            )
            weighted += dec(dimension["effective_weight"]) * dec(dimension["score"])
    assert weighted.quantize(Decimal("0.01")) == dec(score["raw_score"]).quantize(Decimal("0.01"))
    # Effective weights always sum back to 1.
    effective = sum(dec(dimension["effective_weight"]) for dimension in score["dimensions"])
    assert effective.quantize(Decimal("0.0001")) == Decimal("1.0000")


def test_security_gate_caps_the_final_score(secrets_report: dict) -> None:
    score = secrets_report["score"]
    assert score["security_gate_triggered"] is True
    assert score["security_gate_reason"]
    assert score["final_score"] == SECURITY_SCORE_CAP
    assert dec(score["raw_score"]) > SECURITY_SCORE_CAP
    security = next(
        dimension for dimension in score["dimensions"] if dimension["category"] == "SECURITY"
    )
    assert security["applicable"] is True
    assert dec(security["deduction"]) > 0


def test_repeated_scans_of_the_same_snapshot_score_identically(repeated_reports: dict) -> None:
    first = repeated_reports["first"]
    second = repeated_reports["second"]

    assert first["commit_sha"] == second["commit_sha"]
    assert first["scan_config_hash"] == second["scan_config_hash"]
    assert first["score"] == second["score"]
    assert [finding["fingerprint"] for finding in first["findings"]] == [
        finding["fingerprint"] for finding in second["findings"]
    ]
    # Finding *entity* ids are deterministic for this scanner set (uuid5), which
    # is exactly the property that used to break the persistence layer.
    assert [finding["id"] for finding in first["findings"]] == [
        finding["id"] for finding in second["findings"]
    ]


def test_rule_and_commit_provenance_is_recorded(repeated_reports: dict) -> None:
    report = repeated_reports["first"]
    assert len(report["commit_sha"]) == 40
    assert report["branch"] == "main"
    assert report["rule_version"] == "1.0.0"
    assert report["engine_version"] == "1.0.0"
    assert report["scoring_version"] == "1.0.0"
    assert report["scan_policy_version"] == "1.0.0"
    assert len(report["scan_config_hash"]) == 64
    assert report["risk_summary"]["total_findings"] == len(report["findings"])
    assert report["rule_results"], "rule_results must not be empty"


def test_partial_scan_score_endpoint_is_unscored(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(
        settings, files=NORMAL_REPO, gitleaks_binary="/nonexistent/gitleaks"
    ) as client:
        task, report = scan_once(client, expect="PARTIAL")
        score_response = client.get(f"/api/v1/reports/{report['id']}/score")
        assert score_response.status_code == 200
        score = score_response.json()["data"]

    assert task["status"] == "PARTIAL"
    assert score["provisional"] is True
    assert score["final_score"] is None
    assert score["raw_score"] is None
    assert score["readiness_level"] == "UNKNOWN"
    # The explanation is still available for an unscored report.
    assert score["dimensions"]
