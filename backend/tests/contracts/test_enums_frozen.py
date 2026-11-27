"""Acceptance test 1: frozen enum values."""

from __future__ import annotations

from app.domain.enums import (
    ACTIVE_SCAN_STATUSES,
    TERMINAL_SCAN_STATUSES,
    AIMode,
    AIStatus,
    Confidence,
    CoverageStatus,
    ReadinessLevel,
    RiskCategory,
    RuleStatus,
    ScanEventType,
    ScannerStatus,
    ScanStatus,
    Severity,
)


def test_risk_category_values() -> None:
    assert [item.value for item in RiskCategory] == [
        "COMPLETENESS",
        "PLATFORM",
        "PORTABILITY",
        "SECURITY",
    ]


def test_severity_values() -> None:
    assert [item.value for item in Severity] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def test_confidence_values() -> None:
    assert [item.value for item in Confidence] == ["HIGH", "MEDIUM", "LOW"]


def test_rule_status_values() -> None:
    assert [item.value for item in RuleStatus] == [
        "PASS",
        "FAIL",
        "NOT_APPLICABLE",
        "NOT_EVALUATED",
    ]


def test_scanner_status_values() -> None:
    assert [item.value for item in ScannerStatus] == ["success", "partial", "failed", "skipped"]


def test_scan_status_values() -> None:
    assert [item.value for item in ScanStatus] == [
        "QUEUED",
        "FETCHING",
        "INDEXING",
        "SCANNING",
        "SCORING",
        "GENERATING_REPORT",
        "COMPLETED",
        "PARTIAL",
        "FAILED",
        "CANCELLED",
    ]


def test_scan_status_rejects_legacy_names() -> None:
    legacy = {"PENDING", "RUNNING", "SUCCEEDED", "REUSED", "INTERRUPTED"}
    assert not legacy & {item.value for item in ScanStatus}


def test_terminal_and_active_partition() -> None:
    assert {
        ScanStatus.COMPLETED,
        ScanStatus.PARTIAL,
        ScanStatus.FAILED,
        ScanStatus.CANCELLED,
    } == TERMINAL_SCAN_STATUSES
    assert TERMINAL_SCAN_STATUSES.isdisjoint(ACTIVE_SCAN_STATUSES)
    assert set(ScanStatus) == TERMINAL_SCAN_STATUSES | ACTIVE_SCAN_STATUSES


def test_readiness_level_values() -> None:
    assert [item.value for item in ReadinessLevel] == [
        "READY",
        "MOSTLY_READY",
        "NEEDS_REMEDIATION",
        "NOT_READY",
        "UNKNOWN",
    ]


def test_coverage_and_ai_status_values() -> None:
    assert [item.value for item in CoverageStatus] == ["COMPLETE", "PARTIAL", "FAILED"]
    assert [item.value for item in AIStatus] == [
        "NOT_CONFIGURED",
        "NOT_REQUESTED",
        "GENERATING",
        "COMPLETED",
        "FAILED",
    ]
    assert [item.value for item in AIMode] == ["disabled", "mock", "real"]


def test_sse_event_names() -> None:
    assert {item.value for item in ScanEventType} == {
        "scan.started",
        "scan.progress",
        "scan.completed",
        "scan.partial",
        "scan.failed",
        "scan.cancelled",
        "heartbeat",
    }


def test_lowercase_enums_use_member_names_equal_to_values() -> None:
    """AIMode / ScannerStatus are addressed as ``AIMode.mock``, ``ScannerStatus.success``."""
    assert {member.name for member in AIMode} == {"disabled", "mock", "real"}
    assert {member.name for member in ScannerStatus} == {"success", "partial", "failed", "skipped"}
    for member in (*AIMode, *ScannerStatus):
        assert member.name == member.value


def test_provider_name_mapping_is_explicit() -> None:
    from app.domain.enums import RepositoryProviderName

    assert RepositoryProviderName.GITHUB.value == "github"


def test_sse_event_member_names_are_explicit() -> None:
    from app.domain.enums import ScanEventType

    assert ScanEventType.STARTED.value == "scan.started"
    assert ScanEventType.HEARTBEAT.value == "heartbeat"
