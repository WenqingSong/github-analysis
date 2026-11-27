"""Fixtures for the BE-08 export tests (no network, no snapshot, no clock)."""

from __future__ import annotations

import socket

import pytest

from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.models.report import Report
from tests.factories.builders import (
    make_coverage,
    make_deduction_detail,
    make_finding,
    make_report,
    make_score,
)


@pytest.fixture(autouse=True)
def block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(*args, **kwargs):
        raise AssertionError("BE-08 exports must not perform network access")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


@pytest.fixture()
def findings() -> tuple:
    return (
        make_finding(
            rule_id="SEC-AWS-KEY",
            category=RiskCategory.SECURITY,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            title="Hardcoded AWS access key",
            description="A cloud access key is committed in the settings module.",
            path="src/settings.py",
        ),
        make_finding(
            rule_id="PLAT-DOCKER-001",
            category=RiskCategory.PLATFORM,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Container runs as root",
            description="The Dockerfile never switches to a non-root user.",
            path="Dockerfile",
        ),
        make_finding(
            rule_id="COMP-README-001",
            category=RiskCategory.COMPLETENESS,
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            title="README lacks setup instructions",
            description="Installation and usage are not documented.",
            path="README.md",
        ),
    )


@pytest.fixture()
def export_report(findings) -> Report:
    deductions = (
        make_deduction_detail(
            rule_id="SEC-AWS-KEY",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            finding_ids=(findings[0].id,),
        ),
        make_deduction_detail(
            rule_id="PLAT-DOCKER-001",
            category=RiskCategory.PLATFORM,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            finding_ids=(findings[1].id,),
        ),
    )
    return make_report(
        findings=findings,
        coverage=make_coverage(),
        score=make_score(score=72, deductions=deductions),
    )


@pytest.fixture()
def partial_report() -> Report:
    finding = make_finding(
        rule_id="PORT-ABS-PATH-001",
        category=RiskCategory.PORTABILITY,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        title="Absolute path in configuration",
        description="A configuration file contains an absolute host path.",
        path="config/app.yaml",
    )
    return make_report(
        findings=(finding,),
        coverage=make_coverage(
            unscanned_files=4,
            limitations=("Deadline exceeded while scanning",),
            skipped_reasons={"DEADLINE_EXCEEDED": 4},
        ),
        score=make_score(provisional=True),
    )


@pytest.fixture()
def hostile_report() -> Report:
    finding = make_finding(
        rule_id="SEC-XSS-001",
        category=RiskCategory.SECURITY,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Click | here <script>alert(1)</script>",
        description=(
            "See [the docs](javascript:alert(1)) and <img src=x onerror=alert(1)> for details."
        ),
        path="docs/notes.md",
    )
    return make_report(findings=(finding,), coverage=make_coverage(), score=make_score(score=80))
