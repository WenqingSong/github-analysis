"""Fixtures for the BE-08 AI tests.

Every test in this package runs with outbound sockets disabled, so "no external
network call" is enforced by the test harness and not only by inspection.
"""

from __future__ import annotations

import socket

import pytest

from app.application.ai import AIContext, AIContextBuilder
from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.models.report import Report
from tests.factories.builders import make_coverage, make_finding, make_report, make_score


@pytest.fixture(autouse=True)
def block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any attempt to reach the network fails the test immediately.

    Only *outbound connections* are blocked: the asyncio event loop creates its
    self-pipe with ``socket.socketpair()`` and must keep working.
    """

    def _blocked(*args, **kwargs):
        raise AssertionError("BE-08 must not perform network access in tests")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


@pytest.fixture()
def mixed_report() -> Report:
    findings = (
        make_finding(
            rule_id="SEC-AWS-KEY",
            category=RiskCategory.SECURITY,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            title="Hardcoded AWS access key",
            description="An AWS access key id is committed in the settings module.",
            path="src/settings.py",
        ),
        make_finding(
            rule_id="PLAT-DOCKER-001",
            category=RiskCategory.PLATFORM,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Dockerfile runs as root",
            description="The Dockerfile does not create or switch to a non-root user.",
            path="Dockerfile",
        ),
        make_finding(
            rule_id="COMP-README-001",
            category=RiskCategory.COMPLETENESS,
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            title="README lacks setup instructions",
            description="The README does not document how to install and run the project.",
            path="README.md",
        ),
    )
    return make_report(findings=findings, score=make_score(score=72))


@pytest.fixture()
def high_risk_report() -> Report:
    finding = make_finding(
        rule_id="SEC-AWS-KEY",
        category=RiskCategory.SECURITY,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title="Committed cloud credential",
        description="A long lived cloud credential is committed to the repository.",
        path="src/credentials.py",
    )
    return make_report(findings=(finding,), score=make_score(score=59, security_gate=True))


@pytest.fixture()
def no_risk_report() -> Report:
    return make_report(
        findings=(),
        coverage=make_coverage(),
        score=make_score(score=100),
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
        coverage=make_coverage(unscanned_files=4, limitations=("Deadline exceeded",)),
        score=make_score(provisional=True),
    )


@pytest.fixture()
def context(mixed_report: Report) -> AIContext:
    return AIContextBuilder().build(mixed_report)
