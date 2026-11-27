"""BE-04 → BE-05 hand-off: ScannerResults aggregate without double counting."""

from __future__ import annotations

import pytest

from app.domain.enums import CoverageStatus, FindingSource
from app.domain.rules.aggregation import DefaultRiskAggregator
from app.domain.scanners.portability import PortabilityScanner
from app.domain.scanners.security import SecurityScanner
from tests.factories import (
    make_file_entry,
    make_inventory,
    make_scan_context,
    make_scan_policy,
)
from tests.fakes import FakeSecretEngine, InMemoryFileReader
from tests.unit.scanners_security.support import (
    AWS_ACCESS_KEY,
    REDACTOR,
    fake_match,
)

pytestmark = pytest.mark.integration


def test_security_and_portability_results_feed_the_global_aggregator() -> None:
    files = {
        "app/config.py": (
            f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\nPROJECT_HOME = "/home/developer/app"\n'
        ),
        ".env": "API_KEY=someLiteralValue123\n",
    }
    entries = [
        make_file_entry(path, size_bytes=len(text), line_count=max(1, len(text.splitlines())))
        for path, text in files.items()
    ]
    context = make_scan_context(
        inventory=make_inventory(entries),
        reader=InMemoryFileReader(files),
    )
    engine = FakeSecretEngine([fake_match()])
    portability = PortabilityScanner(REDACTOR).scan(context)
    security = SecurityScanner(engine, REDACTOR).scan(context)

    outcome = DefaultRiskAggregator().aggregate([portability, security], make_scan_policy())

    assert outcome.coverage.status is CoverageStatus.COMPLETE
    assert outcome.coverage.engine_statuses["gitleaks"].value == "OK"
    assert outcome.risk_summary.total_findings == len(outcome.findings)
    assert len({finding.fingerprint for finding in outcome.findings}) == len(outcome.findings)

    aws = next(finding for finding in outcome.findings if finding.rule_id == "SEC-003")
    assert set(aws.sources) == {FindingSource.CUSTOM_RULE, FindingSource.GITLEAKS}
    assert aws.occurrence_count == 1
    assert any(finding.rule_id == "PTH-003" for finding in outcome.findings)
    assert any(finding.rule_id == "SEC-007" for finding in outcome.findings)
    assert AWS_ACCESS_KEY not in outcome.model_dump_json()
