"""Finding filtering, ordering, pagination and detail reads (checks 6, 7)."""

from __future__ import annotations

import uuid

import pytest

from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.models.report import Report
from app.domain.ports.persistence import FindingQuery
from app.infrastructure.persistence import SqlFindingStore
from tests.integration.persistence.helpers import EXPECTED_ORDER

pytestmark = pytest.mark.integration


def test_list_findings_default_order(finding_store: SqlFindingStore, stored_report: Report) -> None:
    page = finding_store.list_findings(stored_report.id, FindingQuery())
    assert page.total == 6
    assert [finding.rule_id for finding in page.items] == list(EXPECTED_ORDER)


def test_filter_by_severity(finding_store: SqlFindingStore, stored_report: Report) -> None:
    page = finding_store.list_findings(stored_report.id, FindingQuery(severity=Severity.HIGH))
    assert page.total == 2
    assert {finding.severity for finding in page.items} == {Severity.HIGH}
    assert [finding.rule_id for finding in page.items] == ["SEC-KEY-003", "SEC-KEY-002"]


def test_filter_by_category(finding_store: SqlFindingStore, stored_report: Report) -> None:
    page = finding_store.list_findings(
        stored_report.id, FindingQuery(category=RiskCategory.SECURITY)
    )
    assert page.total == 3
    assert {finding.category for finding in page.items} == {RiskCategory.SECURITY}


def test_filter_by_confidence(finding_store: SqlFindingStore, stored_report: Report) -> None:
    page = finding_store.list_findings(stored_report.id, FindingQuery(confidence=Confidence.HIGH))
    assert page.total == 3
    assert {finding.confidence for finding in page.items} == {Confidence.HIGH}


def test_combined_filters(finding_store: SqlFindingStore, stored_report: Report) -> None:
    page = finding_store.list_findings(
        stored_report.id,
        FindingQuery(
            category=RiskCategory.SECURITY,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
        ),
    )
    assert page.total == 1
    assert page.items[0].rule_id == "SEC-KEY-003"

    empty = finding_store.list_findings(
        stored_report.id,
        FindingQuery(category=RiskCategory.PORTABILITY, severity=Severity.CRITICAL),
    )
    assert empty.total == 0
    assert empty.items == ()
    assert empty.total_pages == 0


def test_pagination_is_stable_and_covers_everything(
    finding_store: SqlFindingStore, stored_report: Report
) -> None:
    pages = [
        finding_store.list_findings(stored_report.id, FindingQuery(page=page, page_size=2))
        for page in (1, 2, 3)
    ]
    assert [page.total for page in pages] == [6, 6, 6]
    assert [page.total_pages for page in pages] == [3, 3, 3]
    assert [len(page.items) for page in pages] == [2, 2, 2]

    ordered_ids = [finding.id for page in pages for finding in page.items]
    assert len(set(ordered_ids)) == 6
    assert [finding.rule_id for page in pages for finding in page.items] == list(EXPECTED_ORDER)

    out_of_range = finding_store.list_findings(stored_report.id, FindingQuery(page=9, page_size=2))
    assert out_of_range.total == 6
    assert out_of_range.items == ()


def test_get_finding_scopes_to_report(
    finding_store: SqlFindingStore, stored_report: Report, database
) -> None:
    target = stored_report.findings[0]
    assert finding_store.get_finding(stored_report.id, target.id) == target
    assert finding_store.get_finding(uuid.uuid4(), target.id) is None
    assert finding_store.get_finding(stored_report.id, uuid.uuid4()) is None


def test_count_by_severity_contains_every_bucket(
    finding_store: SqlFindingStore, stored_report: Report
) -> None:
    counts = finding_store.count_by_severity(stored_report.id)
    assert set(counts) == set(Severity)
    assert counts[Severity.CRITICAL] == 1
    assert counts[Severity.HIGH] == 2
    assert counts[Severity.MEDIUM] == 1
    assert counts[Severity.LOW] == 1
    assert counts[Severity.INFO] == 1
    assert sum(counts.values()) == 6

    missing = finding_store.count_by_severity(uuid.uuid4())
    assert set(missing) == set(Severity)
    assert sum(missing.values()) == 0


def test_unknown_report_returns_empty_page(finding_store: SqlFindingStore) -> None:
    page = finding_store.list_findings(uuid.uuid4(), FindingQuery())
    assert page.total == 0
    assert page.items == ()
    assert page.total_pages == 0


def test_store_satisfies_protocol(finding_store: SqlFindingStore) -> None:
    from app.domain.ports.persistence import FindingStore

    assert isinstance(finding_store, FindingStore)
