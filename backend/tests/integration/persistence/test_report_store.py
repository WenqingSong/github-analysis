"""Atomic report persistence, immutability and history (checks 2, 4, 5, 8, 9)."""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import delete, func, select

from app.domain.enums import CoverageStatus, ReadinessLevel, ScanStatus
from app.domain.models.report import Report
from app.infrastructure.persistence import (
    Database,
    PersistenceError,
    PersistenceIntegrityError,
    ReportAlreadyExistsError,
    ReportCorruptionError,
    SqlReportStore,
)
from app.infrastructure.persistence.orm import FindingRow, ReportScoreRow
from tests.factories.builders import (
    COMMIT_SHA,
    FIXED_TIME,
    SECONDARY_SHA,
    make_coverage,
    make_finding,
    make_report,
)
from tests.integration.persistence.helpers import (
    EXPECTED_ORDER,
    advance_task,
    build_findings,
    build_report,
    queued_task,
)

pytestmark = pytest.mark.integration


def test_save_and_load_full_report(report_store: SqlReportStore, repository, queued) -> None:
    finding = make_finding()
    report = make_report(repository_id=repository.id, task_id=queued.id, findings=(finding,))

    report_store.save(report)
    loaded = report_store.get(report.id)

    assert loaded is not None
    assert loaded == report
    assert loaded.findings[0].fingerprint == finding.fingerprint
    assert loaded.findings[0].id == finding.id
    assert loaded.technologies == report.technologies
    assert loaded.projects == report.projects
    assert loaded.rule_results == report.rule_results
    assert loaded.coverage == report.coverage
    assert loaded.risk_summary == report.risk_summary
    assert report_store.get_score(report.id) == report.score
    assert report_store.get(uuid.uuid4()) is None
    assert report_store.get_score(uuid.uuid4()) is None


def test_findings_are_returned_in_canonical_order(
    report_store: SqlReportStore, repository, queued
) -> None:
    report = build_report(repository_id=repository.id, task_id=queued.id, findings=build_findings())
    report_store.save(report)
    loaded = report_store.get(report.id)

    assert loaded is not None
    assert tuple(finding.rule_id for finding in loaded.findings) == EXPECTED_ORDER
    assert {finding.id for finding in loaded.findings} == {
        finding.id for finding in report.findings
    }


def test_reports_are_immutable(report_store: SqlReportStore, repository, queued) -> None:
    report = build_report(repository_id=repository.id, task_id=queued.id)
    report_store.save(report)

    duplicate = build_report(repository_id=repository.id, task_id=queued.id, commission=99)
    duplicate = Report.model_validate({**duplicate.model_dump(mode="python"), "id": report.id})
    with pytest.raises(ReportAlreadyExistsError):
        report_store.save(duplicate)

    assert report_store.get(report.id) == report


def test_save_rejects_unknown_repository(report_store: SqlReportStore, queued) -> None:
    report = make_report(repository_id=uuid.uuid4(), task_id=queued.id)
    with pytest.raises(PersistenceIntegrityError):
        report_store.save(report)
    assert report_store.get(report.id) is None


def test_save_rejects_unknown_task(report_store: SqlReportStore, repository) -> None:
    report = make_report(repository_id=repository.id, task_id=uuid.uuid4())
    with pytest.raises(PersistenceIntegrityError):
        report_store.save(report)
    assert report_store.get(report.id) is None


def test_duplicate_finding_id_rolls_back_the_whole_report(
    report_store: SqlReportStore,
    repository,
    queued,
    database: Database,
) -> None:
    original_finding = make_finding()
    original = build_report(
        repository_id=repository.id,
        task_id=queued.id,
        findings=(original_finding,),
        commission=0,
    )
    report_store.save(original)

    # The same finding *entity* twice inside one report violates the composite
    # primary key (report_id, id). The two findings have different fingerprints
    # (a valid report model), so only the database can reject the write — and it
    # happens *after* the report header was written in the same transaction.
    shared_id = uuid.uuid4()
    duplicate = make_finding(rule_id="KEEP-001", finding_id=shared_id)
    colliding = make_finding(
        rule_id="OTHER-001",
        path="other/path.py",
        finding_id=shared_id,
    )
    assert duplicate.fingerprint != colliding.fingerprint
    broken = build_report(
        repository_id=repository.id,
        task_id=queued.id,
        findings=(duplicate, colliding),
        commission=1,
    )
    with pytest.raises(PersistenceError):
        report_store.save(broken)

    assert report_store.get(broken.id) is None
    assert report_store.get_summary(broken.id) is None
    assert report_store.count_by_repository(repository.id) == 1
    with database.session() as session:
        finding_rows = session.scalar(
            select(func.count())
            .select_from(FindingRow)
            .where(FindingRow.report_id == str(broken.id))
        )
    assert finding_rows == 0

    restored = report_store.get(original.id)
    assert restored is not None
    assert tuple(finding.id for finding in restored.findings) == (original_finding.id,)


def test_the_same_finding_identity_may_belong_to_several_reports(
    report_store: SqlReportStore,
    repository,
    queued,
) -> None:
    """``Finding.id`` is a domain identity, not a global database key.

    BE-03 derives finding ids deterministically from the fingerprint
    (``uuid5``), so a forced re-scan of the same snapshot produces the same ids
    in a *new* report. Both reports must persist and stay independently
    queryable (BE-INT-001).
    """
    shared = make_finding()
    first = build_report(
        repository_id=repository.id,
        task_id=queued.id,
        findings=(shared,),
        commission=0,
    )
    second = build_report(
        repository_id=repository.id,
        task_id=queued.id,
        findings=(shared,),
        commission=1,
    )
    report_store.save(first)
    report_store.save(second)

    restored_first = report_store.get(first.id)
    restored_second = report_store.get(second.id)
    assert restored_first is not None and restored_second is not None
    assert restored_first.findings[0].id == shared.id
    assert restored_second.findings[0].id == shared.id
    assert report_store.get_score(first.id) is not None
    assert report_store.get_score(second.id) is not None
    assert report_store.count_by_repository(repository.id) == 2


def test_report_without_score_is_never_exposed(
    report_store: SqlReportStore,
    stored_report: Report,
    database: Database,
) -> None:
    with database.write_session() as session:
        session.execute(
            delete(ReportScoreRow).where(ReportScoreRow.report_id == str(stored_report.id))
        )

    assert report_store.get_summary(stored_report.id) is not None  # header is readable
    with pytest.raises(ReportCorruptionError):
        report_store.get(stored_report.id)
    with pytest.raises(ReportCorruptionError):
        report_store.get_score(stored_report.id)


def test_report_without_all_findings_is_never_exposed(
    report_store: SqlReportStore,
    stored_report: Report,
    database: Database,
) -> None:
    with database.write_session() as session:
        session.execute(
            delete(FindingRow).where(
                FindingRow.report_id == str(stored_report.id),
                FindingRow.rule_id == "SEC-AWS-001",
            )
        )
    with pytest.raises(ReportCorruptionError):
        report_store.get(stored_report.id)


def test_tampered_payload_fails_model_validation(
    report_store: SqlReportStore,
    stored_report: Report,
    database: Database,
) -> None:
    with database.write_session() as session:
        row = session.get(
            FindingRow,
            {"report_id": str(stored_report.id), "id": str(stored_report.findings[0].id)},
        )
        assert row is not None
        row.payload_json = '{"id": "not-a-uuid", "severity": "IMPOSSIBLE"}'
    with pytest.raises(ValidationError):
        report_store.get(stored_report.id)


def test_summary_projects_counts_and_score(
    report_store: SqlReportStore, stored_report: Report
) -> None:
    summary = report_store.get_summary(stored_report.id)
    assert summary is not None
    assert summary.id == stored_report.id
    assert summary.repository_id == stored_report.repository_id
    assert summary.commit_sha == COMMIT_SHA
    assert summary.readiness_level is ReadinessLevel.READY
    assert summary.coverage_status is CoverageStatus.COMPLETE
    assert summary.final_score == stored_report.score.final_score
    assert summary.findings_total == 6
    assert summary.critical_count == 1
    assert summary.high_count == 2
    assert summary.cache_hit is False


def test_partial_report_is_stored_but_not_cacheable(
    report_store: SqlReportStore, repository, queued
) -> None:
    coverage = make_coverage(unscanned_files=2)
    report = make_report(repository_id=repository.id, task_id=queued.id, coverage=coverage)
    assert report.coverage.status is CoverageStatus.PARTIAL
    assert not report.is_cacheable

    report_store.save(report)
    loaded = report_store.get(report.id)
    assert loaded is not None
    assert loaded.coverage.status is CoverageStatus.PARTIAL
    assert loaded.score.provisional

    summary = report_store.get_summary(report.id)
    assert summary is not None
    assert summary.final_score is None
    assert summary.readiness_level is ReadinessLevel.UNKNOWN


def test_history_is_paginated_newest_first(
    report_store: SqlReportStore, repository, queued
) -> None:
    reports = [
        build_report(repository_id=repository.id, task_id=queued.id, commission=index)
        for index in range(5)
    ]
    for report in reports:
        report_store.save(report)

    first = report_store.list_by_repository(repository.id, page=1, page_size=2)
    second = report_store.list_by_repository(repository.id, page=2, page_size=2)
    third = report_store.list_by_repository(repository.id, page=3, page_size=2)

    assert first.total == 5
    assert first.total_pages == 3
    assert [item.id for item in first.items] == [reports[4].id, reports[3].id]
    assert [item.id for item in second.items] == [reports[2].id, reports[1].id]
    assert [item.id for item in third.items] == [reports[0].id]

    empty = report_store.list_by_repository(uuid.uuid4())
    assert empty.total == 0
    assert empty.items == ()


def test_latest_for_commit_prefers_newest_report(
    report_store: SqlReportStore, repository, queued
) -> None:
    first = build_report(repository_id=repository.id, task_id=queued.id, commission=0)
    second = build_report(repository_id=repository.id, task_id=queued.id, commission=1)
    other_commit = make_report(
        report_id=uuid.uuid5(uuid.NAMESPACE_URL, "https://repolens.local/report/other"),
        repository_id=repository.id,
        task_id=queued.id,
        commit_sha=SECONDARY_SHA,
    )
    for report in (first, second, other_commit):
        report_store.save(report)

    latest = report_store.latest_for_commit(repository.id, COMMIT_SHA)
    assert latest is not None
    assert latest.id == second.id

    assert report_store.latest_for_commit(repository.id, "a" * 40) is None
    assert report_store.latest_for_commit(uuid.uuid4(), COMMIT_SHA) is None


def test_cache_hit_task_may_reuse_an_existing_report(
    report_store: SqlReportStore,
    task_store,
    repository,
    queued,
) -> None:
    report = build_report(repository_id=repository.id, task_id=queued.id, commission=0)
    report_store.save(report)

    cached_task = task_store.create(queued_task(repository.id, offset_seconds=30, tag="cached"))
    reused_task = advance_task(
        cached_task,
        status=ScanStatus.COMPLETED,
        progress=100,
        started_at=FIXED_TIME + timedelta(seconds=31),
        finished_at=FIXED_TIME + timedelta(seconds=32),
        report_id=report.id,
        cache_hit=True,
    )
    task_store.update(reused_task)

    assert task_store.get(reused_task.id).report_id == report.id  # type: ignore[union-attr]
    assert report_store.count_by_repository(repository.id) == 1
    reused = report_store.get(report.id)
    assert reused is not None
    assert reused.task_id == queued.id  # original generation task, unchanged
    assert reused.commit_sha == COMMIT_SHA


def test_report_versions_are_persisted_verbatim(
    report_store: SqlReportStore, stored_report: Report
) -> None:
    loaded = report_store.get(stored_report.id)
    assert loaded is not None
    assert loaded.schema_version == stored_report.schema_version
    assert loaded.engine_version == stored_report.engine_version
    assert loaded.rule_version == stored_report.rule_version
    assert loaded.scoring_version == stored_report.scoring_version
    assert loaded.scan_policy_version == stored_report.scan_policy_version
    assert loaded.scan_config_hash == stored_report.scan_config_hash


def test_store_satisfies_protocol(report_store: SqlReportStore) -> None:
    from app.domain.ports.persistence import ReportStore

    assert isinstance(report_store, ReportStore)
