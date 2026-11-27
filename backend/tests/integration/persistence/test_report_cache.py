"""Versioned report cache: key completeness, rejection rules and force_rescan.

Checks 10, 11, 12 from the BE-06 acceptance list.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import func, select

from app.domain.models.report import Report, ReportCacheKey
from app.infrastructure.cache import SqlReportCache
from app.infrastructure.persistence import (
    Database,
    NonCacheableReportError,
    SqlReportStore,
)
from app.infrastructure.persistence.orm import ReportCacheEntryRow, ReportRow
from tests.factories.builders import COMMIT_SHA, make_coverage, make_report
from tests.integration.persistence.helpers import build_report

pytestmark = pytest.mark.integration

NOW = datetime.now(tz=timezone.utc)


def _entry_count(database: Database) -> int:
    with database.session() as session:
        return int(session.scalar(select(func.count()).select_from(ReportCacheEntryRow)) or 0)


def test_store_then_lookup_returns_the_report(
    report_cache: SqlReportCache, stored_report: Report
) -> None:
    key = stored_report.cache_key()
    assert report_cache.lookup(key) is None

    report_cache.store(key, stored_report.id)
    cached = report_cache.lookup(key)

    assert cached is not None
    assert cached.id == stored_report.id
    assert cached.commit_sha == stored_report.commit_sha
    assert cached.score == stored_report.score
    assert {finding.id for finding in cached.findings} == {
        finding.id for finding in stored_report.findings
    }


def test_lookup_unknown_key_returns_none(
    report_cache: SqlReportCache, stored_report: Report
) -> None:
    report_cache.store(stored_report.cache_key(), stored_report.id)
    other = stored_report.cache_key()
    changed = ReportCacheKey.model_validate(
        {**other.model_dump(mode="python"), "commit_sha": "b" * 40}
    )
    assert report_cache.lookup(changed) is None


def test_invalidate_removes_the_entry(
    report_cache: SqlReportCache,
    report_store: SqlReportStore,
    stored_report: Report,
    database: Database,
) -> None:
    key = stored_report.cache_key()
    report_cache.store(key, stored_report.id)
    assert _entry_count(database) == 1

    report_cache.invalidate(key)
    assert report_cache.lookup(key) is None
    assert _entry_count(database) == 0
    # The report itself is unaffected.
    assert report_store.get(stored_report.id) is not None


def test_partial_reports_are_rejected_by_store(
    report_cache: SqlReportCache, report_store: SqlReportStore, repository, queued
) -> None:
    partial = make_report(
        repository_id=repository.id,
        task_id=queued.id,
        coverage=make_coverage(unscanned_files=2),
    )
    assert not partial.is_cacheable
    report_store.save(partial)

    with pytest.raises(NonCacheableReportError):
        report_cache.store(partial.cache_key(), partial.id)
    assert report_cache.lookup(partial.cache_key()) is None


def test_unknown_report_cannot_be_cached(report_cache: SqlReportCache) -> None:
    report = make_report()
    with pytest.raises(NonCacheableReportError):
        report_cache.store(report.cache_key(), uuid.uuid4())


def test_cache_key_must_own_the_report(report_cache: SqlReportCache, stored_report: Report) -> None:
    foreign_key = ReportCacheKey.model_validate(
        {**stored_report.cache_key().model_dump(mode="python"), "commit_sha": "c" * 40}
    )
    with pytest.raises(NonCacheableReportError):
        report_cache.store(foreign_key, stored_report.id)


def test_lookup_ignores_pointer_to_non_cacheable_report(
    report_cache: SqlReportCache,
    report_store: SqlReportStore,
    repository,
    queued,
    database: Database,
) -> None:
    partial = make_report(
        repository_id=repository.id,
        task_id=queued.id,
        coverage=make_coverage(unscanned_files=2),
    )
    report_store.save(partial)
    key = partial.cache_key()

    # Simulate a stale/dirty pointer written outside the store.
    with database.write_session() as session:
        session.add(
            ReportCacheEntryRow(
                key_digest=key.digest,
                provider=key.provider.value,
                provider_repository_id=key.provider_repository_id,
                commit_sha=key.commit_sha,
                engine_version=key.engine_version,
                rule_version=key.rule_version,
                scoring_version=key.scoring_version,
                scan_policy_version=key.scan_policy_version,
                scan_config_hash=key.scan_config_hash,
                report_id=str(partial.id),
                created_at=NOW,
                updated_at=NOW,
            )
        )

    assert report_cache.lookup(key) is None


def test_force_rescan_creates_history_and_moves_the_pointer(
    report_cache: SqlReportCache,
    report_store: SqlReportStore,
    repository,
    queued,
    database: Database,
) -> None:
    first = build_report(repository_id=repository.id, task_id=queued.id, commission=0)
    second = build_report(repository_id=repository.id, task_id=queued.id, commission=1)
    report_store.save(first)
    report_store.save(second)
    key = first.cache_key()
    assert key.digest == second.cache_key().digest

    report_cache.store(key, first.id)
    cached_first = report_cache.lookup(key)
    assert cached_first is not None
    assert cached_first.id == first.id

    # Force re-scan: a new report under the same key updates the cache pointer.
    report_cache.store(key, second.id)
    cached_second = report_cache.lookup(key)
    assert cached_second is not None
    assert cached_second.id == second.id

    # History is preserved: both reports remain readable, only one cache row.
    assert report_store.count_by_repository(repository.id) == 2
    assert report_store.get(first.id) is not None
    assert report_store.get(second.id) is not None
    assert _entry_count(database) == 1
    with database.session() as session:
        report_rows = session.scalar(select(func.count()).select_from(ReportRow))
    assert report_rows == 2


@pytest.mark.parametrize(
    "field,value",
    [
        ("engine_version", "1.0.1"),
        ("rule_version", "2.0.0"),
        ("scoring_version", "1.1.0"),
        ("scan_policy_version", "1.2.0"),
        ("scan_config_hash", "d" * 64),
    ],
)
def test_version_or_config_change_invalidates_lookup(
    report_cache: SqlReportCache,
    stored_report: Report,
    field: str,
    value: str,
) -> None:
    key = stored_report.cache_key()
    report_cache.store(key, stored_report.id)
    assert report_cache.lookup(key) is not None

    stale = ReportCacheKey.model_validate({**key.model_dump(mode="python"), field: value})
    assert stale.digest != key.digest
    assert report_cache.lookup(stale) is None


def test_cache_key_contains_all_eight_components(stored_report: Report) -> None:
    key = stored_report.cache_key()
    text = key.to_string()
    parts = text.split("|")
    assert len(parts) == 8
    assert parts == [
        "github",
        str(stored_report.provider_repository_id),
        COMMIT_SHA,
        stored_report.engine_version,
        stored_report.rule_version,
        stored_report.scoring_version,
        stored_report.scan_policy_version,
        stored_report.scan_config_hash,
    ]
    assert key.digest == hashlib.sha256(text.encode()).hexdigest()


def test_cache_entry_cascades_with_report(
    report_cache: SqlReportCache,
    report_store: SqlReportStore,
    stored_report: Report,
    database: Database,
) -> None:
    report_cache.store(stored_report.cache_key(), stored_report.id)
    assert _entry_count(database) == 1

    with database.write_session() as session:
        row = session.get(ReportRow, str(stored_report.id))
        assert row is not None
        session.delete(row)

    assert _entry_count(database) == 0
    assert report_cache.lookup(stored_report.cache_key()) is None


def test_cache_satisfies_protocol(report_cache: SqlReportCache) -> None:
    from app.domain.ports.persistence import ReportCache

    assert isinstance(report_cache, ReportCache)
