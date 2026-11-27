"""Versioned report cache over SQLite.

The cache is an *index*, not a report store: ``report_cache_entries`` holds one
row per complete :class:`ReportCacheKey` and points at the newest report for that
key. Reports themselves are never mutated or deleted by the cache, so history
survives ``force_rescan``.

Guarantees:

* only ``Report.is_cacheable`` reports can be stored or returned;
* a stored report must actually own the key it is filed under (a cache poisoning
  attempt raises instead of silently shadowing another commit);
* ``store`` moves the pointer, it does not create a second entry per key — the
  unique constraint lives on this table, never on ``reports``.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import UUID

from app.domain.models.report import Report, ReportCacheKey
from app.infrastructure.persistence.database import Database
from app.infrastructure.persistence.errors import NonCacheableReportError
from app.infrastructure.persistence.orm import ReportCacheEntryRow
from app.infrastructure.persistence.report_store import SqlReportStore

logger = logging.getLogger("repolens.cache")


class SqlReportCache:
    """Synchronous ``ReportCache`` implementation (one transaction per call)."""

    def __init__(self, database: Database) -> None:
        self._db = database
        self._reports = SqlReportStore(database)

    def lookup(self, key: ReportCacheKey) -> Report | None:
        with self._db.session() as session:
            entry = session.get(ReportCacheEntryRow, key.digest)
            report_id = UUID(entry.report_id) if entry is not None else None
        if report_id is None:
            return None
        report = self._reports.get(report_id)
        if report is None or not report.is_cacheable:
            # A partial/failed report or a missing row must never be reused; the
            # stale pointer is ignored (and can be invalidated explicitly).
            return None
        if report.cache_key().digest != key.digest:
            logger.warning(
                "report cache entry does not match its report key",
                extra={"context": {"report_id": str(report_id)}},
            )
            return None
        return report

    def store(self, key: ReportCacheKey, report_id: UUID) -> None:
        report = self._reports.get(report_id)
        if report is None:
            raise NonCacheableReportError("cannot cache an unknown report")
        if not report.is_cacheable:
            raise NonCacheableReportError("only complete, non-provisional reports are cacheable")
        if report.cache_key().digest != key.digest:
            raise NonCacheableReportError("cache key does not belong to this report")
        now = datetime.now(tz=timezone.utc)
        with self._db.write_session() as session:
            entry = session.get(ReportCacheEntryRow, key.digest)
            if entry is None:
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
                        report_id=str(report_id),
                        created_at=now,
                        updated_at=now,
                    )
                )
            else:
                entry.report_id = str(report_id)
                entry.updated_at = now
            session.flush()

    def invalidate(self, key: ReportCacheKey) -> None:
        with self._db.write_session() as session:
            entry = session.get(ReportCacheEntryRow, key.digest)
            if entry is not None:
                session.delete(entry)
                session.flush()


__all__ = ["SqlReportCache"]
