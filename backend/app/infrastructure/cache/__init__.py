"""Versioned report cache adapter (owner: BE-06).

The cache is a thin index over ``ReportStore``: it never duplicates report rows
and never mutates them. Wire it next to the persistence bundle::

    from app.infrastructure.cache import SqlReportCache

    report_cache = SqlReportCache(database)
"""

from __future__ import annotations

from app.core.config import Settings
from app.infrastructure.cache.report_cache import SqlReportCache
from app.infrastructure.persistence.database import Database, create_database

__all__ = ["SqlReportCache", "build_report_cache", "build_report_cache_from_settings"]


def build_report_cache(database: Database) -> SqlReportCache:
    database.initialize()
    return SqlReportCache(database)


def build_report_cache_from_settings(settings: Settings) -> SqlReportCache:
    return build_report_cache(create_database(settings))
