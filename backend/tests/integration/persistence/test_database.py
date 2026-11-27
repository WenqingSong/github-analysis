"""Database initialisation, schema versioning and SQLite pragmas (checks 1, 15)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import inspect, text

from app.core.versions import ENGINE_VERSION, SCHEMA_VERSION
from app.infrastructure.persistence import (
    TABLE_NAMES,
    Database,
    SchemaVersionMismatchError,
    SqlRepositoryStore,
)
from app.infrastructure.persistence.orm import SchemaMetaRow
from tests.factories.builders import make_metadata

pytestmark = pytest.mark.integration


def test_initialize_creates_every_table(database: Database) -> None:
    inspector = inspect(database.engine)
    assert set(TABLE_NAMES) <= set(inspector.get_table_names())
    assert database.is_initialized


def test_initialize_records_schema_and_engine_version(database: Database) -> None:
    assert database.stored_schema_version() == SCHEMA_VERSION
    with database.session() as session:
        row = session.get(SchemaMetaRow, 1)
        assert row is not None
        assert row.schema_version == SCHEMA_VERSION
        assert row.engine_version == ENGINE_VERSION
        assert row.initialized_at.tzinfo is not None
        assert row.initialized_at.utcoffset() == timezone.utc.utcoffset(None)


def test_initialize_is_idempotent(database_url: str) -> None:
    first = Database(database_url)
    first.initialize()
    first.initialize()

    second = Database(database_url)
    second.initialize()
    try:
        assert second.stored_schema_version() == SCHEMA_VERSION
    finally:
        first.dispose()
        second.dispose()


def test_schema_version_mismatch_aborts_without_destroying_data(database_url: str) -> None:
    original = Database(database_url)
    original.initialize()
    with original.engine.begin() as connection:
        connection.execute(text("UPDATE schema_meta SET schema_version = '0.9.0' WHERE id = 1"))
    original.dispose()

    reopened = Database(database_url)
    try:
        assert reopened.stored_schema_version() == "0.9.0"
        with pytest.raises(SchemaVersionMismatchError):
            reopened.initialize()
        assert not reopened.is_initialized
        # No destructive "upgrade": the recorded version is untouched.
        assert reopened.stored_schema_version() == "0.9.0"
    finally:
        reopened.dispose()


def test_sqlite_pragmas_are_applied(database: Database) -> None:
    with database.engine.connect() as connection:
        journal_mode = connection.execute(text("PRAGMA journal_mode")).scalar_one()
        foreign_keys = connection.execute(text("PRAGMA foreign_keys")).scalar_one()
        busy_timeout = connection.execute(text("PRAGMA busy_timeout")).scalar_one()
        synchronous = connection.execute(text("PRAGMA synchronous")).scalar_one()
    assert str(journal_mode).lower() == "wal"
    assert int(foreign_keys) == 1
    assert int(busy_timeout) >= 1000
    assert int(synchronous) == 1  # NORMAL


def test_foreign_keys_are_on_for_every_connection(database: Database) -> None:
    # Two sequential checkouts must both see the pragma (it is per connection).
    for _ in range(2):
        with database.engine.connect() as connection:
            assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1


def test_parent_directories_are_created(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "deeper" / "repolens.sqlite3"
    database = Database(f"sqlite:///{path}")
    try:
        database.initialize()
        assert path.exists()
        assert database.stored_schema_version() == SCHEMA_VERSION
    finally:
        database.dispose()


def test_non_sqlite_url_is_rejected() -> None:
    with pytest.raises(ValueError):
        Database("postgresql://localhost/repolens")


def test_first_use_initializes_lazily(tmp_path: Path) -> None:
    database = Database(f"sqlite:///{tmp_path / 'lazy.sqlite3'}")
    try:
        repo = SqlRepositoryStore(database).upsert(make_metadata())
        assert repo.id is not None
        assert database.is_initialized
    finally:
        database.dispose()


def test_healthcheck_reports_true(database: Database) -> None:
    assert database.healthcheck() is True


def test_timestamps_round_trip_as_utc(database: Database) -> None:
    from app.infrastructure.persistence.orm import RepositoryRow

    now = datetime(2026, 5, 4, 3, 2, 1, 123456, tzinfo=timezone.utc)
    with database.write_session() as session:
        session.add(
            RepositoryRow(
                id="00000000-0000-0000-0000-000000000001",
                provider="github",
                provider_repository_id=1,
                owner="acme",
                name="demo",
                full_name="acme/demo",
                default_branch="main",
                created_at=now,
                updated_at=now,
                last_scanned_at=None,
            )
        )
    with database.session() as session:
        row = session.get(RepositoryRow, "00000000-0000-0000-0000-000000000001")
        assert row is not None
        assert row.created_at == now
        assert row.created_at.tzinfo is timezone.utc
