"""FIX-02 — database schema integrity and version validation (BE-AUD-002).

Every test uses its own SQLite file under ``tmp_path``; the development database
is never opened. The suite proves four things:

* a new database is created with the current structure and version;
* an existing, compatible database is reused (and may have its metadata row
  upgraded in place) without losing a single row;
* an existing, incompatible database (legacy ``findings`` primary key) is
  rejected at startup, is not deleted, rebuilt or migrated, and accepts no
  business write;
* a database from a newer/unknown build, or one without metadata that cannot be
  proven identical, is rejected as well.
"""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import Settings
from app.core.versions import COMPATIBLE_SCHEMA_VERSIONS, ENGINE_VERSION, SCHEMA_VERSION
from app.domain.enums import ScanStatus
from app.infrastructure.persistence import (
    TABLE_NAMES,
    Database,
    SchemaStructureMismatchError,
    SchemaVersionMismatchError,
    SqlReportStore,
    build_store_bundle,
    build_store_bundle_from_settings,
)
from app.main import create_app
from tests.factories.builders import (
    make_finding,
    make_metadata,
    make_report,
    make_scan_task,
)

pytestmark = pytest.mark.integration

CURRENT_VERSION = SCHEMA_VERSION
PREVIOUS_VERSION = "1.0.0"
_SCHEMA_META_ROW = "SELECT schema_version FROM schema_meta WHERE id = 1"

#: The ``findings`` table as created before BE-INT-001: a *global* primary key.
_LEGACY_FINDINGS_DDL = """
CREATE TABLE findings_legacy (
    id VARCHAR(36) NOT NULL,
    report_id VARCHAR(36) NOT NULL,
    rule_id VARCHAR(120) NOT NULL,
    category VARCHAR(20) NOT NULL,
    severity VARCHAR(10) NOT NULL,
    confidence VARCHAR(10) NOT NULL,
    severity_rank INTEGER NOT NULL,
    confidence_rank INTEGER NOT NULL,
    fingerprint VARCHAR(32) NOT NULL,
    title VARCHAR(200) NOT NULL,
    primary_path VARCHAR(1024) NOT NULL,
    occurrence_count INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY(report_id) REFERENCES reports (id) ON DELETE CASCADE,
    UNIQUE (report_id, fingerprint)
);
"""


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _settings(tmp_path: Path, name: str) -> Settings:
    return Settings(
        _env_file=None,
        app_env="test",
        log_level="WARNING",
        database_url=f"sqlite:///{tmp_path / f'{name}.db'}",
        work_dir=tmp_path / f"work-{name}",
        ai_mode="mock",
        evidence_hmac_key="fix02-test-only-hmac-key",
    )


def _seed(path: Path) -> None:
    """Create a current-schema database and write one repository + report."""
    bundle = build_store_bundle(Database(f"sqlite:///{path}"))
    try:
        repository = bundle.repositories.upsert(make_metadata())
        task = bundle.scan_tasks.create(
            make_scan_task(repository_id=repository.id, status=ScanStatus.QUEUED)
        )
        report = make_report(
            report_id=uuid4(),
            repository_id=repository.id,
            task_id=task.id,
            findings=[make_finding(finding_id=uuid4(), fingerprint="a" * 32)],
        )
        bundle.reports.save(report)
    finally:
        bundle.database.dispose()


def _downgrade_findings_to_the_legacy_key(path: Path) -> None:
    """Swap ``findings`` for the pre-BE-INT-001 table, keeping every row."""
    with sqlite3.connect(path) as connection:
        connection.executescript(
            _LEGACY_FINDINGS_DDL
            + """
            INSERT INTO findings_legacy SELECT * FROM findings;
            DROP TABLE findings;
            ALTER TABLE findings_legacy RENAME TO findings;
            """
        )
        connection.commit()


def _legacy_database(path: Path) -> None:
    _seed(path)
    _downgrade_findings_to_the_legacy_key(path)


def _dump(path: Path) -> dict[str, object]:
    """Logical snapshot: tables, DDL, row counts and integrity result."""
    with sqlite3.connect(path) as connection:
        tables = [
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        ddl = dict(
            connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'index') "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        )
        counts = {
            name: connection.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
            for name in tables
        }
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        findings_pk = [
            row[1]
            for row in sorted(connection.execute("PRAGMA table_info(findings)"), key=lambda r: r[5])
            if row[5]
        ]
    return {
        "tables": tables,
        "ddl": ddl,
        "counts": counts,
        "integrity": integrity,
        "findings_pk": set(findings_pk),
    }


def _set_schema_version(path: Path, version: str) -> None:
    with sqlite3.connect(path) as connection:
        connection.execute("UPDATE schema_meta SET schema_version = ? WHERE id = 1", (version,))
        connection.commit()


def _read_schema_version(path: Path) -> str | None:
    with sqlite3.connect(path) as connection:
        try:
            row = connection.execute(_SCHEMA_META_ROW).fetchone()
        except sqlite3.OperationalError:
            return None
    return None if row is None else str(row[0])


def _save_shared_finding_reports(database_url: str, *, shared_id) -> tuple:
    bundle = build_store_bundle(Database(database_url))
    try:
        repository = bundle.repositories.upsert(make_metadata())
        task = bundle.scan_tasks.create(
            make_scan_task(repository_id=repository.id, status=ScanStatus.QUEUED)
        )
        shared = make_finding(finding_id=shared_id, fingerprint="c" * 32)
        reports = [
            make_report(
                report_id=uuid4(),
                repository_id=repository.id,
                task_id=task.id,
                findings=[shared],
            )
            for _ in range(2)
        ]
        for report in reports:
            bundle.reports.save(report)
        return bundle, reports
    except BaseException:
        bundle.database.dispose()
        raise


# ---------------------------------------------------------------------------
# new database, current schema, restart
# ---------------------------------------------------------------------------
def test_a_new_database_is_created_with_the_current_schema_version(tmp_path: Path) -> None:
    path = tmp_path / "fresh.db"
    database = Database(f"sqlite:///{path}")
    try:
        database.initialize()

        assert database.is_initialized
        assert database.stored_schema_version() == CURRENT_VERSION
        with database.session() as session:
            assert session.execute(text("SELECT COUNT(*) FROM schema_meta")).scalar() == 1
            assert session.execute(text("SELECT engine_version FROM schema_meta")).scalar() == (
                ENGINE_VERSION
            )
    finally:
        database.dispose()

    snapshot = _dump(path)
    assert set(TABLE_NAMES) <= set(snapshot["tables"])
    # The composite key is verified on the persisted table, not on the ORM.
    assert snapshot["findings_pk"] == {"id", "report_id"}
    assert snapshot["integrity"] == "ok"


def test_restarting_a_current_database_keeps_every_row_and_the_structure(
    tmp_path: Path,
) -> None:
    path = tmp_path / "restart.db"
    _seed(path)
    before = _dump(path)

    database = Database(f"sqlite:///{path}")
    try:
        database.initialize()
        assert database.stored_schema_version() == CURRENT_VERSION
    finally:
        database.dispose()

    assert _dump(path) == before


def test_previous_version_metadata_is_upgraded_only_after_full_structure_check(
    tmp_path: Path,
) -> None:
    path = tmp_path / "upgradable.db"
    _seed(path)
    _set_schema_version(path, PREVIOUS_VERSION)
    before = _dump(path)
    assert before["counts"]["findings"] == 1

    database = Database(f"sqlite:///{path}")
    try:
        database.initialize()
        assert database.is_initialized
        assert database.stored_schema_version() == CURRENT_VERSION
    finally:
        database.dispose()

    after = _dump(path)
    # Metadata only: no row, column or index was touched.
    assert after["counts"] == before["counts"]
    assert after["ddl"] == before["ddl"]
    assert _read_schema_version(path) == CURRENT_VERSION


# ---------------------------------------------------------------------------
# legacy findings primary key
# ---------------------------------------------------------------------------
def test_legacy_findings_primary_key_is_rejected_at_startup(tmp_path: Path) -> None:
    path = tmp_path / "legacy.db"
    _legacy_database(path)
    before = _dump(path)
    assert before["findings_pk"] == {"id"}

    database = Database(f"sqlite:///{path}")
    try:
        with pytest.raises(SchemaStructureMismatchError) as raised:
            database.initialize()

        message = str(raised.value)
        assert "findings" in message
        assert "primary key" in message
        assert "(report_id, id)" in message
        assert not database.is_initialized
        # Re-initialising keeps failing (the state never becomes "ready").
        with pytest.raises(SchemaStructureMismatchError):
            database.initialize()
    finally:
        database.dispose()

    # Nothing was deleted, rebuilt or migrated.
    assert path.exists()
    assert _dump(path) == before


def test_legacy_database_refuses_business_writes(tmp_path: Path) -> None:
    path = tmp_path / "legacy-writes.db"
    _legacy_database(path)
    before = _dump(path)

    database = Database(f"sqlite:///{path}")
    try:
        with pytest.raises(SchemaStructureMismatchError):
            SqlReportStore(database).get(uuid4())
    finally:
        database.dispose()

    assert _dump(path) == before


def test_two_reports_share_a_finding_id_only_on_the_current_schema(
    tmp_path: Path,
) -> None:
    """FIX-02 semantics: the legacy structure is rejected, not written through.

    The pre-fix database accepts no second report at all: the legacy global
    primary key makes the deterministic finding id collide. The file must
    therefore be rejected at startup, while the current schema supports the
    same finding id in two reports of one commit.
    """
    legacy_path = tmp_path / "legacy-shared.db"
    _legacy_database(legacy_path)

    with pytest.raises(SchemaStructureMismatchError):
        build_store_bundle_from_settings(_settings(tmp_path, "legacy-shared"))

    # Same rows still present, still keyed by the legacy primary key.
    snapshot = _dump(legacy_path)
    assert snapshot["findings_pk"] == {"id"}
    assert snapshot["counts"]["findings"] == 1

    shared_id = uuid4()
    current_path = tmp_path / "current-shared.db"
    bundle, reports = _save_shared_finding_reports(f"sqlite:///{current_path}", shared_id=shared_id)
    try:
        for report in reports:
            loaded = bundle.reports.get(report.id)
            assert loaded is not None
            assert loaded.findings[0].id == shared_id
    finally:
        bundle.database.dispose()

    reopened = Database(f"sqlite:///{current_path}")
    try:
        reopened.initialize()
        store = SqlReportStore(reopened)
        for report in reports:
            loaded = store.get(report.id)
            assert loaded is not None
            assert loaded.findings[0].id == shared_id
    finally:
        reopened.dispose()


def test_application_startup_fails_on_a_legacy_database(tmp_path: Path) -> None:
    """The rejection happens during the real composition/startup path."""
    path = tmp_path / "legacy-app.db"
    _legacy_database(path)
    before = _dump(path)

    settings = _settings(tmp_path, "legacy-app")
    assert settings.database_url == f"sqlite:///{path}"

    with pytest.raises(SchemaStructureMismatchError), TestClient(create_app(settings)):
        pass  # pragma: no cover - startup must fail before serving

    assert path.exists()
    assert _dump(path) == before


def test_failed_validation_never_rewrites_the_file(tmp_path: Path) -> None:
    path = tmp_path / "untouched.db"
    _legacy_database(path)
    before = _dump(path)

    for _ in range(3):
        database = Database(f"sqlite:///{path}")
        try:
            with pytest.raises(SchemaStructureMismatchError):
                database.initialize()
        finally:
            database.dispose()

    assert _dump(path) == before
    assert before["counts"]["reports"] == 1
    assert before["integrity"] == "ok"


# ---------------------------------------------------------------------------
# version policy
# ---------------------------------------------------------------------------
def test_database_newer_than_the_application_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "future.db"
    _seed(path)
    _set_schema_version(path, "9.9.9")
    before = _dump(path)

    database = Database(f"sqlite:///{path}")
    try:
        with pytest.raises(SchemaVersionMismatchError) as raised:
            database.initialize()
        assert "newer" in str(raised.value).lower()
        assert not database.is_initialized
    finally:
        database.dispose()

    assert _read_schema_version(path) == "9.9.9"
    assert _dump(path) == before


def test_unknown_schema_version_is_rejected_without_writing(tmp_path: Path) -> None:
    path = tmp_path / "unknown.db"
    _seed(path)
    _set_schema_version(path, "0.9.0")
    before = _dump(path)

    database = Database(f"sqlite:///{path}")
    try:
        with pytest.raises(SchemaVersionMismatchError):
            database.initialize()
    finally:
        database.dispose()

    assert _read_schema_version(path) == "0.9.0"
    assert _dump(path) == before


def test_previous_versions_are_explicitly_listed() -> None:
    assert PREVIOUS_VERSION in COMPATIBLE_SCHEMA_VERSIONS
    assert CURRENT_VERSION not in COMPATIBLE_SCHEMA_VERSIONS


# ---------------------------------------------------------------------------
# missing metadata
# ---------------------------------------------------------------------------
def test_missing_metadata_row_is_registered_when_the_structure_matches(
    tmp_path: Path,
) -> None:
    path = tmp_path / "no-row.db"
    _seed(path)
    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM schema_meta")
        connection.commit()
    assert _read_schema_version(path) is None
    before = _dump(path)

    database = Database(f"sqlite:///{path}")
    try:
        database.initialize()
        assert database.stored_schema_version() == CURRENT_VERSION
    finally:
        database.dispose()

    after = _dump(path)
    assert after["counts"]["schema_meta"] == 1
    assert {name: count for name, count in after["counts"].items() if name != "schema_meta"} == {
        name: count for name, count in before["counts"].items() if name != "schema_meta"
    }
    assert after["ddl"] == before["ddl"]


def test_missing_metadata_table_is_recreated_when_the_structure_matches(
    tmp_path: Path,
) -> None:
    path = tmp_path / "no-table.db"
    _seed(path)
    with sqlite3.connect(path) as connection:
        connection.execute("DROP TABLE schema_meta")
        connection.commit()
    before = _dump(path)
    assert "schema_meta" not in before["tables"]

    database = Database(f"sqlite:///{path}")
    try:
        database.initialize()
        assert database.stored_schema_version() == CURRENT_VERSION
    finally:
        database.dispose()

    after = _dump(path)
    assert "schema_meta" in after["tables"]
    assert after["counts"]["repositories"] == before["counts"]["repositories"]
    assert after["counts"]["reports"] == before["counts"]["reports"]
    assert after["counts"]["findings"] == before["counts"]["findings"]


def test_missing_metadata_cannot_whitelist_an_incompatible_structure(
    tmp_path: Path,
) -> None:
    path = tmp_path / "no-meta-legacy.db"
    _legacy_database(path)
    with sqlite3.connect(path) as connection:
        connection.execute("DROP TABLE schema_meta")
        connection.commit()
    before = _dump(path)

    database = Database(f"sqlite:///{path}")
    try:
        with pytest.raises(SchemaStructureMismatchError) as raised:
            database.initialize()
        assert "findings" in str(raised.value)
    finally:
        database.dispose()

    assert _dump(path) == before
    assert _read_schema_version(path) is None


# ---------------------------------------------------------------------------
# concurrency
# ---------------------------------------------------------------------------
def test_concurrent_first_initialisation_creates_exactly_one_schema(
    tmp_path: Path,
) -> None:
    path = tmp_path / "concurrent.db"
    url = f"sqlite:///{path}"
    handles = [Database(url) for _ in range(8)]
    barrier = Barrier(len(handles))
    errors: list[BaseException] = []

    def _initialize(handle: Database) -> None:
        try:
            barrier.wait(timeout=10)
            handle.initialize()
        except BaseException as exc:  # pragma: no cover - failure evidence
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=len(handles)) as pool:
        list(pool.map(_initialize, handles))

    try:
        assert errors == []
        assert all(handle.is_initialized for handle in handles)
        assert {handle.stored_schema_version() for handle in handles} == {CURRENT_VERSION}
    finally:
        for handle in handles:
            handle.dispose()

    snapshot = _dump(path)
    assert set(TABLE_NAMES) <= set(snapshot["tables"])
    assert snapshot["counts"]["schema_meta"] == 1
    assert snapshot["integrity"] == "ok"
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM schema_meta").fetchone()[0] == 1
