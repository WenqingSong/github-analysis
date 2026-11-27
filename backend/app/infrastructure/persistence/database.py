"""SQLite engine lifecycle, session scope and schema initialisation.

Design (see CONTRACTS.md §8.3 and the BE-06 brief):

* one short transaction per store call; sessions are created per call and never
  shared across threads;
* writes are serialised by a process-wide ``threading.RLock`` per database file
  (shared by every ``Database`` instance pointing at the same path) plus
  ``PRAGMA busy_timeout`` for cross-process contention — never an
  ``asyncio.Lock`` inside synchronous code;
* SQLite ``WAL``, ``synchronous=NORMAL``, ``busy_timeout`` and
  ``foreign_keys=ON`` are applied on every new DBAPI connection;
* there is no migration framework. An existing file is *inspected* (SQLite
  PRAGMAs, see ``schema.py``) before anything is created: the recorded version
  and the physical structure must both match this build (or an explicitly
  recognised previous version whose structure is already identical, in which
  case only the metadata row is rewritten). Anything else aborts before any
  write — the file is never deleted, rebuilt or auto-migrated.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

from sqlalchemy import create_engine, event, select, text
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.core.versions import COMPATIBLE_SCHEMA_VERSIONS, ENGINE_VERSION, SCHEMA_VERSION
from app.infrastructure.persistence.errors import (
    SchemaStructureMismatchError,
    SchemaVersionMismatchError,
    log_persistence_error,
)
from app.infrastructure.persistence.orm import Base, SchemaMetaRow
from app.infrastructure.persistence.schema import (
    SCHEMA_META_TABLE,
    SchemaDiff,
    SchemaInspection,
    compare_schema,
    describe_schema,
    inspect_database,
    version_key,
)

logger = logging.getLogger("repolens.persistence")

_SQLITE_PREFIX: Final[str] = "sqlite:///"
_MEMORY_URLS: Final[frozenset[str]] = frozenset({"sqlite://", "sqlite:///:memory:"})
_SCHEMA_META_ID: Final[int] = 1
_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()


def _utc_now() -> datetime:
    return datetime.now(tz=timezone.utc)


def _lock_key(database_url: str) -> str:
    """Stable lock identity: absolute file path, or the memory URL itself."""
    try:
        url = make_url(database_url)
    except Exception:  # pragma: no cover - defensive; URLs are validated earlier
        return database_url
    database = url.database
    if not database or database in {":memory:", ""}:
        return database_url
    path = Path(database).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    return str(path.resolve(strict=False))


def write_lock_for(database_url: str) -> threading.RLock:
    """Return the shared write lock for a database identity.

    Every ``Database`` object pointing at the same file serialises writes, so a
    wiring mistake (two containers of stores over one file) cannot turn into
    ``database is locked`` errors inside one process.
    """
    key = _lock_key(database_url)
    with _LOCKS_GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCKS[key] = lock
        return lock


def _apply_sqlite_pragmas(dbapi_connection, _record, *, busy_timeout_ms: int) -> None:
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


class Database:
    """SQLite database handle shared by all stores.

    The object is thread-safe: each call gets its own ``Session`` and write
    transactions are serialised. It must not be pickled or forked mid-transaction.
    """

    def __init__(
        self,
        database_url: str,
        *,
        busy_timeout_ms: int = 5000,
        echo: bool = False,
    ) -> None:
        if not database_url.startswith(_SQLITE_PREFIX):
            raise ValueError("only sqlite:/// URLs are supported by this build")
        if busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be >= 0")
        self._url = database_url
        self._busy_timeout_ms = busy_timeout_ms
        self._echo = echo
        self._init_lock = threading.RLock()
        self._write_lock = write_lock_for(database_url)
        self._initialized = False
        self._engine = self._build_engine()
        self._session_factory = sessionmaker(
            bind=self._engine,
            class_=Session,
            autoflush=False,
            expire_on_commit=False,
            future=True,
        )

    # -- construction ------------------------------------------------------
    @classmethod
    def from_settings(cls, settings: Settings) -> Database:
        return cls(settings.database_url)

    def _build_engine(self) -> Engine:
        connect_args = {
            "check_same_thread": False,
            "timeout": self._busy_timeout_ms / 1000,
        }
        if self._url in _MEMORY_URLS:
            engine = create_engine(
                self._url,
                future=True,
                echo=self._echo,
                connect_args=connect_args,
                poolclass=StaticPool,
            )
        else:
            engine = create_engine(
                self._url,
                future=True,
                echo=self._echo,
                connect_args=connect_args,
                pool_size=5,
                max_overflow=10,
                pool_pre_ping=True,
            )
        event.listen(
            engine,
            "connect",
            lambda connection, record: _apply_sqlite_pragmas(
                connection, record, busy_timeout_ms=self._busy_timeout_ms
            ),
        )
        return engine

    # -- properties --------------------------------------------------------
    @property
    def url(self) -> str:
        return self._url

    @property
    def engine(self) -> Engine:
        return self._engine

    @property
    def is_initialized(self) -> bool:
        return self._initialized

    # -- schema ------------------------------------------------------------
    def initialize(self) -> None:
        """Validate or create the schema, then mark this handle ready.

        Order for an existing file (never changed by this method when the file
        is incompatible):

        1. identify the database state (empty file vs. existing tables);
        2. read the recorded ``schema_meta.schema_version``;
        3. inspect the *physical* structure with SQLite PRAGMAs;
        4. decide compatibility (current / verified previous / rejected);
        5. for a verified previous version only, rewrite the metadata row;
        6. mark the handle initialised.

        ``create_all`` is only reached for a file with no user table at all, so
        an existing database can never be silently reshaped.
        """
        with self._init_lock:
            if self._initialized:
                return
            self._ensure_parent_directory()
            # DDL and metadata writes are writes: serialise them with every
            # other writer of this file so two handles opened at the same time
            # cannot race on CREATE TABLE or on the single schema_meta row.
            with self._write_lock:
                self._open_or_validate_schema()
            self._initialized = True

    def _open_or_validate_schema(self) -> None:
        with self._engine.begin() as connection:
            inspection = inspect_database(connection)
            if inspection.is_empty:
                Base.metadata.create_all(connection)
                self._insert_schema_meta(connection, timestamp=_utc_now())
                logger.info(
                    "database schema created",
                    extra={
                        "context": {
                            "schema_version": SCHEMA_VERSION,
                            "engine_version": ENGINE_VERSION,
                        }
                    },
                )
                return

            meta_present = inspection.has_table(SCHEMA_META_TABLE)
            stored_version = self._read_schema_version(connection, inspection)
            diff = compare_schema(
                inspection,
                ignored_tables=() if meta_present else (SCHEMA_META_TABLE,),
            )
            logger.info(
                "database schema inspected",
                extra={
                    "context": {
                        "database_schema": stored_version,
                        "application_schema": SCHEMA_VERSION,
                        "structure": describe_schema(inspection),
                    }
                },
            )

            if stored_version is None:
                self._register_missing_metadata(connection, inspection, diff, meta_present)
                return
            if stored_version == SCHEMA_VERSION:
                self._require_compatible_structure(stored_version, diff)
                self._touch_schema_meta(connection)
                return
            if stored_version in COMPATIBLE_SCHEMA_VERSIONS:
                self._require_compatible_structure(stored_version, diff)
                self._upgrade_schema_meta(connection, from_version=stored_version)
                return
            self._reject_version(stored_version)

    def _read_schema_version(
        self, connection: Connection, inspection: SchemaInspection
    ) -> str | None:
        table = inspection.tables.get(SCHEMA_META_TABLE)
        if table is None or "schema_version" not in table.column_names():
            return None
        row = connection.execute(
            text("SELECT schema_version FROM schema_meta WHERE id = :id"),
            {"id": _SCHEMA_META_ID},
        ).first()
        return None if row is None else str(row[0])

    def _register_missing_metadata(
        self,
        connection: Connection,
        inspection: SchemaInspection,
        diff: SchemaDiff,
        meta_present: bool,
    ) -> None:
        """Accept a database without version metadata only if it is identical."""
        if diff.errors:
            raise SchemaStructureMismatchError(
                "database has no usable schema version metadata and its structure does not "
                f"match application schema {SCHEMA_VERSION}: "
                + "; ".join(diff.errors)
                + ". The file was not modified; recreate it deliberately after backing it up."
            )
        if not meta_present:
            # Non-destructive: the only object created is the registry table.
            Base.metadata.create_all(connection, tables=[SchemaMetaRow.__table__])
        self._insert_schema_meta(connection, timestamp=_utc_now())
        logger.warning(
            "schema version metadata was missing; registered current version after "
            "full structure verification",
            extra={
                "context": {
                    "schema_version": SCHEMA_VERSION,
                    "structure": describe_schema(inspection),
                }
            },
        )

    def _require_compatible_structure(self, stored_version: str, diff: SchemaDiff) -> None:
        if diff.errors:
            raise SchemaStructureMismatchError(
                f"database is stamped schema version {stored_version}, but its physical "
                f"structure does not match application schema {SCHEMA_VERSION}: "
                + "; ".join(diff.errors)
                + ". The file was not modified; back it up and recreate it deliberately "
                "(no automatic migration is performed)."
            )
        for warning in diff.warnings:
            logger.warning(
                "schema drift tolerated",
                extra={"context": {"detail": warning}},
            )

    def _reject_version(self, stored_version: str) -> None:
        stored_key = version_key(stored_version)
        current_key = version_key(SCHEMA_VERSION) or ()
        if stored_key is not None and stored_key > current_key:
            raise SchemaVersionMismatchError(
                f"database schema {stored_version} is newer than application schema "
                f"{SCHEMA_VERSION}; start the build that created this database. "
                "The file was not modified."
            )
        raise SchemaVersionMismatchError(
            f"database schema {stored_version} is not supported by application schema "
            f"{SCHEMA_VERSION} (recognised previous versions: "
            f"{', '.join(COMPATIBLE_SCHEMA_VERSIONS)}); the file was not modified."
        )

    def _insert_schema_meta(self, connection: Connection, *, timestamp: datetime) -> None:
        table = SchemaMetaRow.__table__
        existing = connection.execute(
            select(table.c.id).where(table.c.id == _SCHEMA_META_ID)
        ).first()
        if existing is not None:
            return
        connection.execute(
            table.insert().values(
                id=_SCHEMA_META_ID,
                schema_version=SCHEMA_VERSION,
                engine_version=ENGINE_VERSION,
                initialized_at=timestamp,
                updated_at=timestamp,
            )
        )

    def _touch_schema_meta(self, connection: Connection) -> None:
        table = SchemaMetaRow.__table__
        connection.execute(
            table.update()
            .where(table.c.id == _SCHEMA_META_ID)
            .values(engine_version=ENGINE_VERSION, updated_at=_utc_now())
        )

    def _upgrade_schema_meta(self, connection: Connection, *, from_version: str) -> None:
        """Atomically rewrite the version row of a structurally identical file.

        Only reachable after the full PRAGMA comparison passed, and guarded by
        the previously read value so a concurrent writer cannot be overwritten.
        No DDL is executed.
        """
        table = SchemaMetaRow.__table__
        result = connection.execute(
            table.update()
            .where(table.c.id == _SCHEMA_META_ID, table.c.schema_version == from_version)
            .values(
                schema_version=SCHEMA_VERSION,
                engine_version=ENGINE_VERSION,
                updated_at=_utc_now(),
            )
        )
        if result.rowcount != 1:
            raise SchemaVersionMismatchError(
                f"database schema metadata changed while validating {from_version} -> "
                f"{SCHEMA_VERSION}; restart the application. The file was not modified."
            )
        logger.warning(
            "database schema metadata upgraded after full structure verification",
            extra={"context": {"from_version": from_version, "to_version": SCHEMA_VERSION}},
        )

    def stored_schema_version(self) -> str | None:
        """Read ``schema_meta.schema_version`` without creating anything."""
        try:
            with self._engine.connect() as connection:
                return connection.execute(
                    text("SELECT schema_version FROM schema_meta WHERE id = :id"),
                    {"id": _SCHEMA_META_ID},
                ).scalar_one_or_none()
        except OperationalError:
            return None

    def _ensure_parent_directory(self) -> None:
        if self._url in _MEMORY_URLS:
            return
        database = make_url(self._url).database
        if not database or database == ":memory:":
            return
        directory = Path(database).expanduser()
        if not directory.is_absolute():
            directory = Path.cwd() / directory
        directory.parent.mkdir(parents=True, exist_ok=True)

    def _ensure_ready(self) -> None:
        if not self._initialized:
            self.initialize()

    # -- sessions ----------------------------------------------------------
    @contextmanager
    def _transaction(self) -> Iterator[Session]:
        """One short write transaction, serialised process-wide."""
        with self._write_lock:
            session = self._session_factory()
            try:
                yield session
                session.commit()
            except BaseException:
                session.rollback()
                raise
            finally:
                session.close()

    @contextmanager
    def write_session(self) -> Iterator[Session]:
        """Session for a single atomic write; commits on success, rolls back on error."""
        self._ensure_ready()
        with self._transaction() as session:
            yield session

    @contextmanager
    def session(self) -> Iterator[Session]:
        """Read-only session: never shared, always closed, transaction ended.

        Callers must not write through this session; use :meth:`write_session`.
        """
        self._ensure_ready()
        session = self._session_factory()
        try:
            yield session
        finally:
            session.rollback()
            session.close()

    # -- operations --------------------------------------------------------
    def healthcheck(self) -> bool:
        """Cheap liveness probe used by the health endpoint / wiring tests."""
        try:
            with self._engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            return True
        except Exception as exc:  # pragma: no cover - exercised via failure injection
            log_persistence_error("database.healthcheck", exc)
            return False

    def dispose(self) -> None:
        """Close pooled connections. Does not delete data."""
        self._engine.dispose()


def create_database(settings: Settings | str) -> Database:
    """Build a ``Database`` from settings or a raw ``sqlite:///`` URL."""
    url = settings.database_url if isinstance(settings, Settings) else settings
    return Database(url)


def initialize_database(settings: Settings | str) -> Database:
    """Build and initialise in one call (used by BE-09 startup wiring)."""
    database = create_database(settings)
    database.initialize()
    return database


__all__ = [
    "Database",
    "create_database",
    "initialize_database",
    "write_lock_for",
]
