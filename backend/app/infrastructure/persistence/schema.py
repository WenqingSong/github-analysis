"""Physical SQLite schema inspection and compatibility validation.

The ORM (``orm.py``) declares the schema the application *expects*; this module
asks SQLite what a database file *actually* contains and reports the difference.
``Base.metadata.create_all`` is deliberately not used as a compatibility check:
it silently does nothing for an existing table, which is exactly how the legacy
``findings`` primary key survived (BE-AUD-002).

Everything here is read-only except for the callers in ``database.py``; the
inspection uses the SQLite PRAGMAs (``table_info``, ``index_list``,
``index_info``, ``foreign_key_list``) so the result is the persisted structure,
not a restatement of the ORM classes.

Key invariant enforced explicitly (not only through the generic comparison):

    findings.primary key == {report_id, id}

A legacy database keyed by ``findings.id`` alone must be rejected at startup:
with a global primary key the second report of one commit cannot store the
deterministic finding ids produced by the scanners.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Final

from sqlalchemy import Connection
from sqlalchemy.dialects import sqlite as sqlite_dialect
from sqlalchemy.schema import ForeignKeyConstraint, UniqueConstraint

from app.infrastructure.persistence.orm import TABLE_NAMES, Base

#: Registry table holding the single schema version row.
SCHEMA_META_TABLE: Final[str] = "schema_meta"

#: Table whose primary key changed in BE-INT-001 and must now be composite.
FINDINGS_TABLE: Final[str] = "findings"

#: The only accepted primary-key columns for ``findings`` (order-insensitive:
#: SQLite treats a composite primary key as a column set for uniqueness, and the
#: DDL emitted by SQLAlchemy lists the columns in declaration order).
FINDINGS_PRIMARY_KEY_COLUMNS: Final[frozenset[str]] = frozenset({"id", "report_id"})

#: SQLite reports the index that implements a primary key with this origin.
_PK_INDEX_ORIGIN: Final[str] = "pk"
_UNIQUE_INDEX_ORIGIN: Final[str] = "u"
_CREATED_INDEX_ORIGIN: Final[str] = "c"


@dataclass(frozen=True, slots=True)
class ColumnState:
    """One column as reported by ``PRAGMA table_info``."""

    name: str
    type: str
    not_null: bool
    #: 1-based position inside the primary key, ``0`` when not part of it.
    primary_key_position: int


@dataclass(frozen=True, slots=True)
class ForeignKeyState:
    """One foreign key as reported by ``PRAGMA foreign_key_list``."""

    columns: tuple[str, ...]
    referred_table: str
    referred_columns: tuple[str, ...]
    on_delete: str


@dataclass(frozen=True, slots=True)
class TableState:
    """Physical structure of a single table."""

    name: str
    columns: tuple[ColumnState, ...]
    primary_key: tuple[str, ...]
    foreign_keys: tuple[ForeignKeyState, ...]
    unique_columns: tuple[tuple[str, ...], ...]
    indexes: tuple[tuple[str, tuple[str, ...], bool], ...]

    def column_names(self) -> tuple[str, ...]:
        return tuple(column.name for column in self.columns)


@dataclass(frozen=True, slots=True)
class SchemaInspection:
    """What the database file contains, next to what the ORM expects."""

    tables: dict[str, TableState] = field(default_factory=dict)
    expected: dict[str, TableState] = field(default_factory=dict)

    @property
    def is_empty(self) -> bool:
        """True when the file holds no user table at all (a brand new database)."""
        return not self.tables

    def has_table(self, name: str) -> bool:
        return name in self.tables


@dataclass(frozen=True, slots=True)
class SchemaDiff:
    """Differences between the persisted structure and the expected one."""

    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def is_compatible(self) -> bool:
        return not self.errors

    def describe(self) -> str:
        return "; ".join(self.errors)


# ---------------------------------------------------------------------------
# Expected structure (derived from the ORM, never trusted as evidence)
# ---------------------------------------------------------------------------
def _normalise_type(value: str | None) -> str:
    return "".join((value or "").upper().split())


def _normalise_action(value: str | None) -> str:
    return " ".join((value or "NO ACTION").upper().split())


def _compiled_type(column: object) -> str:
    dialect = sqlite_dialect.dialect()
    return _normalise_type(str(column.type.compile(dialect=dialect)))  # type: ignore[attr-defined]


def _expected_table(table) -> TableState:
    pk_position: dict[str, int] = {
        column.name: position for position, column in enumerate(table.primary_key.columns, start=1)
    }
    columns = tuple(
        ColumnState(
            name=column.name,
            type=_compiled_type(column),
            not_null=not bool(column.nullable),
            primary_key_position=pk_position.get(column.name, 0),
        )
        for column in table.columns
    )
    primary_key = tuple(
        column.name
        for column in sorted(table.columns, key=lambda item: pk_position.get(item.name, 0))
        if pk_position.get(column.name, 0) > 0
    )

    foreign_keys: list[ForeignKeyState] = []
    unique_columns: list[tuple[str, ...]] = []
    for constraint in table.constraints:
        if isinstance(constraint, ForeignKeyConstraint):
            elements = list(constraint.elements)
            foreign_keys.append(
                ForeignKeyState(
                    columns=tuple(element.parent.name for element in elements),
                    referred_table=elements[0].column.table.name,
                    referred_columns=tuple(element.column.name for element in elements),
                    on_delete=_normalise_action(constraint.ondelete),
                )
            )
        elif isinstance(constraint, UniqueConstraint):
            unique_columns.append(tuple(column.name for column in constraint.columns))

    indexes = tuple(
        (str(index.name), tuple(column.name for column in index.columns), bool(index.unique))
        for index in sorted(table.indexes, key=lambda item: str(item.name))
    )

    return TableState(
        name=table.name,
        columns=columns,
        primary_key=primary_key,
        foreign_keys=tuple(foreign_keys),
        unique_columns=tuple(unique_columns),
        indexes=indexes,
    )


def expected_schema() -> dict[str, TableState]:
    """The structure the current application version requires."""
    return {name: _expected_table(Base.metadata.tables[name]) for name in TABLE_NAMES}


# ---------------------------------------------------------------------------
# Actual structure (PRAGMA)
# ---------------------------------------------------------------------------
def _user_tables(connection: Connection) -> tuple[str, ...]:
    rows = connection.exec_driver_sql(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
        "ORDER BY name"
    ).fetchall()
    return tuple(str(row[0]) for row in rows)


def _quote(identifier: str) -> str:
    """Quote an SQLite identifier; names come from ``TABLE_NAMES``, never from input."""
    return '"' + identifier.replace('"', '""') + '"'


def _inspect_table(connection: Connection, name: str) -> TableState:
    quoted = _quote(name)
    info = connection.exec_driver_sql(f"PRAGMA table_info({quoted})").fetchall()
    columns = tuple(
        ColumnState(
            name=str(row[1]),
            type=_normalise_type(row[2]),
            not_null=bool(row[3]),
            primary_key_position=int(row[5] or 0),
        )
        for row in info
    )
    primary_key = tuple(
        column.name
        for column in sorted(columns, key=lambda item: item.primary_key_position)
        if column.primary_key_position > 0
    )

    foreign_key_rows = connection.exec_driver_sql(f"PRAGMA foreign_key_list({quoted})").fetchall()
    grouped: dict[int, list[tuple[int, str, str, str, str]]] = {}
    for row in foreign_key_rows:
        grouped.setdefault(int(row[0]), []).append(
            (int(row[1]), str(row[2]), str(row[3]), str(row[4]), _normalise_action(row[6]))
        )
    foreign_keys = tuple(
        ForeignKeyState(
            columns=tuple(item[2] for item in sorted(items)),
            referred_table=sorted(items)[0][1],
            referred_columns=tuple(item[3] for item in sorted(items)),
            on_delete=sorted(items)[0][4],
        )
        for _, items in sorted(grouped.items())
    )

    unique_columns: list[tuple[str, ...]] = []
    indexes: list[tuple[str, tuple[str, ...], bool]] = []
    for row in connection.exec_driver_sql(f"PRAGMA index_list({quoted})").fetchall():
        index_name = str(row[1])
        is_unique = bool(row[2])
        origin = str(row[3])
        if origin == _PK_INDEX_ORIGIN:
            continue
        index_columns = tuple(
            str(item[2])
            for item in connection.exec_driver_sql(
                f"PRAGMA index_info({_quote(index_name)})"
            ).fetchall()
        )
        if origin == _UNIQUE_INDEX_ORIGIN:
            unique_columns.append(index_columns)
        elif origin == _CREATED_INDEX_ORIGIN:
            indexes.append((index_name, index_columns, is_unique))

    return TableState(
        name=name,
        columns=columns,
        primary_key=primary_key,
        foreign_keys=foreign_keys,
        unique_columns=tuple(unique_columns),
        indexes=tuple(sorted(indexes)),
    )


def inspect_database(connection: Connection) -> SchemaInspection:
    """Read the persisted structure of every user table (read-only)."""
    return SchemaInspection(
        tables={name: _inspect_table(connection, name) for name in _user_tables(connection)},
        expected=expected_schema(),
    )


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------
def format_columns(columns: Iterable[str]) -> str:
    """Render a column list for operator-facing messages."""
    items = tuple(columns)
    return "(" + ", ".join(items) + ")" if items else "(none)"


def _primary_key_error(table_name: str, actual: TableState, expected: TableState) -> str | None:
    if table_name == FINDINGS_TABLE:
        if (
            len(actual.primary_key) == len(FINDINGS_PRIMARY_KEY_COLUMNS)
            and set(actual.primary_key) == FINDINGS_PRIMARY_KEY_COLUMNS
        ):
            return None
        return (
            f"table '{FINDINGS_TABLE}': primary key is {format_columns(actual.primary_key)}, "
            f"expected the composite key {format_columns(('report_id', 'id'))} so that one "
            "finding id may belong to several reports (legacy global primary key detected)"
        )
    if actual.primary_key == expected.primary_key:
        return None
    return (
        f"table '{table_name}': primary key is {format_columns(actual.primary_key)}, "
        f"expected {format_columns(expected.primary_key)}"
    )


def compare_schema(
    inspection: SchemaInspection,
    *,
    ignored_tables: Iterable[str] = (),
) -> SchemaDiff:
    """Compare persisted structure with the expected one (fail-closed on errors)."""
    ignored = frozenset(ignored_tables)
    errors: list[str] = []
    warnings: list[str] = []

    for name in TABLE_NAMES:
        if name in ignored:
            continue
        expected = inspection.expected[name]
        actual = inspection.tables.get(name)
        if actual is None:
            errors.append(f"missing table '{name}'")
            continue

        actual_columns = {column.name: column for column in actual.columns}
        expected_names = tuple(column.name for column in expected.columns)
        for column in expected.columns:
            persisted = actual_columns.get(column.name)
            if persisted is None:
                errors.append(f"table '{name}': missing column '{column.name}'")
                continue
            if persisted.type != column.type:
                errors.append(
                    f"table '{name}': column '{column.name}' has type '{persisted.type}', "
                    f"expected '{column.type}'"
                )
            # SQLite normalises NOT NULL for primary-key columns; compare it for
            # the remaining columns only.
            if column.primary_key_position == 0 and persisted.not_null != column.not_null:
                errors.append(
                    f"table '{name}': column '{column.name}' nullability is "
                    f"{'NOT NULL' if persisted.not_null else 'NULL'}, expected "
                    f"{'NOT NULL' if column.not_null else 'NULL'}"
                )
        for extra in actual.column_names():
            if extra not in expected_names:
                warnings.append(f"table '{name}': column '{extra}' is not used by this version")

        primary_key_error = _primary_key_error(name, actual, expected)
        if primary_key_error is not None:
            errors.append(primary_key_error)

        actual_foreign_keys = {
            (item.columns, item.referred_table, item.referred_columns, item.on_delete)
            for item in actual.foreign_keys
        }
        expected_foreign_keys = {
            (item.columns, item.referred_table, item.referred_columns, item.on_delete)
            for item in expected.foreign_keys
        }
        for item in sorted(expected_foreign_keys - actual_foreign_keys):
            errors.append(
                f"table '{name}': missing foreign key {format_columns(item[0])} -> "
                f"{item[1]}{format_columns(item[2])} ON DELETE {item[3]}"
            )
        for item in sorted(actual_foreign_keys - expected_foreign_keys):
            errors.append(
                f"table '{name}': unexpected foreign key {format_columns(item[0])} -> "
                f"{item[1]}{format_columns(item[2])} ON DELETE {item[3]}"
            )

        actual_unique = {tuple(item) for item in actual.unique_columns}
        expected_unique = {tuple(item) for item in expected.unique_columns}
        for item in sorted(expected_unique - actual_unique):
            errors.append(f"table '{name}': missing unique constraint {format_columns(item)}")
        for item in sorted(actual_unique - expected_unique):
            errors.append(f"table '{name}': unexpected unique constraint {format_columns(item)}")

        actual_indexes = {item[0]: item[1:] for item in actual.indexes}
        for index_name, index_columns, index_unique in expected.indexes:
            persisted_index = actual_indexes.get(index_name)
            if persisted_index is None:
                errors.append(
                    f"table '{name}': missing index '{index_name}' on "
                    f"{format_columns(index_columns)}"
                )
            elif persisted_index != (index_columns, index_unique):
                errors.append(
                    f"table '{name}': index '{index_name}' is on "
                    f"{format_columns(persisted_index[0])}, expected "
                    f"{format_columns(index_columns)}"
                )
        for index_name in sorted(set(actual_indexes) - {item[0] for item in expected.indexes}):
            warnings.append(f"table '{name}': index '{index_name}' is not used by this version")

    for extra_table in sorted(set(inspection.tables) - set(TABLE_NAMES)):
        warnings.append(f"table '{extra_table}' is not used by this version")

    return SchemaDiff(errors=tuple(errors), warnings=tuple(warnings))


def version_key(value: str) -> tuple[int, ...] | None:
    """Parse a dotted numeric version; ``None`` when it is not comparable."""
    parts: list[int] = []
    for item in value.strip().split("."):
        if not item.isdigit():
            return None
        parts.append(int(item))
    return tuple(parts) if parts else None


def describe_schema(inspection: SchemaInspection) -> str:
    """Compact, log-safe summary used by startup diagnostics."""
    return ", ".join(
        f"{name}(pk={format_columns(state.primary_key)})"
        for name, state in sorted(inspection.tables.items())
    )


__all__ = [
    "FINDINGS_PRIMARY_KEY_COLUMNS",
    "FINDINGS_TABLE",
    "SCHEMA_META_TABLE",
    "ColumnState",
    "ForeignKeyState",
    "SchemaDiff",
    "SchemaInspection",
    "TableState",
    "compare_schema",
    "describe_schema",
    "expected_schema",
    "format_columns",
    "inspect_database",
    "version_key",
]
