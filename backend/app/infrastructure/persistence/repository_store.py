"""``RepositoryStore`` over SQLite.

``(provider, provider_repository_id)`` is the stable external identity: owner /
name casing, URL spelling and renames never create a second row. The internal
UUID is allocated once and preserved across upserts.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select

from app.domain.enums import RepositoryProviderName
from app.domain.models.repository import Repository, RepositoryMetadata
from app.infrastructure.persistence.database import Database
from app.infrastructure.persistence.errors import translate_sqlalchemy_errors
from app.infrastructure.persistence.mappers import repository_from_row
from app.infrastructure.persistence.orm import RepositoryRow


class SqlRepositoryStore:
    """Synchronous repository aggregate store (one transaction per call)."""

    def __init__(self, database: Database) -> None:
        self._db = database

    def upsert(self, metadata: RepositoryMetadata) -> Repository:
        with translate_sqlalchemy_errors("repository.upsert"), self._db.write_session() as session:
            row = session.scalars(
                select(RepositoryRow).where(
                    RepositoryRow.provider == metadata.provider.value,
                    RepositoryRow.provider_repository_id == metadata.provider_repository_id,
                )
            ).first()
            if row is None:
                created = Repository(
                    id=uuid4(),
                    provider=metadata.provider,
                    provider_repository_id=metadata.provider_repository_id,
                    owner=metadata.owner,
                    name=metadata.name,
                    full_name=metadata.full_name,
                    default_branch=metadata.default_branch,
                    created_at=metadata.fetched_at,
                    updated_at=metadata.fetched_at,
                )
                session.add(
                    RepositoryRow(
                        id=str(created.id),
                        provider=created.provider.value,
                        provider_repository_id=created.provider_repository_id,
                        owner=created.owner,
                        name=created.name,
                        full_name=created.full_name,
                        default_branch=created.default_branch,
                        created_at=created.created_at,
                        updated_at=created.updated_at,
                        last_scanned_at=None,
                    )
                )
                session.flush()
                return created

            existing = repository_from_row(row)
            updated = Repository(
                id=existing.id,
                provider=metadata.provider,
                provider_repository_id=existing.provider_repository_id,
                owner=metadata.owner,
                name=metadata.name,
                full_name=metadata.full_name,
                default_branch=metadata.default_branch,
                created_at=existing.created_at,
                # fetched_at is the observation time; never move updated_at
                # before the creation time even with skewed clocks.
                updated_at=max(metadata.fetched_at, existing.created_at),
                last_scanned_at=existing.last_scanned_at,
            )
            row.owner = updated.owner
            row.name = updated.name
            row.full_name = updated.full_name
            row.default_branch = updated.default_branch
            row.updated_at = updated.updated_at
            session.flush()
            return updated

    def mark_scanned(self, repository_id: UUID) -> Repository | None:
        """Record ``last_scanned_at`` after a successful scan (orchestration helper).

        Not part of the frozen port: scan completion is orchestration state, so
        BE-07 calls this concrete helper only when it actually finished a scan.
        """
        with (
            translate_sqlalchemy_errors("repository.mark_scanned"),
            self._db.write_session() as session,
        ):
            row = session.get(RepositoryRow, str(repository_id))
            if row is None:
                return None
            existing = repository_from_row(row)
            previous = existing.last_scanned_at or existing.created_at
            # Monotonic even with a skewed wall clock.
            row.last_scanned_at = max(datetime.now(tz=timezone.utc), existing.created_at, previous)
            session.flush()
            return repository_from_row(row)

    def get(self, repository_id: UUID) -> Repository | None:
        with translate_sqlalchemy_errors("repository.get"), self._db.session() as session:
            row = session.get(RepositoryRow, str(repository_id))
            return repository_from_row(row) if row is not None else None

    def get_by_provider_id(
        self,
        provider: RepositoryProviderName,
        provider_repository_id: int,
    ) -> Repository | None:
        with (
            translate_sqlalchemy_errors("repository.get_by_provider_id"),
            self._db.session() as session,
        ):
            row = session.scalars(
                select(RepositoryRow).where(
                    RepositoryRow.provider == provider.value,
                    RepositoryRow.provider_repository_id == provider_repository_id,
                )
            ).first()
            return repository_from_row(row) if row is not None else None


__all__ = ["SqlRepositoryStore"]
