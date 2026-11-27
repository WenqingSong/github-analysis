"""Repository identity and uniqueness (check 3)."""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.domain.enums import RepositoryProviderName
from app.domain.models.repository import RepositoryMetadata
from app.infrastructure.persistence import Database, SqlRepositoryStore
from app.infrastructure.persistence.orm import RepositoryRow
from tests.factories.builders import FIXED_TIME, make_metadata

pytestmark = pytest.mark.integration


def _metadata(**overrides: object) -> RepositoryMetadata:
    payload = make_metadata().model_dump(mode="python")
    payload.update(overrides)
    return RepositoryMetadata.model_validate(payload)


def test_upsert_creates_and_reads_back(repository_store: SqlRepositoryStore) -> None:
    created = repository_store.upsert(make_metadata())
    assert repository_store.get(created.id) == created
    assert repository_store.get(uuid.uuid4()) is None


def test_get_by_provider_id_uses_external_identity(
    repository_store: SqlRepositoryStore,
) -> None:
    created = repository_store.upsert(make_metadata())
    found = repository_store.get_by_provider_id(
        RepositoryProviderName.GITHUB, created.provider_repository_id
    )
    assert found == created
    assert repository_store.get_by_provider_id(RepositoryProviderName.GITHUB, 999999) is None


def test_upsert_is_unique_per_provider_repository_id(
    repository_store: SqlRepositoryStore,
    database: Database,
) -> None:
    first = repository_store.upsert(make_metadata())
    second = repository_store.upsert(make_metadata())

    assert first.id == second.id
    with database.session() as session:
        total = session.scalar(select(func.count()).select_from(RepositoryRow))
    assert total == 1
    assert first.created_at == second.created_at


def test_upsert_updates_rename_without_creating_a_row(
    repository_store: SqlRepositoryStore,
) -> None:
    first = repository_store.upsert(make_metadata())
    renamed = repository_store.upsert(
        _metadata(
            owner="Acme-Renamed",
            name="Demo-Service",
            full_name="acme-renamed/demo-service",
            default_branch="trunk",
            fetched_at=FIXED_TIME + timedelta(hours=1),
        )
    )

    assert renamed.id == first.id
    assert renamed.owner == "acme-renamed"  # normalised to lowercase
    assert renamed.full_name == "acme-renamed/demo-service"
    assert renamed.default_branch == "trunk"
    assert renamed.updated_at == FIXED_TIME + timedelta(hours=1)
    assert renamed.created_at == first.created_at


def test_distinct_external_ids_are_distinct_repositories(
    repository_store: SqlRepositoryStore,
) -> None:
    first = repository_store.upsert(make_metadata())
    second = repository_store.upsert(_metadata(provider_repository_id=777777, name="other"))
    assert first.id != second.id
    assert repository_store.get(second.id) == second


def test_upsert_never_moves_updated_at_before_created_at(
    repository_store: SqlRepositoryStore,
) -> None:
    first = repository_store.upsert(make_metadata())
    skewed = repository_store.upsert(_metadata(fetched_at=FIXED_TIME - timedelta(days=1)))
    assert skewed.updated_at >= skewed.created_at
    assert skewed.updated_at == first.created_at


def test_mark_scanned_records_the_timestamp(
    repository_store: SqlRepositoryStore,
) -> None:
    created = repository_store.upsert(make_metadata())
    assert created.last_scanned_at is None

    marked = repository_store.mark_scanned(created.id)
    assert marked is not None
    assert marked.last_scanned_at is not None
    assert marked.last_scanned_at >= marked.created_at
    assert repository_store.get(created.id) == marked

    again = repository_store.mark_scanned(created.id)
    assert again is not None
    assert again.last_scanned_at is not None
    assert again.last_scanned_at >= marked.last_scanned_at
    assert repository_store.mark_scanned(uuid.uuid4()) is None


def test_store_satisfies_protocol(repository_store: SqlRepositoryStore) -> None:
    from app.domain.ports.persistence import RepositoryStore

    assert isinstance(repository_store, RepositoryStore)
