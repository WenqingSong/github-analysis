"""AI advice persistence: mock/real isolation and failure containment (check 13)."""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest

from app.domain.enums import AIMode, AIStatus
from app.domain.models.report import Report
from app.infrastructure.persistence import (
    PersistenceIntegrityError,
    SqlAIAdviceStore,
    SqlReportStore,
    SuccessfulAdviceOverwriteError,
)
from tests.factories.builders import FIXED_TIME
from tests.integration.persistence.helpers import advice_for

pytestmark = pytest.mark.integration


def test_save_and_get_latest(advice_store: SqlAIAdviceStore, stored_report: Report) -> None:
    advice = advice_for(stored_report.id, mode=AIMode.mock)
    assert advice_store.save(advice) == advice

    assert advice_store.get_latest(stored_report.id) == advice
    assert advice_store.get_latest(uuid.uuid4()) is None


def test_mock_and_real_advice_are_isolated(
    advice_store: SqlAIAdviceStore, stored_report: Report
) -> None:
    mock_advice = advice_for(stored_report.id, mode=AIMode.mock)
    real_advice = advice_for(stored_report.id, mode=AIMode.real)
    advice_store.save(mock_advice)
    advice_store.save(real_advice)

    latest_mock = advice_store.get_latest(stored_report.id, mode=AIMode.mock)
    latest_real = advice_store.get_latest(stored_report.id, mode=AIMode.real)
    assert latest_mock is not None and latest_mock.id == mock_advice.id
    assert latest_real is not None and latest_real.id == real_advice.id
    assert latest_mock.simulated is True
    assert latest_real.simulated is False

    page = advice_store.list_by_report(stored_report.id)
    assert page.total == 2
    assert {item.provider_mode for item in page.items} == {AIMode.mock, AIMode.real}


def test_prompt_versions_are_distinct_rows(
    advice_store: SqlAIAdviceStore, stored_report: Report
) -> None:
    first = advice_for(
        stored_report.id,
        mode=AIMode.mock,
        prompt_version="1.0.0",
        created_at=FIXED_TIME,
    )
    second = advice_for(
        stored_report.id,
        mode=AIMode.mock,
        prompt_version="2.0.0",
        created_at=FIXED_TIME + timedelta(minutes=5),
    )
    advice_store.save(first)
    advice_store.save(second)

    page = advice_store.list_by_report(stored_report.id)
    assert page.total == 2
    assert [item.prompt_version for item in page.items] == ["2.0.0", "1.0.0"]
    assert advice_store.get_latest(stored_report.id, mode=AIMode.mock) == second


def test_failed_advice_cannot_replace_completed(
    advice_store: SqlAIAdviceStore, stored_report: Report
) -> None:
    completed = advice_for(stored_report.id, mode=AIMode.mock)
    advice_store.save(completed)

    failure = advice_for(stored_report.id, mode=AIMode.mock, status=AIStatus.FAILED)
    with pytest.raises(SuccessfulAdviceOverwriteError):
        advice_store.save(failure)

    assert advice_store.get_latest(stored_report.id, mode=AIMode.mock) == completed
    assert advice_store.list_by_report(stored_report.id).total == 1


def test_completed_advice_may_replace_failed(
    advice_store: SqlAIAdviceStore, stored_report: Report
) -> None:
    failure = advice_for(stored_report.id, mode=AIMode.mock, status=AIStatus.FAILED)
    advice_store.save(failure)
    latest_failure = advice_store.get_latest(stored_report.id, mode=AIMode.mock)
    assert latest_failure is not None
    assert latest_failure.status is AIStatus.FAILED

    completed = advice_for(stored_report.id, mode=AIMode.mock)
    advice_store.save(completed)

    latest = advice_store.get_latest(stored_report.id, mode=AIMode.mock)
    assert latest is not None
    assert latest.status is AIStatus.COMPLETED
    assert advice_store.list_by_report(stored_report.id).total == 1


def test_advice_never_mutates_the_report(
    advice_store: SqlAIAdviceStore,
    report_store: SqlReportStore,
    stored_report: Report,
) -> None:
    before = report_store.get(stored_report.id)
    assert before is not None

    advice_store.save(advice_for(stored_report.id, mode=AIMode.mock))
    advice_store.save(advice_for(stored_report.id, mode=AIMode.real))

    after = report_store.get(stored_report.id)
    assert after == before
    assert after is not None
    assert after.ai_status is before.ai_status


def test_advice_requires_an_existing_report(advice_store: SqlAIAdviceStore) -> None:
    advice = advice_for(uuid.uuid4(), mode=AIMode.mock)
    with pytest.raises(PersistenceIntegrityError):
        advice_store.save(advice)


def test_list_by_report_paginates(advice_store: SqlAIAdviceStore, stored_report: Report) -> None:
    for index in range(3):
        advice_store.save(
            advice_for(
                stored_report.id,
                mode=AIMode.mock,
                prompt_version=f"1.0.{index}",
                created_at=FIXED_TIME + timedelta(minutes=index),
            )
        )

    first = advice_store.list_by_report(stored_report.id, page=1, page_size=2)
    second = advice_store.list_by_report(stored_report.id, page=2, page_size=2)
    assert first.total == 3
    assert first.total_pages == 2
    assert [item.prompt_version for item in first.items] == ["1.0.2", "1.0.1"]
    assert [item.prompt_version for item in second.items] == ["1.0.0"]

    empty = advice_store.list_by_report(uuid.uuid4())
    assert empty.total == 0
    assert empty.items == ()


def test_find_reusable_requires_the_full_ai_cache_key(
    advice_store: SqlAIAdviceStore, stored_report: Report
) -> None:
    advice = advice_for(stored_report.id, mode=AIMode.mock)
    advice_store.save(advice)
    context_hash = advice_store.context_hash(stored_report.id)
    assert context_hash is not None
    assert len(context_hash) == 64

    assert (
        advice_store.find_reusable(
            stored_report.id,
            mode=AIMode.mock,
            prompt_version=advice.prompt_version,
            sanitized_context_hash=context_hash,
            model=advice.model,
        )
        == advice
    )

    # Any single component mismatch must miss (no report_id-only caching).
    assert (
        advice_store.find_reusable(
            stored_report.id,
            mode=AIMode.real,
            prompt_version=advice.prompt_version,
            sanitized_context_hash=context_hash,
            model=advice.model,
        )
        is None
    )
    assert (
        advice_store.find_reusable(
            stored_report.id,
            mode=AIMode.mock,
            prompt_version="9.9.9",
            sanitized_context_hash=context_hash,
            model=advice.model,
        )
        is None
    )
    assert (
        advice_store.find_reusable(
            stored_report.id,
            mode=AIMode.mock,
            prompt_version=advice.prompt_version,
            sanitized_context_hash="0" * 64,
            model=advice.model,
        )
        is None
    )
    assert (
        advice_store.find_reusable(
            stored_report.id,
            mode=AIMode.mock,
            prompt_version=advice.prompt_version,
            sanitized_context_hash=context_hash,
            model="other-model",
        )
        is None
    )


def test_context_hash_is_stable_and_payload_free(
    advice_store: SqlAIAdviceStore, stored_report: Report
) -> None:
    first = advice_store.context_hash(stored_report.id)
    second = advice_store.context_hash(stored_report.id)
    assert first == second
    assert first != advice_store.context_hash(uuid.uuid4())


def test_store_satisfies_protocol(advice_store: SqlAIAdviceStore) -> None:
    from app.domain.ports.persistence import AIAdviceStore

    assert isinstance(advice_store, AIAdviceStore)
