"""Acceptance test 3: UUID and UTC datetime contracts."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from tests.factories import make_commit


def test_commit_sha_must_be_40_lowercase_hex() -> None:
    with pytest.raises(ValidationError):
        make_commit(sha="abc123")
    with pytest.raises(ValidationError):
        make_commit(sha="A" * 40)


def test_naive_datetime_is_rejected() -> None:
    with pytest.raises(ValidationError):
        make_commit(committed_at=datetime(2026, 1, 1, 12, 0, 0))


def test_datetime_is_normalised_to_utc() -> None:
    from datetime import timedelta

    commit = make_commit(
        committed_at=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=8)))
    )
    assert commit.committed_at == datetime(2026, 1, 1, 4, 0, 0, tzinfo=timezone.utc)


def test_json_datetime_uses_z_suffix(report) -> None:
    payload = report.model_dump(mode="json")
    assert payload["created_at"].endswith("Z")
    assert "+00:00" not in payload["created_at"]


def test_json_enum_serialises_to_value(report) -> None:
    payload = report.model_dump(mode="json")
    assert payload["coverage"]["status"] == "COMPLETE"
    assert payload["score"]["readiness_level"] == "READY"
    assert payload["provider"] == "github"


def test_report_ids_are_uuids(report) -> None:
    payload = report.model_dump(mode="json")
    for field in ("id", "repository_id", "task_id"):
        assert len(str(payload[field])) == 36


def test_report_rejects_inconsistent_risk_summary(report) -> None:
    from app.domain.models import Report

    payload = report.model_dump()
    payload["risk_summary"] = {**payload["risk_summary"], "total_findings": 5}
    with pytest.raises(ValidationError):
        Report(**payload)


def test_report_cache_key_is_deterministic(report) -> None:
    first = report.cache_key()
    second = report.cache_key()
    assert first == second
    assert first.digest == second.digest
    assert first.to_string().count("|") == 7
