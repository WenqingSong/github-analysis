"""Acceptance test 5: coverage status constraints."""

from __future__ import annotations

from decimal import Decimal

import pytest
from pydantic import ValidationError

from app.domain.enums import CoverageStatus, EngineStatus
from app.domain.models import ScanCoverage
from tests.factories import make_coverage


def _kwargs(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "status": CoverageStatus.COMPLETE,
        "total_files": 10,
        "eligible_files": 8,
        "scanned_files": 8,
        "excluded_files": 2,
        "unscanned_files": 0,
        "coverage_ratio": Decimal("1"),
        "skipped_reasons": {},
        "limitations": (),
        "engine_statuses": {"builtin": EngineStatus.OK},
    }
    base.update(overrides)
    return base


def test_complete_coverage_counters() -> None:
    coverage = make_coverage(total_files=10, excluded_files=2)
    assert coverage.status is CoverageStatus.COMPLETE
    assert coverage.total_files == coverage.eligible_files + coverage.excluded_files
    assert coverage.eligible_files == coverage.scanned_files + coverage.unscanned_files
    assert coverage.coverage_ratio == Decimal("1")


def test_partial_coverage_ratio() -> None:
    coverage = make_coverage(total_files=10, excluded_files=2, unscanned_files=1)
    assert coverage.status is CoverageStatus.PARTIAL
    assert coverage.coverage_ratio == Decimal("0.875")
    assert coverage.complete is False


def test_complete_coverage_rejects_unscanned_files() -> None:
    with pytest.raises(ValidationError):
        ScanCoverage(
            **_kwargs(
                unscanned_files=1,
                scanned_files=7,
                coverage_ratio=Decimal("0.875"),
            )
        )


def test_complete_coverage_rejects_unhealthy_engine() -> None:
    for status in (EngineStatus.UNAVAILABLE, EngineStatus.FAILED, EngineStatus.DEGRADED):
        with pytest.raises(ValidationError):
            ScanCoverage(**_kwargs(engine_statuses={"gitleaks": status}))


def test_complete_coverage_requires_eligible_files() -> None:
    with pytest.raises(ValidationError):
        ScanCoverage(
            **_kwargs(
                total_files=0,
                eligible_files=0,
                scanned_files=0,
                excluded_files=0,
                coverage_ratio=Decimal("0"),
            )
        )


def test_counter_mismatch_rejected() -> None:
    with pytest.raises(ValidationError):
        ScanCoverage(**_kwargs(total_files=11))
    with pytest.raises(ValidationError):
        ScanCoverage(**_kwargs(eligible_files=9, scanned_files=8))


def test_ratio_mismatch_rejected() -> None:
    with pytest.raises(ValidationError):
        ScanCoverage(**_kwargs(coverage_ratio=Decimal("0.5")))


def test_negative_skipped_reason_rejected() -> None:
    with pytest.raises(ValidationError):
        ScanCoverage(**_kwargs(skipped_reasons={"decode_failed": -1}))


def test_ratio_is_serialised_as_number() -> None:
    payload = make_coverage(total_files=10, excluded_files=2, unscanned_files=1).model_dump(
        mode="json"
    )
    assert isinstance(payload["coverage_ratio"], float)
    assert payload["coverage_ratio"] == pytest.approx(0.875)


def test_limitations_are_preserved() -> None:
    coverage = make_coverage(
        total_files=4,
        excluded_files=1,
        unscanned_files=1,
        limitations=("gitleaks unavailable",),
        skipped_reasons={"engine_unavailable": 1},
    )
    assert coverage.limitations == ("gitleaks unavailable",)
    assert coverage.skipped_reasons == {"engine_unavailable": 1}
