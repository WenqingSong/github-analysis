"""No sensitive raw fields are persisted and failures do not leak content (check 17)."""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy import inspect, select

from app.domain.models.ai import AIAdvice
from app.domain.models.report import Report
from app.domain.models.risk import Finding
from app.domain.models.scoring import ReadinessScore, ScanCoverage
from app.infrastructure.persistence import (
    TABLE_NAMES,
    Database,
    PersistenceError,
    SqlReportStore,
)
from app.infrastructure.persistence.orm import FindingRow, ReportRow, ReportScoreRow
from tests.factories.builders import make_finding
from tests.integration.persistence.helpers import build_report

pytestmark = pytest.mark.integration

#: Values that must never appear as columns (raw credential / archive / snapshot).
BANNED_COLUMN_FRAGMENTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "authorization",
    "archive",
    "snapshot",
    "private_key",
    "raw_",
)

SENTINEL = "REPOLENS-SENTINEL-PAYLOAD-9f13"


def test_schema_contains_no_sensitive_columns(database: Database) -> None:
    inspector = inspect(database.engine)
    for table in TABLE_NAMES:
        columns = [column["name"].lower() for column in inspector.get_columns(table)]
        assert columns, f"{table} has no columns"
        for column in columns:
            for banned in BANNED_COLUMN_FRAGMENTS:
                assert banned not in column, f"{table}.{column} exposes {banned!r}"


def test_finding_payload_has_exactly_the_public_fields(
    database: Database, stored_report: Report
) -> None:
    with database.session() as session:
        rows = session.scalars(
            select(FindingRow).where(FindingRow.report_id == str(stored_report.id))
        ).all()
        assert len(rows) == 6
        for row in rows:
            payload = json.loads(row.payload_json)
            assert set(payload) == set(Finding.model_fields)


def test_score_payload_has_exactly_the_public_fields(
    database: Database, stored_report: Report
) -> None:
    with database.session() as session:
        row = session.get(ReportScoreRow, str(stored_report.id))
        assert row is not None
        payload = json.loads(row.payload_json)
        assert set(payload) == set(ReadinessScore.model_fields)


def test_report_json_columns_only_carry_model_fields(
    database: Database, stored_report: Report
) -> None:
    with database.session() as session:
        row = session.get(ReportRow, str(stored_report.id))
        assert row is not None
        coverage_payload = json.loads(row.coverage_json)
        technologies = json.loads(row.technologies_json)
    assert set(coverage_payload) == set(ScanCoverage.model_fields)
    assert technologies and set(technologies[0]) == {
        "name",
        "kind",
        "version",
        "evidence_paths",
        "confidence",
    }


def test_database_file_contains_no_raw_credentials(
    database: Database, stored_report: Report, database_url: str
) -> None:
    path = Path(database_url.removeprefix("sqlite:///"))
    content = path.read_bytes()
    assert content  # the report was actually written
    for marker in (b"ghp_", b"AKIA", b"BEGIN PRIVATE KEY", b"xoxb-"):
        assert marker not in content


def test_failed_write_logs_do_not_contain_business_payload(
    caplog: pytest.LogCaptureFixture,
    report_store: SqlReportStore,
    repository,
    queued,
    database: Database,
) -> None:
    finding = make_finding(
        title=SENTINEL,
        description=f"{SENTINEL} description",
    )
    first = build_report(
        repository_id=repository.id, task_id=queued.id, findings=(finding,), commission=0
    )
    report_store.save(first)

    # Force a real database rejection inside the transaction: the same finding
    # entity twice in one report violates the composite primary key. (Reusing a
    # finding id across *different* reports is legal since BE-INT-001.)
    shared_id = uuid.uuid4()
    duplicate = make_finding(
        rule_id="KEEP-002",
        finding_id=shared_id,
        title=SENTINEL,
        description=f"{SENTINEL} description",
    )
    colliding = make_finding(
        rule_id="OTHER-002",
        path="other/path.py",
        finding_id=shared_id,
        title=SENTINEL,
        description=f"{SENTINEL} description",
    )
    broken = build_report(
        repository_id=repository.id,
        task_id=queued.id,
        findings=(duplicate, colliding),
        commission=1,
    )

    with (
        caplog.at_level(logging.ERROR, logger="repolens.persistence"),
        pytest.raises(PersistenceError) as excinfo,
    ):
        report_store.save(broken)

    assert SENTINEL not in caplog.text
    assert "INSERT INTO" not in caplog.text
    assert SENTINEL not in str(excinfo.value)
    assert str(excinfo.value) == "database operation failed: report.save"
    assert excinfo.value.__cause__ is not None  # original error kept for debugging


def test_ai_advice_payload_keeps_only_model_fields(
    database: Database, stored_report: Report, advice_store
) -> None:
    from app.domain.enums import AIMode
    from app.infrastructure.persistence.orm import AIAdviceRow
    from tests.integration.persistence.helpers import advice_for

    advice_store.save(advice_for(stored_report.id, mode=AIMode.mock))
    with database.session() as session:
        row = session.scalars(
            select(AIAdviceRow).where(AIAdviceRow.report_id == str(stored_report.id))
        ).first()
        assert row is not None
        payload = json.loads(row.payload_json)
    assert set(payload) == set(AIAdvice.model_fields)
    assert "user_prompt" not in payload
    assert "system_prompt" not in payload


def test_invalid_stored_payload_fails_closed(
    database: Database, stored_report: Report, report_store: SqlReportStore
) -> None:
    with database.write_session() as session:
        row = session.get(
            FindingRow,
            {"report_id": str(stored_report.id), "id": str(stored_report.findings[0].id)},
        )
        assert row is not None
        row.payload_json = json.dumps({"id": str(uuid.uuid4())})
    with pytest.raises(ValidationError):
        report_store.get(stored_report.id)
