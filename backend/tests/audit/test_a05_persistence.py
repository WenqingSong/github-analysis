"""A05 — persistence, cache and composite finding key (CONTRACTS §3.7, §8).

Covers the BE-INT-001 fix (``findings(report_id, id)``), atomicity, cache
semantics, concurrent writers and the legacy-database detection gap.
"""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import text

from app.domain.enums import ScanStatus
from app.domain.models.report import Report
from app.infrastructure.persistence import build_store_bundle_from_settings
from app.infrastructure.persistence.database import Database
from app.infrastructure.persistence.errors import PersistenceError
from tests.audit.support import audit_settings
from tests.factories.builders import make_finding, make_report, make_scan_task
from tests.integration.assembly.support import (
    HARDCODED_PATH_REPO,
    SECRETS_REPO,
    components_of,
    make_metadata,
    make_settings,
    running_app,
    scan_once,
    submit_scan,
    wait_for_terminal,
)

API = "/api/v1"


def _db_path(settings) -> Path:
    return Path(settings.database_url.removeprefix("sqlite:///"))


@pytest.fixture(scope="module")
def two_reports(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("a05")
    settings = make_settings(tmp_path)
    with running_app(settings, files=SECRETS_REPO) as client:
        _, first = scan_once(client)
        _, second = scan_once(client, force_rescan=True)
        yield client, settings, first, second


def test_forced_rescan_creates_a_second_report_for_the_same_findings(two_reports):
    _, _, first, second = two_reports
    assert first["id"] != second["id"]
    assert first["commit_sha"] == second["commit_sha"]
    first_findings = {f["id"]: f for f in first["findings"]}
    second_findings = {f["id"]: f for f in second["findings"]}
    assert first_findings, "the fixture must contain findings"
    assert set(first_findings) == set(second_findings)
    for finding_id, finding in first_findings.items():
        assert finding["fingerprint"] == second_findings[finding_id]["fingerprint"]
    assert first["score"]["final_score"] == second["score"]["final_score"]


def test_same_finding_id_is_readable_in_both_reports(two_reports):
    client, _, first, second = two_reports
    for report in (first, second):
        for finding in report["findings"]:
            response = client.get(f"{API}/reports/{report['id']}/findings/{finding['id']}")
            assert response.status_code == 200, (report["id"], finding["id"], response.text)
            payload = response.json()["data"]
            assert payload["id"] == finding["id"]
            assert payload["fingerprint"] == finding["fingerprint"]
            assert payload["rule_id"] == finding["rule_id"]


def test_deductions_reference_findings_inside_the_same_report(two_reports):
    _, _, first, second = two_reports
    for report in (first, second):
        finding_ids = {finding["id"] for finding in report["findings"]}
        for deduction in report["score"]["deductions"]:
            assert set(deduction["finding_ids"]) <= finding_ids
            assert deduction["applied_deduction"] == pytest.approx(
                min(deduction["raw_deduction"], 2 * deduction["unit_deduction"])
            )
            assert deduction["capped"] == (
                deduction["applied_deduction"] < deduction["raw_deduction"]
            )


def test_report_risk_summary_matches_its_own_findings(two_reports):
    _, _, first, second = two_reports
    for report in (first, second):
        summary = report["risk_summary"]
        assert summary["total_findings"] == len(report["findings"])
        assert sum(summary["by_severity"].values()) == summary["total_findings"]
        assert sum(summary["by_category"].values()) == summary["total_findings"]


def test_export_contains_only_the_requested_reports_findings(two_reports):
    client, _, first, second = two_reports
    for report in (first, second):
        document = client.get(f"{API}/reports/{report['id']}/export?format=json").json()
        exported = {finding["id"] for finding in document["report"]["findings"]}
        assert exported == {finding["id"] for finding in report["findings"]}
        text = client.get(f"{API}/reports/{report['id']}/export?format=markdown").text
        for finding in report["findings"]:
            assert finding["rule_id"] in text


def test_finding_from_another_report_is_not_readable(tmp_path):
    """A finding id that exists only in report B must 404 under report A."""
    settings_a = make_settings(tmp_path, database_name="shared.db")
    with running_app(settings_a, files=SECRETS_REPO) as client:
        _, report_a = scan_once(client)

    settings_b = make_settings(tmp_path, database_name="shared.db", work_dir_name="work-b")
    with running_app(settings_b, files=HARDCODED_PATH_REPO) as client:
        _, report_b = scan_once(client, force_rescan=True)
        ids_a = {finding["id"] for finding in report_a["findings"]}
        only_b = [finding for finding in report_b["findings"] if finding["id"] not in ids_a]
        assert only_b, "the second fixture must contribute a new finding"
        for finding in only_b:
            response = client.get(f"{API}/reports/{report_a['id']}/findings/{finding['id']}")
            assert response.status_code == 404, response.text
            assert response.json()["code"] == "FINDING_NOT_FOUND"
        # Report A is still fully readable through the second process handle.
        assert client.get(f"{API}/reports/{report_a['id']}").status_code == 200


def test_deleting_one_report_does_not_damage_the_other(two_reports):
    client, settings, first, second = two_reports
    path = _db_path(settings)
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("DELETE FROM reports WHERE id = ?", (second["id"],))
        connection.commit()
        for table in ("report_scores", "findings", "ai_advices", "report_cache_entries"):
            remaining = connection.execute(
                f"SELECT COUNT(*) FROM {table} WHERE report_id = ?", (second["id"],)
            ).fetchone()[0]
            assert remaining == 0, table
        assert connection.execute(
            "SELECT COUNT(*) FROM findings WHERE report_id = ?", (first["id"],)
        ).fetchone()[0] == len(first["findings"])

    assert client.get(f"{API}/reports/{first['id']}").status_code == 200
    assert client.get(f"{API}/reports/{second['id']}").status_code == 404
    # The cache entry pointed at the deleted report; the next submission must
    # scan again instead of serving a dangling pointer.
    accepted = submit_scan(client)
    task = wait_for_terminal(client, accepted["task_id"])
    assert task["cache_hit"] is False
    assert task["report_id"] not in {None, second["id"]}


def test_report_save_is_atomic_when_a_child_row_fails(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        components = components_of(client)
        stores = components.stores
        repository = stores.repositories.upsert(make_metadata())
        task = stores.scan_tasks.create(
            make_scan_task(repository_id=repository.id, status=ScanStatus.QUEUED)
        )
        shared_id = uuid4()
        first = make_finding(finding_id=shared_id, fingerprint="a" * 32, rule_id="AUD-001")
        second = make_finding(finding_id=shared_id, fingerprint="b" * 32, rule_id="AUD-002")
        report = make_report(findings=[first, second], repository_id=repository.id, task_id=task.id)
        with pytest.raises(PersistenceError):
            stores.reports.save(report)
        # Nothing of the failed aggregate may survive.
        assert stores.reports.get(report.id) is None
        assert stores.reports.count_by_repository(repository.id) == 0
        with sqlite3.connect(_db_path(settings)) as connection:
            assert (
                connection.execute(
                    "SELECT COUNT(*) FROM findings WHERE report_id = ?", (str(report.id),)
                ).fetchone()[0]
                == 0
            )
            assert (
                connection.execute(
                    "SELECT COUNT(*) FROM report_scores WHERE report_id = ?", (str(report.id),)
                ).fetchone()[0]
                == 0
            )


def test_cache_pointer_follows_the_newest_complete_report(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        _, first = scan_once(client)
        accepted = submit_scan(client)
        cached_task = wait_for_terminal(client, accepted["task_id"])
        assert cached_task["cache_hit"] is True
        assert cached_task["report_id"] == first["id"]

        _, second = scan_once(client, force_rescan=True)
        assert second["id"] != first["id"]

        accepted = submit_scan(client)
        reused = wait_for_terminal(client, accepted["task_id"])
        assert reused["cache_hit"] is True
        assert reused["report_id"] == second["id"]
        # Both reports stay readable (immutable history).
        assert client.get(f"{API}/reports/{first['id']}").status_code == 200
        assert client.get(f"{API}/reports/{second['id']}").status_code == 200


def test_partial_report_is_never_cached(tmp_path):
    # An unparsable manifest is NOT_EVALUATED -> PARTIAL coverage -> no score.
    # The only Python manifest is unparsable, so CMP-004 cannot be evaluated.
    broken_manifest = {
        "README.md": (
            "# Broken\n\n## Installation\n\npip install -e .\n\n## Usage\n\npython app.py\n"
        ),
        "pyproject.toml": '[project\nname = "broken"\n',
        "app.py": "print('x')\n",
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=broken_manifest) as client:
        _task, report = scan_once(client, expect="PARTIAL")
        assert report["coverage"]["status"] == "PARTIAL"
        assert report["score"]["provisional"] is True
        assert report["score"]["final_score"] is None

        accepted = submit_scan(client)
        second = wait_for_terminal(client, accepted["task_id"])
        assert second["cache_hit"] is False
        assert second["report_id"] != report["id"]
        assert second["status"] == "PARTIAL"


def test_cache_write_failure_does_not_invalidate_the_report(tmp_path, monkeypatch):
    settings = make_settings(tmp_path)
    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        components = components_of(client)

        def _fail(*_args, **_kwargs):
            raise RuntimeError("cache backend unavailable")

        monkeypatch.setattr(components.report_cache, "store", _fail)
        task, report = scan_once(client)
        assert task["status"] == "COMPLETED"
        assert report["score"]["final_score"] is not None
        assert client.get(f"{API}/reports/{report['id']}").status_code == 200


def test_concurrent_report_writes_are_serialised(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        stores = components_of(client).stores
        repository = stores.repositories.upsert(make_metadata())
        task = stores.scan_tasks.create(
            make_scan_task(repository_id=repository.id, status=ScanStatus.QUEUED)
        )
        reports = [
            make_report(
                report_id=uuid4(),
                repository_id=repository.id,
                task_id=task.id,
                findings=[make_finding(finding_id=uuid4(), fingerprint=f"{index:032x}")],
            )
            for index in range(6)
        ]

        def _save(report: Report) -> None:
            stores.reports.save(report)

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(_save, reports))

        assert stores.reports.count_by_repository(repository.id) == len(reports)
        for report in reports:
            stored = stores.reports.get(report.id)
            assert stored is not None
            assert stored.findings[0].fingerprint == report.findings[0].fingerprint


def test_sqlite_pragmas_applied_on_every_connection(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=HARDCODED_PATH_REPO) as client:
        database = components_of(client).database
        with database.session() as session:
            assert session.execute(text("PRAGMA foreign_keys")).scalar() == 1
            assert str(session.execute(text("PRAGMA journal_mode")).scalar()).lower() == "wal"
            assert session.execute(text("PRAGMA busy_timeout")).scalar() >= 1000


# ---------------------------------------------------------------------------
# Legacy database compatibility (BE-INT-001 structural change)
# ---------------------------------------------------------------------------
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


def _make_legacy_database(path: Path) -> None:
    """A database stamped with the current version but retaining the old global PK."""
    database = Database(f"sqlite:///{path}")
    database.initialize()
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
    database.dispose()


def test_legacy_findings_schema_is_rejected_at_startup(tmp_path):
    """A current version stamp cannot override the structural schema check."""
    path = tmp_path / "legacy.db"
    _make_legacy_database(path)
    database = Database(f"sqlite:///{path}")
    with pytest.raises(Exception) as raised:
        database.initialize()
    message = str(raised.value).lower()
    assert "schema" in message or "incompatible" in message or "findings" in message
    database.dispose()


def test_two_reports_may_share_a_finding_id_on_the_current_schema(tmp_path):
    """CONTRACTS §3.7: the same finding identity may belong to several reports."""
    settings = audit_settings(tmp_path, name="current")
    stores = build_store_bundle_from_settings(settings)
    repository = stores.repositories.upsert(make_metadata())
    task = stores.scan_tasks.create(
        make_scan_task(repository_id=repository.id, status=ScanStatus.QUEUED)
    )
    shared = make_finding(finding_id=uuid4(), fingerprint="c" * 32)
    first = make_report(
        report_id=uuid4(), repository_id=repository.id, task_id=task.id, findings=[shared]
    )
    second = make_report(
        report_id=uuid4(), repository_id=repository.id, task_id=task.id, findings=[shared]
    )
    stores.reports.save(first)
    stores.reports.save(second)
    assert stores.reports.get(first.id).findings == (shared,)
    assert stores.reports.get(second.id).findings == (shared,)
