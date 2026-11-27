"""Phase E7: real restart over the *same* SQLite database.

The application is stopped and started again on the same database file and work
directory. Nothing is deleted: a leftover non-terminal task is created through the
production store to simulate an interrupted run, and the next startup must mark it
``FAILED``/``SCAN_INTERRUPTED`` (CONTRACTS §8.3).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from app.domain.enums import ScanStatus
from app.domain.models.task import ScanTask
from app.infrastructure.persistence import build_store_bundle_from_settings
from tests.integration.assembly.support import (
    SECRETS_REPO,
    make_settings,
    running_app,
    scan_once,
    submit_scan,
    wait_for_terminal,
)


@pytest.fixture(scope="module")
def first_run(tmp_path_factory: pytest.TempPathFactory) -> dict:
    """First process: scan, generate advice, then shut down cleanly."""
    settings = make_settings(tmp_path_factory.mktemp("restart"))
    with running_app(settings, files=SECRETS_REPO) as client:
        task, report = scan_once(client, expect="COMPLETED")
        advice = client.post(f"/api/v1/reports/{report['id']}/ai", json={}).json()["data"]
        findings = client.get(
            f"/api/v1/reports/{report['id']}/findings", params={"page_size": 100}
        ).json()["data"]

    return {
        "settings": settings,
        "task": task,
        "report": report,
        "advice": advice,
        "findings": findings,
    }


def _insert_leftover_task(settings) -> UUID:
    """Simulate a task that was running when the previous process died."""
    bundle = build_store_bundle_from_settings(settings)
    try:
        repository = bundle.repositories.get(UUID(RESTART_REPOSITORY[0]))
        assert repository is not None
        interrupted = ScanTask(
            id=uuid4(),
            repository_id=repository.id,
            commit_sha=None,
            status=ScanStatus.SCANNING,
            progress=30,
            current_stage="scanning",
            cache_hit=False,
            created_at=datetime.now(tz=timezone.utc) - timedelta(minutes=5),
            started_at=datetime.now(tz=timezone.utc) - timedelta(minutes=4),
        )
        created = bundle.scan_tasks.create(interrupted)
        return created.id
    finally:
        bundle.database.dispose()


RESTART_REPOSITORY: list[str] = [""]


def test_restart_keeps_every_persisted_entity(first_run: dict) -> None:
    settings = first_run["settings"]
    task = first_run["task"]
    report = first_run["report"]
    advice = first_run["advice"]
    findings = first_run["findings"]
    RESTART_REPOSITORY[0] = task["repository_id"]

    # A leftover non-terminal task exists in the database before the restart.
    leftover_id = _insert_leftover_task(settings)

    with running_app(settings, files=SECRETS_REPO) as client:
        # 1) Startup recovery: the leftover task is FAILED/SCAN_INTERRUPTED.
        recovered = client.get(f"/api/v1/scans/{leftover_id}")
        assert recovered.status_code == 200
        recovered_task = recovered.json()["data"]
        assert recovered_task["status"] == "FAILED"
        assert recovered_task["error_code"] == "SCAN_INTERRUPTED"
        assert recovered_task["report_id"] is None

        # 2) The completed task survived unchanged.
        stored_task = client.get(f"/api/v1/scans/{task['id']}").json()["data"]
        assert stored_task["status"] == "COMPLETED"
        assert stored_task["report_id"] == report["id"]
        assert stored_task["commit_sha"] == report["commit_sha"]

        # 3) The report, its findings and its score are byte-identical.
        stored_report = client.get(f"/api/v1/reports/{report['id']}").json()["data"]
        assert stored_report == report
        assert client.get(f"/api/v1/reports/{report['id']}/score").json()["data"] == report["score"]
        page = client.get(
            f"/api/v1/reports/{report['id']}/findings", params={"page_size": 100}
        ).json()["data"]
        assert page == findings
        first_finding_id = findings["items"][0]["id"]
        single = client.get(f"/api/v1/reports/{report['id']}/findings/{first_finding_id}")
        assert single.status_code == 200
        assert single.json()["data"]["id"] == first_finding_id

        # 4) The AI advice and its provenance are still there.
        stored_advice = client.get(f"/api/v1/reports/{report['id']}/ai").json()["data"]
        assert stored_advice == advice
        assert stored_advice["provider_mode"] == "mock"
        assert stored_advice["simulated"] is True

        # 5) The cache still resolves: no new report is produced after a restart.
        accepted = submit_scan(client)
        cached_task = wait_for_terminal(client, accepted["task_id"])
        assert cached_task["status"] == "COMPLETED"
        assert cached_task["cache_hit"] is True
        assert cached_task["report_id"] == report["id"]

        # 6) Repository rows are still queryable through the store.
        components = client.app.state.components
        repository = components.stores.repositories.get(UUID(task["repository_id"]))
        assert repository is not None
        assert repository.full_name == "repolens-fixtures/demo-service"
        assert repository.last_scanned_at is not None
        assert components.stores.scan_tasks.list_active() == ()


def test_restart_does_not_duplicate_reports(first_run: dict) -> None:
    settings = first_run["settings"]
    report = first_run["report"]
    # Reuse the same app fixture: this second restart must not create new rows.
    with running_app(settings, files=SECRETS_REPO) as client:
        accepted = submit_scan(client)
        task = wait_for_terminal(client, accepted["task_id"])
        assert task["report_id"] == report["id"]
        assert client.get(f"/api/v1/reports/{report['id']}").status_code == 200
