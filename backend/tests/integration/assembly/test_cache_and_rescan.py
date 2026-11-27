"""Phase E4: report cache reuse, forced re-scan and history retention."""

from __future__ import annotations

from pathlib import Path
from uuid import UUID

import pytest

from tests.integration.assembly.support import (
    NORMAL_REPO,
    components_of,
    make_settings,
    running_app,
    scan_once,
    submit_scan,
    wait_for_terminal,
)


@pytest.fixture()
def client(tmp_path: Path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as test_client:
        yield test_client


def test_cache_reuse_and_forced_rescan_keep_history(client) -> None:
    components = components_of(client)
    repository_id = None

    first_task, first_report = scan_once(client, expect="COMPLETED")
    repository_id = first_task["repository_id"]
    assert first_task["cache_hit"] is False
    assert components.stores.reports.count_by_repository(UUID(repository_id)) == 1

    # 1) A plain resubmission hits the cache: new task, same report, no new row.
    second_accepted = submit_scan(client)
    second_task = wait_for_terminal(client, second_accepted["task_id"])
    assert second_task["status"] == "COMPLETED"
    assert second_task["cache_hit"] is True
    assert second_task["report_id"] == first_report["id"]
    assert second_task["commit_sha"] == first_task["commit_sha"]
    assert components.stores.reports.count_by_repository(UUID(repository_id)) == 1

    # 2) force_rescan bypasses the cache and writes a brand new report.
    forced_task, forced_report = scan_once(client, expect="COMPLETED", force_rescan=True)
    assert forced_task["cache_hit"] is False
    assert forced_report["id"] != first_report["id"]
    assert forced_report["commit_sha"] == first_report["commit_sha"]
    assert components.stores.reports.count_by_repository(UUID(repository_id)) == 2

    # 3) History is immutable: the old report is still fully readable.
    old = client.get(f"/api/v1/reports/{first_report['id']}")
    assert old.status_code == 200
    assert old.json()["data"] == first_report

    # 4) The cache now points at the newest complete report.
    third_accepted = submit_scan(client)
    third_task = wait_for_terminal(client, third_accepted["task_id"])
    assert third_task["cache_hit"] is True
    assert third_task["report_id"] == forced_report["id"]

    # 5) Deterministic scoring across both reports of the same snapshot.
    assert old.json()["data"]["score"] == forced_report["score"]
    assert old.json()["data"]["findings"] == forced_report["findings"]


def test_forced_rescan_creates_new_task_rows_not_reused_ones(client) -> None:
    first_task, _ = scan_once(client, expect="COMPLETED")
    forced_task, _ = scan_once(client, expect="COMPLETED", force_rescan=True)
    assert forced_task["id"] != first_task["id"]
    assert forced_task["created_at"] >= first_task["created_at"]
    assert forced_task["status"] == "COMPLETED"
