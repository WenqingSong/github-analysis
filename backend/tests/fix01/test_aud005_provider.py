"""BE-AUD-005 — admission results are reused by the pipeline.

One scan must cost one ``get_metadata`` and one ``resolve_commit``: the admission
path already resolved them for the very same submission, and re-resolving also
risked anchoring the scan on a different commit than the one admission merged on.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.fix01.support import (
    ScriptedScanner,
    build_app,
    make_settings,
    submit_scan,
    wait_terminal,
)
from tests.integration.assembly.support import FIXTURE_SHA, components_of

pytestmark = pytest.mark.integration


def test_provider_is_called_once_per_scan(tmp_path):
    settings = make_settings(tmp_path)
    app = build_app(settings, scanners=[ScriptedScanner(delays=(0.0,))])
    with TestClient(app) as client:
        provider = components_of(client).provider
        accepted = submit_scan(client)
        task = wait_terminal(client, accepted["task_id"])

        assert task["status"] == "COMPLETED", task
        assert provider.calls == [
            "validate_url",
            "get_metadata",
            "resolve_commit",
            "fetch_snapshot",
        ], provider.calls


def test_each_scan_costs_exactly_one_metadata_and_commit_call(tmp_path):
    settings = make_settings(tmp_path)
    app = build_app(settings, scanners=[ScriptedScanner(delays=(0.0,))])
    with TestClient(app) as client:
        provider = components_of(client).provider
        for _ in range(2):
            accepted = submit_scan(client, force_rescan=True)
            assert wait_terminal(client, accepted["task_id"])["status"] == "COMPLETED"

        assert provider.calls.count("get_metadata") == 2, provider.calls
        assert provider.calls.count("resolve_commit") == 2, provider.calls
        assert provider.calls.count("fetch_snapshot") == 2, provider.calls
        assert provider.calls.count("validate_url") == 2, provider.calls


def test_report_uses_the_commit_resolved_at_admission(tmp_path):
    settings = make_settings(tmp_path)
    app = build_app(settings, scanners=[ScriptedScanner(delays=(0.0,))])
    with TestClient(app) as client:
        accepted = submit_scan(client)
        task = wait_terminal(client, accepted["task_id"])
        report_id = task["report_id"]
        assert report_id is not None
        report = client.get(f"/api/v1/reports/{report_id}").json()["data"]

    assert task["commit_sha"] == FIXTURE_SHA
    assert report["commit_sha"] == FIXTURE_SHA
