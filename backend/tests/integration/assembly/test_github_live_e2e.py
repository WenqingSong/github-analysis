"""Phase E1: real public GitHub end-to-end scan (opt-in, network required).

Run manually::

    docker compose run --rm --no-deps -e REPOLENS_LIVE_GITHUB=1 api \
        pytest tests/integration/assembly/test_github_live_e2e.py -v

It is skipped by default so the offline suite never depends on GitHub. The whole
production graph is used: real ``GitHubProvider`` (real HTTP), real archive
download/extraction, real scanners, real Gitleaks, real SQLite and the REST API.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.integration.assembly.support import make_settings, wait_for_terminal

pytestmark = pytest.mark.slow

LIVE_ENABLED = os.environ.get("REPOLENS_LIVE_GITHUB") == "1"
REPOSITORIES = (
    "https://github.com/octocat/Hello-World",
    "https://github.com/pallets/itsdangerous",
)


@pytest.mark.skipif(
    not LIVE_ENABLED, reason="set REPOLENS_LIVE_GITHUB=1 to allow real GitHub traffic"
)
@pytest.mark.parametrize("repository_url", REPOSITORIES)
def test_real_github_scan_produces_a_complete_report(
    repository_url: str,
    tmp_path: Path,
) -> None:
    settings = make_settings(tmp_path)
    app = create_app(settings)

    with TestClient(app) as client:
        response = client.post("/api/v1/scans", json={"repository_url": repository_url})
        if response.status_code == 429:
            pytest.skip(f"GitHub rate limited the smoke test: {response.json()['code']}")
        assert response.status_code in {202, 404, 422, 502}, response.text
        if response.status_code != 202:
            pytest.skip(
                f"external GitHub unavailable for {repository_url}: "
                f"{response.json()['code']} ({response.status_code})"
            )

        accepted = response.json()["data"]
        assert accepted["status"] == "QUEUED"

        task = wait_for_terminal(client, accepted["task_id"], timeout=240.0)
        if task["status"] == "FAILED" and task.get("error_code") in {
            "GITHUB_RATE_LIMITED",
            "SNAPSHOT_DOWNLOAD_FAILED",
        }:
            pytest.skip(f"external GitHub failure: {task['error_code']}")

        assert task["status"] in {"COMPLETED", "PARTIAL"}, task
        report_id = task["report_id"]
        assert report_id

        report_response = client.get(f"/api/v1/reports/{report_id}")
        assert report_response.status_code == 200
        report = report_response.json()["data"]

        # Pinned commit and full provenance.
        assert len(report["commit_sha"]) == 40
        assert all(character in "0123456789abcdef" for character in report["commit_sha"])
        assert report["provider"] == "github"
        assert report["engine_version"] and report["rule_version"] and report["scoring_version"]
        assert len(report["scan_config_hash"]) == 64

        # Real scanners and the real engine produced coverage and rules.
        assert report["coverage"]["eligible_files"] > 0
        assert report["coverage"]["engine_statuses"]["gitleaks"] in {"OK", "UNAVAILABLE"}
        assert len(report["rule_results"]) >= 26
        assert report["risk_summary"]["total_findings"] == len(report["findings"])

        # Score consistency: complete ⇒ scored, otherwise provisional.
        if report["coverage"]["status"] == "COMPLETE":
            assert report["score"]["final_score"] is not None
            assert report["score"]["provisional"] is False
        else:
            assert report["score"]["final_score"] is None
            assert report["score"]["provisional"] is True

        # Findings API agrees with the embedded list.
        page = client.get(
            f"/api/v1/reports/{report_id}/findings", params={"page_size": 100}
        ).json()["data"]
        assert page["total"] == len(report["findings"])

        # SSE terminal frame is reachable for the finished task.
        with client.stream("GET", f"/api/v1/scans/{task['id']}/events") as stream:
            body = "".join(stream.iter_text())
        assert "event: scan." in body
        assert report_id in body

        components = app.state.components
        assert components.snapshots.managed_count == 0

    # Temporary resources released on shutdown.
    for name in ("snapshots", "tmp"):
        directory = Path(settings.work_dir) / name
        if directory.exists():
            assert list(directory.iterdir()) == []
