"""Phase F: cross-module security integration.

These checks are integration-level only; BE-10 performs the full review. What is
asserted here is that the *assembled* application keeps the security invariants:
no test double in production, private repositories refused even with a token,
hostile URLs never reach the network, hostile archives never reach a scanner, no
repository code is executed, Gitleaks keeps its trusted configuration, and a
synthetic credential never reaches an API response, the database, the logs, the
AI input or an export.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

import pytest
from pydantic import SecretStr

from app.application.ai import AIContextBuilder, PromptBuilder
from app.infrastructure.providers.github import GitHubProvider
from tests.integration.assembly.support import (
    EXECUTION_MARKER_PATH,
    EXECUTION_MARKER_REPO,
    FAKE_AWS_KEY,
    FAKE_DB_PASSWORD,
    FAKE_GITHUB_TOKEN,
    FAKE_OPENAI_KEY,
    GITLEAKS_BYPASS_REPO,
    NORMAL_REPO,
    SECRETS_REPO,
    components_of,
    get_task,
    make_settings,
    running_app,
    scan_once,
    submit_scan,
    wait_for_terminal,
)

SECRET_VALUES = (FAKE_AWS_KEY, FAKE_OPENAI_KEY, FAKE_GITHUB_TOKEN, FAKE_DB_PASSWORD)


def _assert_clean(payload: str, where: str) -> None:
    for value in SECRET_VALUES:
        assert value not in payload, f"synthetic credential leaked into {where}"


def test_production_graph_uses_the_real_provider() -> None:
    import tempfile

    import anyio

    from app.composition import build_components

    settings = make_settings(Path(tempfile.mkdtemp()))

    async def _build():
        return await build_components(settings)

    components = anyio.run(_build)
    assert isinstance(components.provider, GitHubProvider)
    assert not type(components.provider).__module__.startswith("tests")


def test_bad_urls_never_reach_the_provider(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        provider = components_of(client).provider
        before = list(provider.calls)

        for url in (
            "https://github.com.evil.com/owner/repo",
            "http://github.com/owner/repo",
            "https://user:pass@github.com/owner/repo",
            "https://github.com/owner/repo/tree/main",
            "https://github.com/owner/repo/../../etc",
            "https://gitlab.com/owner/repo",
        ):
            response = client.post("/api/v1/scans", json={"repository_url": url})
            assert response.status_code in {422, 404}, (url, response.text)
            assert response.json()["code"] in {
                "INVALID_REQUEST",
                "INVALID_REPOSITORY_URL",
                "UNSUPPORTED_PROVIDER",
            }, (url, response.json())

        # ``validate_url`` is a pure function (no IO); what must never happen is a
        # metadata/commit/archive request for a rejected URL.
        network_calls = [call for call in provider.calls if call != "validate_url"]
        assert network_calls == [], network_calls
        assert before in ([], ["validate_url"])


def test_unknown_repository_is_rejected_by_the_provider(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        response = client.post(
            "/api/v1/scans",
            json={"repository_url": "https://github.com/someone-else/other-repo"},
        )
        assert response.status_code == 404
        assert response.json()["code"] == "REPOSITORY_NOT_FOUND"
        assert components_of(client).provider.calls == ["validate_url"]


def test_private_repository_is_refused_even_with_a_token(tmp_path: Path) -> None:
    settings = make_settings(tmp_path).model_copy(
        update={"github_token": SecretStr("ghp_not-used-for-private-repos")}
    )
    with running_app(settings, files=NORMAL_REPO, private=True) as client:
        accepted = client.post(
            "/api/v1/scans",
            json={"repository_url": "https://github.com/repolens-fixtures/demo-service"},
        )
        assert accepted.status_code == 404
        assert accepted.json()["code"] == "REPOSITORY_NOT_FOUND"


def test_hostile_archive_never_reaches_a_scanner(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(
        settings,
        files=NORMAL_REPO,
        raw_members={"../escaped.txt": "zip slip", "demo-service-3f2a1b0/../../evil.txt": "x"},
    ) as client:
        accepted = submit_scan(client)
        task = wait_for_terminal(client, accepted["task_id"])

        assert task["status"] == "FAILED"
        assert task["error_code"] == "UNSAFE_ARCHIVE"
        assert task["report_id"] is None
        assert components_of(client).snapshots.managed_count == 0
        assert not (tmp_path / "escaped.txt").exists()
        assert not (tmp_path / "evil.txt").exists()


def test_repository_code_is_never_executed(tmp_path: Path) -> None:
    marker = Path(EXECUTION_MARKER_PATH)
    marker.unlink(missing_ok=True)
    settings = make_settings(tmp_path)
    with running_app(settings, files=EXECUTION_MARKER_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")

    assert not marker.exists(), "the scanned repository was executed"
    assert report["coverage"]["status"] == "COMPLETE"
    assert report["score"]["final_score"] is not None
    # No bytecode or build artefact was produced inside the workspace.
    work_dir = settings.work_dir
    if work_dir.exists():
        assert list(work_dir.rglob("*.pyc")) == []
        assert list(work_dir.rglob("build")) == []


def test_repository_cannot_disable_gitleaks(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=GITLEAKS_BYPASS_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")
        findings = client.get(
            f"/api/v1/reports/{report['id']}/findings", params={"page_size": 100}
        ).json()["data"]["items"]

    rules = {finding["rule_id"] for finding in findings}
    assert "SEC-001" in rules, rules
    assert "SEC-004" in rules, rules
    # Gitleaks really contributed (sources are merged on the custom rule).
    assert any("GITLEAKS" in finding["sources"] for finding in findings)


def test_synthetic_credentials_never_reach_api_db_logs_or_ai(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    settings = make_settings(tmp_path)
    caplog.set_level(logging.DEBUG)

    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")

        report_body = client.get(f"/api/v1/reports/{report['id']}").text
        findings_body = client.get(
            f"/api/v1/reports/{report['id']}/findings", params={"page_size": 100}
        ).text
        score_body = client.get(f"/api/v1/reports/{report['id']}/score").text
        advice = client.post(f"/api/v1/reports/{report['id']}/ai", json={}).json()["data"]
        advice_body = json.dumps(advice)
        json_export = client.get(
            f"/api/v1/reports/{report['id']}/export", params={"format": "json"}
        ).text
        markdown_export = client.get(
            f"/api/v1/reports/{report['id']}/export", params={"format": "markdown"}
        ).text

        # AI input (the exact payload a real model would receive) is clean too.
        from app.domain.models.report import Report

        stored = Report.model_validate(report)
        context = AIContextBuilder().build(stored)
        prompt = PromptBuilder().build(context)

    for where, payload in (
        ("report response", report_body),
        ("findings response", findings_body),
        ("score response", score_body),
        ("ai advice", advice_body),
        ("json export", json_export),
        ("markdown export", markdown_export),
        ("ai context", context.payload_json),
        ("ai user prompt", prompt.user_prompt),
        ("ai system prompt", prompt.system_prompt),
        ("application logs", caplog.text),
    ):
        _assert_clean(payload, where)

    # The database file must not contain the credentials either.
    database_path = Path(settings.database_url.removeprefix("sqlite:///"))
    raw = database_path.read_bytes()
    for value in SECRET_VALUES:
        assert value.encode() not in raw, "synthetic credential persisted in SQLite"


def test_findings_carry_redacted_evidence_only(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client, expect="COMPLETED")

    assert report["findings"]
    for finding in report["findings"]:
        assert "raw_secret" not in finding
        for evidence in finding["evidence"]:
            assert evidence["redacted"] is True
            snippet = evidence.get("snippet") or ""
            for value in SECRET_VALUES:
                assert value not in snippet


def test_no_gitleaks_process_survives_a_scan(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        scan_once(client, expect="COMPLETED")

    leftovers: list[str] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            cmdline = Path(f"/proc/{entry}/cmdline").read_bytes().replace(b"\x00", b" ")
        except OSError:
            continue
        if b"gitleaks" in cmdline and b"pytest" not in cmdline:
            leftovers.append(f"{entry}: {cmdline.decode('utf-8', 'replace')[:120]}")
    assert leftovers == [], leftovers


def test_cancelling_a_terminal_task_is_rejected(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=NORMAL_REPO) as client:
        accepted = submit_scan(client)
        wait_for_terminal(client, accepted["task_id"])
        response = client.post(f"/api/v1/scans/{accepted['task_id']}/cancel")
        assert response.status_code == 409
        assert response.json()["code"] == "SCAN_NOT_CANCELLABLE"
        assert get_task(client, accepted["task_id"])["status"] in {"COMPLETED", "PARTIAL"}
