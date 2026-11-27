"""BE-FIX-03 / BE-AUD-003: a credential in a *file name* never reaches an output.

The fixture commits a file whose name is a credential shape. The file is normal
source code (it also contains a hard-coded Windows path so the portability
scanner has something to report), which means its path is referenced by
findings **and** by ``Technology.evidence_paths`` — the two leak points named in
the defect register.

Every credential below is synthetic, invalid by construction and only ever
compared against; no test prints a full value.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from uuid import UUID

import pytest

from app.application.ai.context import AIContextBuilder
from app.application.ai.sanitizer import AISanitizer
from app.core.config import Settings
from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.models.report import Report
from app.domain.security.paths import PathSanitizer
from app.infrastructure.persistence import (
    SqlReportStore,
    SqlRepositoryStore,
    SqlScanTaskStore,
    create_database,
)
from app.infrastructure.persistence.orm import FindingRow, ReportRow
from tests.factories.builders import make_finding, make_metadata
from tests.integration.assembly.support import (
    components_of,
    make_settings,
    running_app,
    scan_once,
)
from tests.integration.persistence.helpers import build_report, queued_task

API = "/api/v1"

SK_MARKER = "sk-" + "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8"
#: Tencent-style SecretId: ``AKID`` + 32 alphanumeric characters.
AKID_MARKER = "AKID" + "QWERTYUIOPASDFGHJKLZXCVBNM123456"
BEARER_MARKER = "Bearer " + "abcdefghijklmnopqrstuvwxyz"
SECOND_SK_MARKER = "sk-" + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2"

#: All shapes the defect register requires (single and combined).
CREDENTIAL_CASES = (
    pytest.param((SK_MARKER,), id="sk-format"),
    pytest.param((AKID_MARKER,), id="akid-format"),
    pytest.param((BEARER_MARKER,), id="bearer-format"),
    pytest.param((SK_MARKER, AKID_MARKER), id="several-credentials"),
)


def _credential_file_name(markers: tuple[str, ...]) -> str:
    stem = ".".join(markers) if len(markers) > 1 else markers[0]
    return f"{stem}.py"


def _fixture_files(markers: tuple[str, ...]) -> dict[str, str]:
    name = _credential_file_name(markers)
    return {
        "README.md": (
            "# Path fixture\n\n## Installation\n\npip install -r requirements.txt\n\n"
            "## Usage\n\npython tool.py\n"
        ),
        "requirements.txt": "click==8.1.7\n",
        name: "CACHE = 'C:\\\\Users\\\\developer\\\\AppData\\\\Local\\\\tool'\n",
    }


def _database_files(settings: Settings) -> list[Path]:
    base = Path(settings.database_url.removeprefix("sqlite:///"))
    return [path for path in (base, Path(f"{base}-wal"), Path(f"{base}-shm")) if path.exists()]


def _work_files(settings: Settings) -> list[Path]:
    root = Path(settings.work_dir)
    return [path for path in root.rglob("*") if path.is_file()] if root.exists() else []


def _evidence_paths(report: dict) -> set[str]:
    return {
        str(evidence["file_path"])
        for finding in report["findings"]
        for evidence in finding["evidence"]
        if evidence.get("file_path")
    }


@pytest.mark.parametrize("markers", CREDENTIAL_CASES)
def test_file_name_credentials_are_redacted_in_every_output(
    tmp_path: Path, markers: tuple[str, ...], capfd: pytest.CaptureFixture[str]
) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=_fixture_files(markers)) as client:
        task, report = scan_once(client)

        # The fixture really exercised the leak path: the file was referenced by
        # a finding and by technology evidence, and the reference is redacted.
        referenced = _evidence_paths(report) | {
            str(path)
            for technology in report["technologies"]
            for path in technology["evidence_paths"]
        }
        assert "REDACTED.py" in referenced

        finding_id = report["findings"][0]["id"]
        payloads = {
            "report": json.dumps(report),
            "task": json.dumps(task),
            "findings API": client.get(f"{API}/reports/{report['id']}/findings").text,
            "single finding API": client.get(
                f"{API}/reports/{report['id']}/findings/{finding_id}"
            ).text,
            "score API": client.get(f"{API}/reports/{report['id']}/score").text,
            "json export": client.get(f"{API}/reports/{report['id']}/export?format=json").text,
            "markdown export": client.get(
                f"{API}/reports/{report['id']}/export?format=markdown"
            ).text,
            "sse stream": client.get(f"{API}/scans/{task['id']}/events").text,
        }
        for where, text in payloads.items():
            for marker in markers:
                assert marker not in text, f"{where} leaked the credential file name"

        # Persisted rows (payload + denormalised columns) are clean as well.
        database = components_of(client).stores.database
        with database.session() as session:
            rows = session.query(FindingRow).filter(FindingRow.report_id == report["id"]).all()
            header = session.get(ReportRow, report["id"])
            assert rows and header is not None
            persisted = [row.payload_json for row in rows]
            persisted += [row.primary_path for row in rows]
            persisted += [header.technologies_json, header.projects_json]
        for payload in persisted:
            for marker in markers:
                assert marker not in payload

        # The SQLite file itself (including the WAL) never held the raw name.
        for path in _database_files(settings):
            content = path.read_bytes()
            for marker in markers:
                assert marker.encode() not in content, path.name

        # No staging or snapshot directory survived the scan.
        assert _work_files(settings) == []

    captured = capfd.readouterr()
    for marker in markers:
        assert marker not in captured.out + captured.err, "application logs leaked the value"


def test_technology_evidence_paths_are_redacted_everywhere(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=_fixture_files((SK_MARKER,))) as client:
        _, report = scan_once(client)

    technologies = list(report["technologies"])
    for project in report["projects"]:
        technologies.extend(project["technologies"])
    evidence_paths = [path for item in technologies for path in item["evidence_paths"]]

    assert evidence_paths, "the fixture must produce technology evidence"
    assert all(SK_MARKER not in path for path in evidence_paths)
    assert "REDACTED.py" in evidence_paths


def test_findings_and_technology_keep_their_identity_after_redaction(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=_fixture_files((SK_MARKER,))) as client:
        _, report = scan_once(client)

    fingerprints = [finding["fingerprint"] for finding in report["findings"]]
    assert len(fingerprints) == len(set(fingerprints))
    # No two findings may share a fingerprint just because their paths were
    # redacted to the same value.
    assert all(len(fingerprint) == 32 for fingerprint in fingerprints)


def test_ai_context_and_mock_advice_are_free_of_the_file_name(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with running_app(settings, files=_fixture_files((SK_MARKER,))) as client:
        _, report = scan_once(client)
        components = components_of(client)
        stored = components.stores.reports.get(UUID(report["id"]))
        assert isinstance(stored, Report)

        context = AIContextBuilder(sanitizer=AISanitizer(redactor=components.redactor)).build(
            stored
        )
        assert SK_MARKER not in context.payload_json
        assert all(SK_MARKER not in path for path in context.allowed_files)

        response = client.post(f"{API}/reports/{report['id']}/ai", json={})
        assert response.status_code == 200, response.text
        advice = response.json()["data"]
        assert SK_MARKER not in json.dumps(advice)

        context_from_api = AIContextBuilder(
            sanitizer=AISanitizer(redactor=components.redactor)
        ).build(stored)
        assert context_from_api.payload["constraints"]["allowed_files"]


class _NoRedaction:
    """Test double standing in for the *pre-fix* writer.

    ``redact`` returns its input unchanged, so a report saved through it is
    stored with the raw file name — exactly what a database written before
    BE-FIX-03 contains.
    """

    def redact(self, text: str) -> str:
        return text

    def hash_secret(self, value: str) -> str:
        return hashlib.sha256(f"legacy|{value}".encode()).hexdigest()[:16]


def _legacy_report(tmp_path: Path):
    settings = make_settings(tmp_path)
    database = create_database(settings)
    database.initialize()
    repository = SqlRepositoryStore(database).upsert(make_metadata())
    task = SqlScanTaskStore(database).create(queued_task(repository.id, tag="legacy-task"))
    finding = make_finding(
        rule_id="PTH-001",
        category=RiskCategory.PORTABILITY,
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        path=f"src/{SK_MARKER}.py",
    )
    report = build_report(
        repository_id=repository.id,
        task_id=task.id,
        findings=(finding,),
        commission=7,
    )
    legacy_store = SqlReportStore(database, sanitizer=PathSanitizer(_NoRedaction()))
    legacy_store.save(report)
    return settings, database, report


def test_a_report_written_before_the_fix_is_redacted_when_read(tmp_path: Path) -> None:
    settings, database, report = _legacy_report(tmp_path)

    # The fixture is a faithful legacy row: the raw value is really on disk.
    stored_bytes = b"".join(path.read_bytes() for path in _database_files(settings))
    assert SK_MARKER.encode() in stored_bytes

    safe = SqlReportStore(database).get(report.id)
    assert safe is not None
    assert SK_MARKER not in safe.model_dump_json()
    assert safe.findings[0].evidence[0].file_path == "src/REDACTED.py"
    assert safe.findings[0].fingerprint == report.findings[0].fingerprint
    database.dispose()


def test_a_legacy_report_is_redacted_over_the_api_and_both_exports(tmp_path: Path) -> None:
    settings, database, report = _legacy_report(tmp_path)
    database.dispose()

    with running_app(settings, files=_fixture_files((SK_MARKER,))) as client:
        served = client.get(f"{API}/reports/{report.id}")
        assert served.status_code == 200, served.text
        assert SK_MARKER not in served.text

        findings = client.get(f"{API}/reports/{report.id}/findings")
        assert SK_MARKER not in findings.text

        json_export = client.get(f"{API}/reports/{report.id}/export?format=json")
        assert SK_MARKER not in json_export.text

        markdown_export = client.get(f"{API}/reports/{report.id}/export?format=markdown")
        assert SK_MARKER not in markdown_export.text
