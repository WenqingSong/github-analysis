"""BE-FIX-03 unit tests: the shared, single path sanitiser.

Every credential here is synthetic and invalid by construction. The marker
families are the ones the defect register (BE-AUD-003) requires: ``sk-``,
``AKID``, ``Bearer`` and several credentials in one path.
"""

from __future__ import annotations

import json

import pytest

from app.domain.enums import (
    Confidence,
    Ecosystem,
    ManifestKind,
    ProjectKind,
    RiskCategory,
    Severity,
    TechnologyKind,
)
from app.domain.models.risk import Evidence
from app.domain.models.technology import DependencyManifest, DetectedProject, Technology
from app.domain.security.paths import PathSanitizer, sanitize_path
from app.infrastructure.security.redactor import HmacRedactor
from tests.factories.builders import (
    make_coverage,
    make_finding,
    make_manifest,
    make_report,
    make_rule_result,
    make_technology,
)

REDACTOR = HmacRedactor("be-fix-03-unit-hmac-key")
SANITIZER = PathSanitizer(REDACTOR)

SK_MARKER = "sk-" + "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8"
#: Tencent-style SecretId: ``AKID`` + 32 alphanumeric characters.
AKID_MARKER = "AKID" + "QWERTYUIOPASDFGHJKLZXCVBNM123456"
BEARER_MARKER = "Bearer " + "abcdefghijklmnopqrstuvwxyz"
SECOND_SK_MARKER = "sk-" + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2"
MARKERS = (SK_MARKER, AKID_MARKER, BEARER_MARKER, SECOND_SK_MARKER)


def _assert_no_marker(text: str) -> None:
    for marker in MARKERS:
        assert marker not in text, f"leaked {marker[:6]}…"


# ---------------------------------------------------------------------------
# Path primitives
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path",
    [
        f"{SK_MARKER}.py",
        f"src/{SK_MARKER}.py",
        f"src/{AKID_MARKER}.py",
        f"src/{BEARER_MARKER}.py",
        f"{SK_MARKER}.config.json",
    ],
)
def test_a_credential_in_a_file_name_is_redacted(path: str) -> None:
    safe = SANITIZER.path(path)

    assert safe is not None
    _assert_no_marker(safe)
    assert SANITIZER.is_sensitive(path) is True


def test_the_directory_is_preserved_and_only_the_leaf_is_replaced() -> None:
    assert SANITIZER.path(f"src/services/{SK_MARKER}.py") == "src/services/REDACTED.py"
    assert SANITIZER.path(f"{SK_MARKER}/{SK_MARKER}.py") == "REDACTED/REDACTED.py"


def test_several_credentials_in_one_path_are_all_redacted() -> None:
    path = f"{SK_MARKER}/{AKID_MARKER}.{BEARER_MARKER}.py"

    safe = SANITIZER.path(path)

    assert safe is not None
    _assert_no_marker(safe)
    assert safe.startswith("REDACTED/")


def test_plain_paths_are_returned_unchanged() -> None:
    for path in ("app/main.py", "Dockerfile", "src/bin/worker.rs", ".env"):
        assert SANITIZER.path(path) == path
        assert SANITIZER.is_sensitive(path) is False
    assert SANITIZER.path(None) is None


def test_redaction_is_idempotent() -> None:
    once = SANITIZER.path(f"src/{SK_MARKER}.py")
    assert once is not None
    assert SANITIZER.path(once) == once


def test_the_implementation_is_the_be04_rule() -> None:
    """No second rule set: the shared helper delegates to BE-04 verbatim."""
    path = f"config/{SK_MARKER}.yaml"

    assert sanitize_path(path, REDACTOR) == SANITIZER.path(path)


# ---------------------------------------------------------------------------
# Identity stability (no fingerprint collision)
# ---------------------------------------------------------------------------
def test_redaction_never_changes_the_fingerprint_or_the_evidence_hash() -> None:
    finding = make_finding(
        path=f"{SK_MARKER}.py",
        evidence_hash="a" * 32,
        evidence=(Evidence(file_path=f"{SK_MARKER}.py", start_line=4, evidence_hash="a" * 32),),
    )

    safe = SANITIZER.finding(finding)

    assert safe.fingerprint == finding.fingerprint
    assert safe.id == finding.id
    assert safe.evidence[0].evidence_hash == finding.evidence[0].evidence_hash
    assert safe.evidence[0].file_path == "REDACTED.py"
    assert safe.evidence[0].start_line == 4


def test_two_different_credential_file_names_keep_distinct_fingerprints() -> None:
    """Redaction must not collapse two different findings into one identity."""
    first = make_finding(
        rule_id="PTH-001", category=RiskCategory.PORTABILITY, path=f"{SK_MARKER}.py"
    )
    second = make_finding(
        rule_id="PTH-001", category=RiskCategory.PORTABILITY, path=f"{AKID_MARKER}.py"
    )

    safe_first = SANITIZER.finding(first)
    safe_second = SANITIZER.finding(second)

    assert safe_first.evidence[0].file_path == safe_second.evidence[0].file_path == "REDACTED.py"
    assert safe_first.fingerprint != safe_second.fingerprint


# ---------------------------------------------------------------------------
# Text fields / technology / project
# ---------------------------------------------------------------------------
def test_text_fields_are_scrubbed() -> None:
    finding = make_finding(
        title=f"Hardcoded key in {SK_MARKER}.py",
        description=f"OPENAI_API_KEY={SK_MARKER}",
        path="app/config.py",
    )

    safe = SANITIZER.finding(finding)

    _assert_no_marker(json.dumps(safe.model_dump(mode="json")))


def test_technology_evidence_paths_are_redacted() -> None:
    technology = Technology(
        name="Python",
        kind=TechnologyKind.LANGUAGE,
        evidence_paths=(f"{SK_MARKER}.py", "app/main.py"),
        confidence=Confidence.HIGH,
    )

    safe = SANITIZER.technology(technology)

    assert safe.evidence_paths == ("REDACTED.py", "app/main.py")
    assert safe.name == "Python"


def test_project_root_manifests_and_entrypoints_are_redacted() -> None:
    project = DetectedProject(
        name="demo",
        root_path=f"packages/{SK_MARKER}",
        kind=ProjectKind.APPLICATION,
        languages=("Python",),
        technologies=(make_technology(),),
        manifests=(make_manifest(path=f"{SK_MARKER}/requirements.txt"),),
        entrypoints=(f"{SK_MARKER}.py",),
    )

    safe = SANITIZER.project(project)

    assert safe.root_path == "packages/REDACTED"
    assert safe.manifests[0].path == "REDACTED/requirements.txt"
    assert safe.entrypoints == ("REDACTED.py",)


def test_unparsed_manifest_error_text_is_scrubbed() -> None:
    manifest = DependencyManifest(
        path="requirements.txt",
        ecosystem=Ecosystem.PYTHON,
        kind=ManifestKind.REQUIREMENTS,
        parsed=False,
        parse_error=f"could not read {AKID_MARKER}.txt",
    )

    safe = SANITIZER.manifest(manifest)

    _assert_no_marker(safe.parse_error or "")


# ---------------------------------------------------------------------------
# Report aggregate
# ---------------------------------------------------------------------------
def _sensitive_report():
    finding = make_finding(
        rule_id="PTH-001",
        category=RiskCategory.PORTABILITY,
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        path=f"{SK_MARKER}.py",
    )
    return make_report(
        findings=(finding,),
        coverage=make_coverage(limitations=(f"could not read {AKID_MARKER}.py",)),
    )


def test_report_paths_are_redacted_and_identity_is_preserved() -> None:
    report = _sensitive_report()

    safe = SANITIZER.report(report)

    _assert_no_marker(json.dumps(safe.model_dump(mode="json")))
    assert safe.id == report.id
    assert safe.commit_sha == report.commit_sha
    assert safe.risk_summary == report.risk_summary
    assert safe.score == report.score
    assert [item.fingerprint for item in safe.findings] == [
        item.fingerprint for item in report.findings
    ]


def test_a_report_without_sensitive_paths_is_returned_unchanged() -> None:
    report = make_report(findings=(make_finding(path="app/main.py"),))

    assert SANITIZER.report(report) is report


def test_coverage_limitations_are_scrubbed() -> None:
    report = _sensitive_report()

    safe = SANITIZER.report(report)

    assert all(AKID_MARKER not in item for item in safe.coverage.limitations)


def test_rule_result_messages_are_scrubbed() -> None:
    result = make_rule_result(message=f"could not parse {SK_MARKER}.toml")

    safe = SANITIZER.rule_result(result)

    assert SK_MARKER not in safe.message
    assert safe.rule_id == result.rule_id
    assert safe.status is result.status


def test_sanitizer_requires_a_redactor() -> None:
    with pytest.raises(TypeError):
        PathSanitizer(None)  # type: ignore[arg-type]
