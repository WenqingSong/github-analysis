"""Platform scanner contract: statuses, coverage, budgets, determinism."""

from __future__ import annotations

import pytest

from app.domain.enums import RuleStatus
from app.domain.models.scanning import CancellationToken
from app.domain.ports.scanner import Scanner
from app.domain.scanners.platform import PlatformScanner
from app.domain.scanners.platform.rules import ALL_PLATFORM_RULES
from tests.factories.builders import make_rule_config
from tests.unit.scanners_technology.repo_fixture import (
    build_repo,
    context_for,
    findings_for,
    rule_by_id,
    rule_statuses,
)

BASE = {
    "README.md": "# Tool\n\n## Install\n\npip install -r requirements.txt\n\n## Run\n\npython app/main.py\n",
    "requirements.txt": "requests\n",
    "app/main.py": "print('hi')\n",
}


def test_scanner_implements_frozen_port() -> None:
    from app.domain.enums import RiskCategory

    scanner = PlatformScanner()
    assert isinstance(scanner, Scanner)
    assert scanner.scanner_id == "platform"
    assert scanner.category is RiskCategory.PLATFORM
    assert scanner.version == "1.0.0"


def test_every_frozen_rule_is_reported_in_order() -> None:
    result = PlatformScanner().scan(context_for(build_repo(dict(BASE))))
    assert [rule.rule_id for rule in result.rule_results] == [
        definition.rule_id for definition in ALL_PLATFORM_RULES
    ]


def test_documentation_only_repository_makes_dimension_not_applicable() -> None:
    repo = build_repo({"README.md": "# Handbook\n", "docs/guide.md": "# Guide\n"})
    result = PlatformScanner().scan(context_for(repo))
    assert result.status.value == "success"
    assert result.findings == ()
    assert {rule.status for rule in result.rule_results} == {RuleStatus.NOT_APPLICABLE}
    assert "PLATFORM dimension does not apply" in result.rule_results[0].message


def test_rule_result_invariants_hold() -> None:
    repo = build_repo(
        {
            **BASE,
            "run.bat": "@echo off\r\ntaskkill /f /im python.exe\r\n",
            "requirements.txt": "pywin32\n",
        }
    )
    result = PlatformScanner().scan(context_for(repo))
    assert result.findings
    for rule in result.rule_results:
        if rule.status is RuleStatus.FAIL:
            assert rule.severity is not None
            assert rule.confidence is not None
            assert rule.evidence_count >= 1
        else:
            assert rule.severity is None
            assert rule.confidence is None
    for finding in result.findings:
        assert len(finding.fingerprint) == 32
        assert finding.category is result.category
        assert finding.evidence


def test_findings_are_deterministic_across_runs() -> None:
    repo = build_repo({**BASE, "run.bat": "@echo off\r\ntaskkill /f /im python.exe\r\n"})
    first = PlatformScanner().scan(context_for(repo))
    second = PlatformScanner().scan(context_for(repo))
    assert [finding.fingerprint for finding in first.findings] == [
        finding.fingerprint for finding in second.findings
    ]


def test_coverage_identity() -> None:
    repo = build_repo(
        {
            **BASE,
            "assets/logo.png": "\x89PNG",
        },
        binary=("assets/logo.png",),
    )
    result = PlatformScanner().scan(context_for(repo))
    coverage = result.coverage
    assert coverage.files_considered == coverage.files_scanned + coverage.files_unscanned
    assert coverage.files_excluded == 1
    assert result.status.value == "success"


def test_oversized_source_surface_is_declared_as_a_limitation() -> None:
    files = {**BASE, **{f"app/module_{index}.py": "x = 1\n" for index in range(6)}}
    scanner = PlatformScanner(max_command_files=2)
    result = scanner.scan(context_for(build_repo(files)))
    coverage = result.coverage
    assert coverage.files_considered == coverage.files_scanned + coverage.files_unscanned
    assert any("were not inspected" in item for item in coverage.limitations)


def test_unreadable_powershell_script_is_partial() -> None:
    repo = build_repo(
        {**BASE, "scripts/deploy.ps1": "Write-Host 'x'\n"},
        too_large=("scripts/deploy.ps1",),
    )
    result = PlatformScanner().scan(context_for(repo))
    assert result.status.value == "partial"
    assert result.coverage.skipped_reasons.get("TOO_LARGE") == 1
    # The script is still detected by extension; it is just not proven cross-platform.
    assert rule_by_id(result, "PLT-003").status is RuleStatus.FAIL


def test_deadline_produces_not_evaluated_without_findings() -> None:
    repo = build_repo({**BASE, "run.bat": "@echo off\r\ntaskkill /f /im python.exe\r\n"})
    result = PlatformScanner().scan(context_for(repo, deadline_seconds=-1))
    assert result.status.value == "partial"
    assert result.findings == ()
    assert {rule.status for rule in result.rule_results} == {RuleStatus.NOT_EVALUATED}
    assert any(diagnostic.code == "BE03-BUDGET-EXHAUSTED" for diagnostic in result.diagnostics)


def test_cancellation_produces_partial_without_findings() -> None:
    repo = build_repo(dict(BASE))
    token = CancellationToken()
    token.cancel("stop")
    result = PlatformScanner().scan(context_for(repo, cancellation=token))
    assert result.status.value == "partial"
    assert result.findings == ()


def test_disabled_rule_is_omitted() -> None:
    config = make_rule_config(disabled_rules=("PLT-003",))
    result = PlatformScanner().scan(context_for(build_repo(dict(BASE)), rule_config=config))
    assert "PLT-003" not in rule_statuses(result)
    assert len(result.rule_results) == len(ALL_PLATFORM_RULES) - 1


@pytest.mark.parametrize(
    ("extension", "rule_id"),
    [(".bat", "PLT-001"), (".cmd", "PLT-002"), (".ps1", "PLT-003"), (".vbs", "PLT-004")],
)
def test_rule_ids_map_to_their_extension(extension: str, rule_id: str) -> None:
    repo = build_repo({**BASE, f"scripts/task{extension}": "echo task\n"})
    result = PlatformScanner().scan(context_for(repo))
    assert rule_by_id(result, rule_id).status is RuleStatus.FAIL
    other = {
        ".bat": ["PLT-002", "PLT-003", "PLT-004"],
        ".cmd": ["PLT-001", "PLT-003", "PLT-004"],
        ".ps1": ["PLT-001", "PLT-002", "PLT-004"],
        ".vbs": ["PLT-001", "PLT-002", "PLT-003"],
    }[extension]
    for other_rule in other:
        assert rule_by_id(result, other_rule).status is RuleStatus.PASS


def test_multiple_scripts_share_one_finding_with_occurrence_count() -> None:
    repo = build_repo(
        {
            **BASE,
            "scripts/build.bat": "@echo off\r\necho build\r\n",
            "scripts/deploy.bat": "@echo off\r\necho deploy\r\n",
            "scripts/test.bat": "@echo off\r\necho test\r\n",
        }
    )
    result = PlatformScanner().scan(context_for(repo))
    findings = findings_for(result, "PLT-001")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.occurrence_count == 3
    assert len(finding.evidence) == 3
    assert finding.occurrence_count >= len(finding.evidence)


def test_script_finding_records_file_evidence() -> None:
    repo = build_repo({**BASE, "scripts/install.bat": "@echo off\r\necho install\r\n"})
    result = PlatformScanner().scan(context_for(repo))
    finding = findings_for(result, "PLT-001")[0]
    assert finding.evidence[0].file_path == "scripts/install.bat"
