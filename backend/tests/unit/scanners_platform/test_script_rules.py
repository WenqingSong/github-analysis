"""PLT-001 … PLT-004: Windows scripts and cross-platform context."""

from __future__ import annotations

from app.domain.enums import Confidence, RuleStatus, Severity
from app.domain.scanners.platform import PlatformScanner
from tests.unit.scanners_technology.repo_fixture import (
    build_repo,
    context_for,
    findings_for,
    rule_by_id,
    rule_statuses,
)

BASE = {
    "README.md": "# Tool\n",
    "requirements.txt": "requests\n",
    "app/main.py": "print('hi')\n",
}


def scan(files: dict[str, str], **kwargs):
    repo = build_repo(files, **kwargs)
    return PlatformScanner().scan(context_for(repo))


def test_all_four_windows_script_types_are_detected() -> None:
    result = scan(
        {
            **BASE,
            "run.bat": "@echo off\r\npython app\\main.py\r\n",
            "build.cmd": "@echo off\r\necho build\r\n",
            "scripts/deploy.ps1": "Write-Host 'deploy'\n",
            "scripts/legacy.vbs": 'WScript.Echo "legacy"\n',
        }
    )
    statuses = rule_statuses(result)
    for rule_id in ("PLT-001", "PLT-002", "PLT-003", "PLT-004"):
        assert statuses[rule_id] is RuleStatus.FAIL
    assert result.findings
    assert any(
        finding.evidence[0].file_path == "run.bat" for finding in findings_for(result, "PLT-001")
    )


def test_single_windows_script_is_medium_severity() -> None:
    result = scan({**BASE, "run.bat": "@echo off\r\npython app\\main.py\r\n"})
    statuses = rule_statuses(result)
    assert statuses["PLT-001"] is RuleStatus.FAIL
    assert rule_by_id(result, "PLT-001").severity is Severity.MEDIUM
    assert rule_by_id(result, "PLT-001").confidence is Confidence.HIGH
    # No .bat means the rule did not fire.
    assert statuses["PLT-002"] is RuleStatus.PASS


def test_ps1_targeting_powershell7_is_informational() -> None:
    result = scan(
        {
            **BASE,
            "scripts/deploy.ps1": (
                "#Requires -Version 7\n"
                "$PSVersionTable.PSVersion.Major\n"
                "Write-Host 'cross platform'\n"
            ),
        }
    )
    rule = rule_by_id(result, "PLT-003")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.INFO
    assert "pwsh" in rule.message or "PowerShell 7" in rule.message
    finding = findings_for(result, "PLT-003")[0]
    assert finding.severity is Severity.INFO


def test_ps1_without_cross_platform_evidence_is_low_or_medium() -> None:
    result = scan({**BASE, "scripts/deploy.ps1": "Write-Host 'windows only'\n"})
    rule = rule_by_id(result, "PLT-003")
    assert rule.severity in {Severity.LOW, Severity.MEDIUM}
    assert rule.severity is not Severity.INFO


def test_powershell_as_only_automation_is_medium() -> None:
    result = scan({**BASE, "scripts/deploy.ps1": "Write-Host 'windows only'\n"})
    rule = rule_by_id(result, "PLT-003")
    assert rule.severity is Severity.MEDIUM
    assert rule.confidence is Confidence.MEDIUM
    assert "only automation entry points" in rule.message


def test_posix_script_alongside_ps1_lowers_severity() -> None:
    result = scan(
        {
            **BASE,
            "scripts/deploy.ps1": "Write-Host 'deploy'\n",
            "scripts/deploy.sh": "#!/usr/bin/env bash\necho deploy\n",
        }
    )
    rule = rule_by_id(result, "PLT-003")
    assert rule.severity is Severity.LOW
    assert rule.confidence is Confidence.MEDIUM
    assert "POSIX/container automation exists" in rule.message


def test_readme_pwsh_claim_marks_ps1_cross_platform() -> None:
    result = scan(
        {
            **BASE,
            "README.md": "# Tool\n\nRuns on Windows, Linux and macOS with pwsh 7.\n",
            "scripts/deploy.ps1": "Write-Host 'deploy'\n",
        }
    )
    assert rule_by_id(result, "PLT-003").severity is Severity.INFO


def test_shell_and_bat_coexistence_lowers_severity() -> None:
    result = scan(
        {
            **BASE,
            "run.bat": "@echo off\r\npython app\\main.py\r\n",
            "run.sh": "#!/usr/bin/env bash\npython app/main.py\n",
        }
    )
    rule = rule_by_id(result, "PLT-001")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.LOW
    assert rule.confidence is Confidence.MEDIUM
    assert "not Windows-only" in rule.message


def test_dockerfile_counts_as_posix_alternative() -> None:
    result = scan(
        {
            **BASE,
            "run.bat": "@echo off\r\npython app\\main.py\r\n",
            "Dockerfile": 'FROM python:3.12-slim\nCMD ["python", "app/main.py"]\n',
        }
    )
    assert rule_by_id(result, "PLT-001").severity is Severity.LOW


def test_windows_scripts_in_docs_are_low_confidence() -> None:
    result = scan(
        {
            **BASE,
            "docs/examples/demo.bat": "@echo off\r\necho demo\r\n",
        }
    )
    rule = rule_by_id(result, "PLT-001")
    assert rule.severity is Severity.LOW
    assert rule.confidence is Confidence.LOW


def test_no_windows_scripts_are_pass_not_applicable() -> None:
    result = scan(dict(BASE))
    statuses = rule_statuses(result)
    for rule_id in ("PLT-001", "PLT-002", "PLT-003", "PLT-004"):
        assert statuses[rule_id] is RuleStatus.PASS
    assert result.findings == ()
