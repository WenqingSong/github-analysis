"""PLT-005 / PLT-006: Windows commands and Windows-only dependencies."""

from __future__ import annotations

import json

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
    "README.md": "# Tool\n\n## Install\n\npip install -r requirements.txt\n\n## Run\n\npython app/main.py\n",
    "requirements.txt": "requests\n",
    "app/main.py": "print('hi')\n",
}


def scan(files: dict[str, str], **kwargs):
    repo = build_repo(files, **kwargs)
    return PlatformScanner().scan(context_for(repo))


def test_windows_commands_in_batch_script_are_detected() -> None:
    result = scan(
        {
            **BASE,
            "run.bat": "@echo off\r\ntaskkill /f /im python.exe\r\nxcopy src dest /E\r\n",
        }
    )
    rule = rule_by_id(result, "PLT-005")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.MEDIUM
    findings = findings_for(result, "PLT-005")
    descriptions = " ".join(finding.description for finding in findings)
    assert "taskkill" in descriptions
    assert "xcopy" in descriptions


def test_windows_environment_variables_are_detected() -> None:
    result = scan(
        {
            **BASE,
            "scripts/run.ps1": "Copy-Item $env:USERPROFILE\\data %APPDATA%\\data\n",
        }
    )
    findings = findings_for(result, "PLT-005")
    assert findings
    assert any("APPDATA" in finding.description for finding in findings)


def test_docs_context_lowers_command_severity() -> None:
    result = scan({**BASE, "docs/howto/demo.bat": "@echo off\r\ntaskkill /f /im demo.exe\r\n"})
    rule = rule_by_id(result, "PLT-005")
    assert rule.severity is Severity.LOW
    assert rule.confidence is Confidence.LOW


def test_plain_text_mention_is_not_a_command() -> None:
    result = scan(
        {
            **BASE,
            "app/config.py": 'MESSAGE = "taskkill is a Windows command"\n',
        }
    )
    assert rule_by_id(result, "PLT-005").status is RuleStatus.PASS


def test_commented_windows_command_is_ignored() -> None:
    result = scan(
        {
            **BASE,
            "scripts/run.bat": "@echo off\r\nrem taskkill /f /im python.exe\r\necho done\r\n",
        }
    )
    assert rule_by_id(result, "PLT-005").status is RuleStatus.PASS


def test_spawn_call_with_windows_command_is_detected() -> None:
    result = scan(
        {
            **BASE,
            "app/run_processes.py": (
                "import subprocess\n\n"
                "def stop():\n"
                "    subprocess.run('taskkill /f /im app.exe', shell=True)\n"
            ),
        }
    )
    findings = findings_for(result, "PLT-005")
    assert findings
    assert findings[0].evidence[0].start_line == 4
    assert findings[0].evidence[0].snippet is not None


def test_solution_files_and_backslashes_are_not_platform_risks() -> None:
    result = scan(
        {
            "README.md": "# Demo\n",
            "Demo.sln": "Microsoft Visual Studio Solution File\r\nProject(...)\r\n",
            "src/App.cs": 'var path = "C:\\\\Users\\\\dev\\\\repo";\r\nvar name = "windows";\r\n',
            "Demo.csproj": (
                '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
                "<TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>"
            ),
            "package.json": json.dumps(
                {"name": "demo", "dependencies": {"darwin": "^1", "window": "^1", "winter": "^1"}}
            ),
        }
    )
    statuses = rule_statuses(result)
    assert statuses["PLT-005"] is RuleStatus.PASS
    assert statuses["PLT-006"] is RuleStatus.PASS
    assert result.findings == ()


def test_mandatory_windows_dependency_is_high_severity() -> None:
    result = scan({**BASE, "requirements.txt": "pywin32==306\nrequests\n"})
    rule = rule_by_id(result, "PLT-006")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.HIGH
    assert rule.confidence is Confidence.HIGH


def test_platform_marked_dependency_is_optional() -> None:
    result = scan(
        {
            **BASE,
            "requirements.txt": 'requests\npywin32==306; sys_platform == "win32"\n',
        }
    )
    rule = rule_by_id(result, "PLT-006")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.LOW
    assert "optional or platform-gated" in findings_for(result, "PLT-006")[0].description


def test_cargo_target_gated_windows_dependency_is_optional() -> None:
    result = scan(
        {
            "README.md": "# CLI\n",
            "Cargo.toml": (
                '[package]\nname = "cli"\nversion = "0.1.0"\n\n'
                "[target.'cfg(windows)'.dependencies]\nwindows-sys = \"0.52\"\n"
            ),
            "src/main.rs": "fn main() {}\n",
        }
    )
    rule = rule_by_id(result, "PLT-006")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.LOW


def test_csproj_windows_target_framework_is_mandatory() -> None:
    result = scan(
        {
            "README.md": "# Desktop\n",
            "Desktop.csproj": (
                '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
                "<OutputType>WinExe</OutputType>"
                "<TargetFrameworks>net8.0-windows</TargetFrameworks>"
                "<UseWPF>true</UseWPF>"
                "</PropertyGroup></Project>"
            ),
            "Program.cs": "class Program { static void Main() {} }\n",
        }
    )
    rule = rule_by_id(result, "PLT-006")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.HIGH
    descriptions = " ".join(finding.description for finding in findings_for(result, "PLT-006"))
    assert "wpf" in descriptions.lower()


def test_multi_target_framework_with_portable_tfm_is_optional() -> None:
    result = scan(
        {
            "README.md": "# Desktop\n",
            "Desktop.csproj": (
                '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
                "<OutputType>WinExe</OutputType>"
                "<TargetFrameworks>net8.0;net8.0-windows</TargetFrameworks>"
                "</PropertyGroup></Project>"
            ),
            "Program.cs": "class Program { static void Main() {} }\n",
        }
    )
    rule = rule_by_id(result, "PLT-006")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.LOW
    assert "multi-targeted with a portable TFM" in " ".join(
        finding.description for finding in findings_for(result, "PLT-006")
    )


def test_node_dev_dependency_on_windows_package_is_optional() -> None:
    result = scan(
        {
            **BASE,
            "package.json": json.dumps(
                {
                    "name": "demo",
                    "scripts": {"start": "node index.js"},
                    "dependencies": {"express": "^4"},
                    "devDependencies": {"node-windows": "^1"},
                }
            ),
            "index.js": "console.log('x');\n",
        }
    )
    rule = rule_by_id(result, "PLT-006")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.LOW


def test_windows_container_base_image_is_detected() -> None:
    result = scan(
        {
            "README.md": "# Windows container\n",
            "Dockerfile": (
                'FROM mcr.microsoft.com/windows/servercore:ltsc2022\nCMD ["cmd", "/c", "app.exe"]\n'
            ),
        }
    )
    rule = rule_by_id(result, "PLT-006")
    assert rule.status is RuleStatus.FAIL
    assert rule.severity is Severity.HIGH


def test_source_level_windows_api_is_detected() -> None:
    result = scan(
        {
            **BASE,
            "app/registry.py": "import winreg\n\nkey = winreg.HKEY_CURRENT_USER\n",
        }
    )
    findings = findings_for(result, "PLT-006")
    assert findings
    assert any("win32 import" in finding.description for finding in findings)
    assert findings[0].evidence[0].start_line == 1


def test_gated_windows_source_api_is_not_flagged() -> None:
    result = scan(
        {
            **BASE,
            "app/registry.py": ("import sys\n\nif sys.platform == 'win32':\n    import winreg\n"),
        }
    )
    assert result.findings == ()


def test_no_manifest_and_no_surface_is_not_applicable() -> None:
    result = scan({"README.md": "# Notes only\n"})
    assert rule_by_id(result, "PLT-006").status is RuleStatus.NOT_APPLICABLE
