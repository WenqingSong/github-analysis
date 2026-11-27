"""A03 — static analysis accuracy on hand-built fixtures.

Four scanner families are exercised end-to-end through the real pipeline; the
assertions target the documented semantics (NOT_APPLICABLE vs NOT_EVALUATED,
context-based downgrades, false positive controls).
"""

from __future__ import annotations

import pytest

from tests.integration.assembly.support import (
    SECRETS_REPO,
    make_settings,
    running_app,
    scan_once,
)

API = "/api/v1"


def _rules(report: dict) -> dict[str, dict]:
    return {item["rule_id"]: item for item in report["rule_results"]}


def _findings(report: dict, rule_id: str | None = None) -> list[dict]:
    items = (
        report["findings"]
        if rule_id is None
        else [finding for finding in report["findings"] if finding["rule_id"] == rule_id]
    )
    return items


def _dimensions(report: dict) -> dict[str, dict]:
    return {item["category"]: item for item in report["score"]["dimensions"]}


README_ONLY = {"README.md": "# Hello-World\n\nThis repository exists for testing.\n"}
NESTED_DOCS = {
    "README.md": "# Docs\n",
    "docs/guide.md": "# Guide\n\nText.\n",
    "docs/assets/logo.png": "\x89PNG\r\n\x1a\n\x00\x00",
    ".gitignore": "*.log\n",
}
APP_WITHOUT_README = {
    "requirements.txt": "requests==2.32.0\n",
    "app.py": "print('hello')\n",
}
BROKEN_MANIFEST = {
    "README.md": "# Broken\n\n## Installation\n\npip install -e .\n\n## Usage\n\npython index.js\n",
    "package.json": '{"name": "broken", "dependencies": {',
    "index.js": "console.log('x');\n",
}
PYTHON_LIBRARY = {
    "README.md": "# Lib\n\n## Installation\n\npip install -e .\n",
    "pyproject.toml": '[project]\nname = "mylib"\nversion = "0.1.0"\n',
    "src/mylib/__init__.py": "",
    "src/mylib/core.py": "def run() -> None:\n    return None\n",
}
RUST_LIBRARY = {
    "README.md": "# Rust lib\n\n## Installation\n\ncargo build\n",
    "Cargo.toml": '[package]\nname = "my-lib"\nversion = "0.1.0"\n',
    "src/lib.rs": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
}
RUST_BINARY = {
    "README.md": "# Rust bin\n\n## Installation\n\ncargo build\n\n## Usage\n\ncargo run\n",
    "Cargo.toml": '[package]\nname = "my-bin"\nversion = "0.1.0"\n',
    "src/main.rs": 'fn main() { println!("hi"); }\n',
}
MONOREPO = {
    "README.md": "# Mono\n\n## Installation\n\nnpm install\n\n## Usage\n\nnpm run dev\n",
    "package.json": '{"name": "root", "workspaces": ["packages/*"]}',
    "packages/a/package.json": '{"name": "a", "scripts": {"dev": "vite"}}',
    "packages/a/index.js": "console.log('a');\n",
    "packages/b/package.json": '{"name": "b", "scripts": {"dev": "vite"}}',
    "packages/b/index.js": "console.log('b');\n",
}
UNKNOWN_STACK = {"data.xyz": "opaqueblob\n"}


# ---------------------------------------------------------------------------
# Project completeness / applicability
# ---------------------------------------------------------------------------
def test_readme_only_repository_declares_its_scope_and_scores_100(tmp_path):
    """Special review: the octocat/Hello-World case.

    A documentation-only snapshot leaves COMPLETENESS with six
    ``NOT_APPLICABLE`` rules, disables PLATFORM and PORTABILITY entirely, and
    still produces ``100 READY``. The audit checks that the frozen rules are
    followed *and* that the report carries the evidence a client needs to
    explain the score.
    """
    settings = make_settings(tmp_path)
    with running_app(settings, files=README_ONLY) as client:
        task, report = scan_once(client)
        assert task["status"] == "COMPLETED"

    rules = _rules(report)
    assert rules["CMP-001"]["status"] == "PASS"
    for rule_id in ("CMP-002", "CMP-003", "CMP-004", "CMP-005", "CMP-006"):
        assert rules[rule_id]["status"] == "NOT_APPLICABLE", rules[rule_id]
    for rule_id in ("PLT-001", "PLT-002", "PLT-003", "PLT-004", "PLT-005", "PLT-006"):
        assert rules[rule_id]["status"] == "NOT_APPLICABLE", rules[rule_id]
    for rule_id in ("PTH-001", "PTH-002", "PTH-003", "PTH-004", "PTH-005"):
        assert rules[rule_id]["status"] == "NOT_APPLICABLE", rules[rule_id]
    for rule_id in ("SEC-001", "SEC-004", "SEC-010"):
        assert rules[rule_id]["status"] == "PASS", rules[rule_id]

    assert report["findings"] == []
    assert report["risk_summary"]["total_findings"] == 0
    assert report["coverage"]["status"] == "COMPLETE"
    assert report["projects"][0]["kind"] == "DOCUMENTATION"
    assert report["technologies"] == []

    dimensions = _dimensions(report)
    assert dimensions["PLATFORM"]["applicable"] is False
    assert dimensions["PLATFORM"]["score"] is None
    assert dimensions["PLATFORM"]["effective_weight"] == 0
    assert dimensions["PORTABILITY"]["applicable"] is False
    assert dimensions["COMPLETENESS"]["effective_weight"] == 0.5
    assert dimensions["SECURITY"]["effective_weight"] == 0.5
    assert report["score"]["final_score"] == 100
    assert report["score"]["readiness_level"] == "READY"

    na_rules = {r["rule_id"] for r in report["rule_results"] if r["status"] == "NOT_APPLICABLE"}
    expected_na = {f"CMP-00{i}" for i in range(2, 7)}
    expected_na |= {f"PLT-00{i}" for i in range(1, 7)}
    expected_na |= {f"PTH-00{i}" for i in range(1, 6)}
    assert na_rules == expected_na, sorted(na_rules)
    assert len(na_rules) == 16  # 16 of 27 rules never ran on this snapshot


def test_documentation_repository_with_nested_docs_is_documentation_only(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=NESTED_DOCS) as client:
        _, report = scan_once(client)
    assert report["projects"][0]["kind"] == "DOCUMENTATION"
    assert _dimensions(report)["PLATFORM"]["applicable"] is False


def test_application_without_readme_is_not_given_documentation_rules(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=APP_WITHOUT_README) as client:
        _, report = scan_once(client)
    rules = _rules(report)
    assert rules["CMP-001"]["status"] == "FAIL"
    assert rules["CMP-001"]["severity"] == "HIGH"
    # A rule that cannot inspect a README is reported as not applicable (not
    # silently passed) and CMP-001 carries the deduction.
    assert rules["CMP-002"]["status"] == "NOT_APPLICABLE"
    assert rules["CMP-003"]["status"] == "NOT_APPLICABLE"
    deductions = {item["rule_id"] for item in report["score"]["deductions"]}
    assert "CMP-001" in deductions
    assert _dimensions(report)["PLATFORM"]["applicable"] is True


def test_unparsable_manifest_blocks_the_official_score(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=BROKEN_MANIFEST) as client:
        task, report = scan_once(client, expect="PARTIAL")
    rules = _rules(report)
    assert rules["CMP-004"]["status"] == "NOT_EVALUATED"
    assert report["coverage"]["status"] == "PARTIAL"
    assert report["score"]["provisional"] is True
    assert report["score"]["final_score"] is None
    assert task["status"] == "PARTIAL"
    # The limitation is explicit, so a client can explain the missing score.
    assert any("CMP-004" in item for item in report["coverage"]["limitations"])


@pytest.mark.parametrize(
    ("files", "kind"),
    [(PYTHON_LIBRARY, "LIBRARY"), (RUST_LIBRARY, "LIBRARY"), (RUST_BINARY, "APPLICATION")],
)
def test_library_and_application_shapes(tmp_path, files, kind):
    settings = make_settings(tmp_path)
    with running_app(settings, files=files) as client:
        _, report = scan_once(client)
    assert report["projects"][0]["kind"] == kind
    if kind == "LIBRARY":
        assert _rules(report)["CMP-005"]["status"] == "NOT_APPLICABLE"
    else:
        assert _rules(report)["CMP-005"]["status"] != "FAIL"
        assert report["projects"][0]["entrypoints"]


def test_monorepo_structure_is_detected(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=MONOREPO) as client:
        _, report = scan_once(client)
    roots = {project["root_path"] for project in report["projects"]}
    assert {"packages/a", "packages/b"} <= roots
    assert len(report["projects"]) >= 2
    assert all(
        project["is_monorepo_member"] for project in report["projects"] if project["root_path"]
    )


def test_unknown_technology_repository_is_scored_without_scope_note(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=UNKNOWN_STACK) as client:
        _, report = scan_once(client)
    assert report["technologies"] == []
    assert report["projects"] == []
    # Only the missing README is reported; the score is still "official".
    assert [finding["rule_id"] for finding in report["findings"]] == ["CMP-001"]
    assert report["score"]["final_score"] == 94
    assert report["score"]["readiness_level"] == "READY"


# ---------------------------------------------------------------------------
# Windows compatibility (PLT)
# ---------------------------------------------------------------------------
def test_four_windows_script_types_are_reported_with_evidence(tmp_path):
    files = {
        "README.md": "# Win\n\n## Installation\n\nrun setup.bat\n\n## Usage\n\nstart.bat\n",
        "requirements.txt": "requests==2.32.0\n",
        "scripts/setup.bat": "@echo off\r\necho setup\r\n",
        "scripts/build.cmd": "@echo off\r\nxcopy /E src dist\r\n",
        "scripts/start.ps1": "Write-Host 'starting'\r\n",
        "scripts/cleanup.vbs": 'WScript.Echo "cleanup"\r\n',
        "src/tool/__init__.py": "",
        "src/tool/main.py": "def main() -> None:\n    print('tool')\n",
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=files) as client:
        _, report = scan_once(client)
    rules = _rules(report)
    for rule_id, suffix in (
        ("PLT-001", ".bat"),
        ("PLT-002", ".cmd"),
        ("PLT-003", ".ps1"),
        ("PLT-004", ".vbs"),
    ):
        assert rules[rule_id]["status"] == "FAIL", rules[rule_id]
        finding = _findings(report, rule_id)[0]
        assert any(evidence["file_path"].endswith(suffix) for evidence in finding["evidence"])


def test_powershell7_and_posix_coexistence_lower_the_severity(tmp_path):
    files = {
        "README.md": "# Cross\n\n## Installation\n\npip install -r requirements.txt\n\n## Usage\n\n./run.sh\n",
        "requirements.txt": "requests==2.32.0\n",
        "run.sh": "#!/bin/sh\npython app.py\n",
        "scripts/start.ps1": "#Requires -Version 7\nWrite-Host 'pwsh'\r\n",
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=files) as client:
        _, report = scan_once(client)
    power = _findings(report, "PLT-003")[0]
    assert power["severity"] == "INFO"
    assert power["confidence"] == "MEDIUM"


def test_windows_commands_in_source_need_a_spawn_context(tmp_path):
    files = {
        "README.md": "# Cmd\n\n## Installation\n\npip install -r requirements.txt\n",
        "requirements.txt": "requests==2.32.0\n",
        "app.py": (
            "# taskkill is mentioned in this comment only\n"
            "MESSAGE = 'run taskkill manually'\n"
            "import subprocess\n"
            "subprocess.run(['taskkill', '/F', '/IM', 'x.exe'])\n"
        ),
        "notes.py": "TEXT = 'taskkill xcopy robocopy wmic'\n",
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=files) as client:
        _, report = scan_once(client)
    hits = _findings(report, "PLT-005")
    assert hits, "the real subprocess invocation must be reported"
    lines = {
        evidence["start_line"]
        for finding in hits
        for evidence in finding["evidence"]
        if evidence["file_path"] == "app.py"
    }
    assert lines == {4}, lines  # only the executed line, not comments or strings


def test_non_windows_strings_are_not_platform_findings(tmp_path):
    files = {
        "README.md": "# Non-win\n\n## Installation\n\npip install -r requirements.txt\n",
        "requirements.txt": "requests==2.32.0\n",
        "app.py": (
            "PLATFORM = 'darwin'\nWINDOW = 'winter'\nTEXT = 'a window into the platform layer'\n"
        ),
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=files) as client:
        _, report = scan_once(client)
    for rule_id in ("PLT-001", "PLT-002", "PLT-003", "PLT-004", "PLT-005", "PLT-006"):
        assert _rules(report)[rule_id]["status"] == "PASS", _rules(report)[rule_id]


# ---------------------------------------------------------------------------
# Hardcoded paths (PTH)
# ---------------------------------------------------------------------------
def test_path_rules_ignore_urls_workdir_and_relative_paths(tmp_path):
    files = {
        "README.md": "# Paths\n\n## Installation\n\npip install -r requirements.txt\n",
        "requirements.txt": "requests==2.32.0\n",
        "Dockerfile": "FROM python:3.12-slim\nWORKDIR /home/app\nCOPY . /home/app\n",
        "app.py": (
            "URL = 'https://example.com/Users/developer/project'\n"
            "RELATIVE = 'config/settings.yaml'\n"
            "SYSTEM = '/usr/bin/env python3'\n"
        ),
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=files) as client:
        _, report = scan_once(client)
    for rule_id in ("PTH-001", "PTH-002", "PTH-003", "PTH-004", "PTH-005"):
        assert _rules(report)[rule_id]["status"] == "PASS", (
            rule_id,
            _findings(report, rule_id),
        )


def test_path_rules_detect_environment_bound_paths(tmp_path):
    files = {
        "README.md": "# Paths\n\n## Installation\n\npip install -r requirements.txt\n",
        "requirements.txt": "requests==2.32.0\n",
        "windows.py": "CACHE = 'C:\\\\Users\\\\developer\\\\AppData\\\\Local\\\\tool'\n",
        "drive_only.py": "TOOLS = 'C:\\\\tools\\\\bin'\n",
        "mac.py": "CACHE = '/Users/developer/Library/Caches/tool'\n",
        "unc.py": "SHARE = r'\\\\\\\\fileserver\\\\share\\\\tool'\n",
        "home.py": "DATA = '~/data/project'\n",
        "json_like.py": 'ESCAPED = "C:\\\\\\\\Users\\\\\\\\developer\\\\\\\\tmp"\n',
        "quoted.py": 'PROGRAM = "C:\\\\Program Files\\\\Tool\\\\bin"\n',
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=files) as client:
        _, report = scan_once(client)
    rules = _rules(report)
    assert rules["PTH-001"]["status"] == "FAIL"
    assert rules["PTH-002"]["status"] == "FAIL"
    assert rules["PTH-004"]["status"] == "FAIL"
    assert rules["PTH-005"]["status"] == "FAIL"

    windows = _findings(report, "PTH-001")
    profile = [f for f in windows if "Users" in str(f["evidence"])]
    drive = [f for f in windows if "tools" in str(f["evidence"])]
    assert profile and profile[0]["severity"] == "HIGH"
    assert drive and drive[0]["severity"] == "MEDIUM"


# ---------------------------------------------------------------------------
# Secrets (SEC) / cross-engine de-duplication
# ---------------------------------------------------------------------------
def test_placeholders_and_environment_references_are_not_findings(tmp_path):
    files = {
        "README.md": "# Env\n\n## Installation\n\npip install -r requirements.txt\n",
        "requirements.txt": "requests==2.32.0\n",
        ".env.example": "OPENAI_API_KEY=<your-api-key>\nDATABASE_URL=postgresql://user:password@host/db\n",
        "app.py": (
            "import os\n"
            "API_KEY = os.environ['OPENAI_API_KEY']\n"
            "PASSWORD = os.getenv('DB_PASSWORD', '')\n"
            "TOKEN = '${GITHUB_TOKEN}'\n"
        ),
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=files) as client:
        _, report = scan_once(client)
    secret_findings = [f for f in report["findings"] if f["rule_id"].startswith("SEC-")]
    assert secret_findings == []


def test_real_looking_secret_in_tests_is_downgraded_not_dropped(tmp_path):
    key = "AKIA" + "QWERTYUIOPASDFGH"
    files = {
        "README.md": "# Tests\n\n## Installation\n\npip install -r requirements.txt\n",
        "requirements.txt": "requests==2.32.0\n",
        "tests/test_aws.py": f"AWS_KEY = '{key}'\n",
    }
    settings = make_settings(tmp_path)
    with running_app(settings, files=files) as client:
        _, report = scan_once(client)
    findings = [f for f in report["findings"] if f["rule_id"] == "SEC-003"]
    assert findings, "test files must not be silently skipped"
    assert findings[0]["confidence"] == "MEDIUM"
    assert findings[0]["severity"] == "CRITICAL"


def test_gitleaks_and_custom_rule_merge_into_one_finding(tmp_path):
    settings = make_settings(tmp_path)
    with running_app(settings, files=SECRETS_REPO) as client:
        _, report = scan_once(client)
    merged = [finding for finding in report["findings"] if len(finding["sources"]) > 1]
    assert merged, [(f["rule_id"], f["sources"]) for f in report["findings"]]
    assert any(
        "GITLEAKS" in finding["sources"] and "CUSTOM_RULE" in finding["sources"]
        for finding in merged
    )
    # Cross-engine duplication must not inflate the risk count.
    fingerprints = [finding["fingerprint"] for finding in report["findings"]]
    assert len(fingerprints) == len(set(fingerprints))
