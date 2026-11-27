"""CMP-004 … CMP-006: manifests, entry points and environment docs."""

from __future__ import annotations

from app.domain.enums import RuleStatus
from app.domain.scanners.completeness import CompletenessScanner
from tests.unit.scanners_technology.repo_fixture import (
    build_repo,
    context_for,
    findings_for,
    rule_statuses,
)

README = (
    "# Service\n\n## Install\n\n```bash\npip install -r requirements.txt\n```\n\n"
    "## Run\n\n```bash\npython app/main.py\n```\n"
)


def scan(files: dict[str, str], **kwargs):
    repo = build_repo(files, **kwargs)
    return CompletenessScanner().scan(context_for(repo))


def test_dependency_manifest_present_passes_cmp_004() -> None:
    result = scan({"README.md": README, "requirements.txt": "fastapi\n", "app/main.py": "x = 1\n"})
    assert rule_statuses(result)["CMP-004"] is RuleStatus.PASS


def test_missing_dependency_manifest_fails_cmp_004() -> None:
    result = scan({"README.md": README, "src/core.py": "def run():\n    return 1\n"})
    statuses = rule_statuses(result)
    assert statuses["CMP-004"] is RuleStatus.FAIL
    finding = findings_for(result, "CMP-004")[0]
    assert "Python" in finding.description
    assert finding.evidence[0].file_path is None


def test_unparsable_manifest_is_not_a_pass() -> None:
    result = scan(
        {
            "README.md": README,
            "package.json": '{"name": "broken",',
            "index.js": "console.log('x');\n",
        }
    )
    assert rule_statuses(result)["CMP-004"] is RuleStatus.NOT_EVALUATED
    assert result.status.value == "partial"
    assert any(diagnostic.code == "BE03-MANIFEST-UNPARSABLE" for diagnostic in result.diagnostics)
    assert result.coverage.engine_statuses["builtin"].value == "DEGRADED"


def test_monorepo_member_without_manifest_fails() -> None:
    result = scan(
        {
            "README.md": "# Workspace\n",
            "packages/web/package.json": '{"name": "web", "main": "index.js"}',
            "packages/web/index.js": "module.exports = {};\n",
            "packages/api/core.py": "x = 1\n",
            "packages/api/utils.py": "y = 2\n",
        }
    )
    statuses = rule_statuses(result)
    assert statuses["CMP-004"] is RuleStatus.FAIL
    findings = findings_for(result, "CMP-004")
    assert len(findings) == 1
    assert "packages/api" in findings[0].description
    assert "Python" in findings[0].description


def test_missing_startup_entry_fails_cmp_005() -> None:
    result = scan(
        {
            "README.md": README,
            "requirements.txt": "fastapi\n",
            "src/core.py": "def helper():\n    return 1\n",
        }
    )
    statuses = rule_statuses(result)
    assert statuses["CMP-005"] is RuleStatus.FAIL
    finding = findings_for(result, "CMP-005")[0]
    assert finding.severity.value == "MEDIUM"
    assert finding.evidence[0].file_path is None


def test_dockerfile_cmd_counts_as_entrypoint() -> None:
    result = scan(
        {
            "README.md": README,
            "requirements.txt": "fastapi\n",
            "app/core.py": "def helper():\n    return 1\n",
            "Dockerfile": 'FROM python:3.12-slim\nCMD ["python", "-m", "app"]\n',
        }
    )
    assert rule_statuses(result)["CMP-005"] is RuleStatus.PASS


def test_makefile_run_target_counts_as_entrypoint() -> None:
    result = scan(
        {
            "README.md": README,
            "requirements.txt": "fastapi\n",
            "app/core.py": "def helper():\n    return 1\n",
            "Makefile": "install:\n\tpip install -r requirements.txt\n\nrun:\n\tpython -m app\n",
        }
    )
    assert rule_statuses(result)["CMP-005"] is RuleStatus.PASS


def test_library_project_marks_startup_rules_not_applicable() -> None:
    result = scan(
        {
            "pyproject.toml": (
                '[project]\nname = "mylib"\nversion = "0.1.0"\ndependencies = ["attrs"]\n'
            ),
            "src/mylib/__init__.py": "\n",
            "src/mylib/core.py": "def add(a, b):\n    return a + b\n",
        }
    )
    statuses = rule_statuses(result)
    assert statuses["CMP-003"] is RuleStatus.NOT_APPLICABLE
    assert statuses["CMP-005"] is RuleStatus.NOT_APPLICABLE
    assert statuses["CMP-004"] is RuleStatus.PASS


def test_node_library_marks_startup_rules_not_applicable() -> None:
    result = scan(
        {
            "package.json": '{"name": "mylib", "main": "index.js"}',
            "index.js": "module.exports = { add: (a, b) => a + b };\n",
        }
    )
    statuses = rule_statuses(result)
    assert statuses["CMP-003"] is RuleStatus.NOT_APPLICABLE
    assert statuses["CMP-005"] is RuleStatus.NOT_APPLICABLE
    assert statuses["CMP-004"] is RuleStatus.PASS
    assert "CMP-005" not in {finding.rule_id for finding in result.findings}


def test_rust_library_without_lib_section_is_not_penalised_for_startup() -> None:
    result = scan(
        {
            "Cargo.toml": '[package]\nname = "mylib"\nversion = "0.1.0"\n',
            "src/lib.rs": "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        }
    )
    statuses = rule_statuses(result)
    assert statuses["CMP-005"] is RuleStatus.NOT_APPLICABLE
    assert "CMP-005" not in {finding.rule_id for finding in result.findings}
    assert {finding.rule_id for finding in result.findings} == {"CMP-001"}


def test_documentation_only_repository_is_not_penalised() -> None:
    result = scan({"README.md": "# Handbook\n", "docs/guide.md": "# Guide\n"})
    statuses = rule_statuses(result)
    assert statuses["CMP-001"] is RuleStatus.PASS
    for rule_id in ("CMP-002", "CMP-003", "CMP-004", "CMP-005", "CMP-006"):
        assert statuses[rule_id] is RuleStatus.NOT_APPLICABLE
    assert result.findings == ()


def test_environment_dependency_without_docs_fails_cmp_006() -> None:
    result = scan(
        {
            "README.md": README,
            "requirements.txt": "fastapi\npython-dotenv\n",
            "app/main.py": "import os\n\nTOKEN = os.environ['API_TOKEN']\n",
        }
    )
    statuses = rule_statuses(result)
    assert statuses["CMP-006"] is RuleStatus.FAIL
    finding = findings_for(result, "CMP-006")[0]
    assert finding.severity.value == "LOW"
    assert any(
        "os.environ" in (item.snippet or "") or item.file_path == "app/main.py"
        for item in finding.evidence
    )


def test_env_example_documents_configuration() -> None:
    result = scan(
        {
            "README.md": README,
            "requirements.txt": "fastapi\npython-dotenv\n",
            "app/main.py": "import os\n\nTOKEN = os.environ['API_TOKEN']\n",
            ".env.example": "API_TOKEN=\n",
        }
    )
    assert rule_statuses(result)["CMP-006"] is RuleStatus.PASS


def test_readme_configuration_section_documents_configuration() -> None:
    readme = README + "\n## Configuration\n\nSet `API_TOKEN` before starting.\n"
    result = scan(
        {
            "README.md": readme,
            "requirements.txt": "fastapi\n",
            "app/main.py": "import os\n\nTOKEN = os.environ['API_TOKEN']\n",
        }
    )
    assert rule_statuses(result)["CMP-006"] is RuleStatus.PASS


def test_no_environment_dependency_is_not_applicable() -> None:
    result = scan({"README.md": README, "requirements.txt": "fastapi\n", "app/main.py": "x = 1\n"})
    assert rule_statuses(result)["CMP-006"] is RuleStatus.NOT_APPLICABLE


def test_compose_environment_documents_configuration() -> None:
    result = scan(
        {
            "README.md": README,
            "docker-compose.yml": (
                "services:\n  api:\n    build: .\n    environment:\n      - API_TOKEN=dev\n"
            ),
            "Dockerfile": 'FROM python:3.12-slim\nCMD ["python", "-m", "app"]\n',
        }
    )
    # The compose file itself documents the variable names, so CMP-006 passes.
    assert rule_statuses(result)["CMP-006"] is RuleStatus.PASS
