"""CMP-001 … CMP-003: README presence and install/run instructions."""

from __future__ import annotations

import pytest

from app.domain.enums import RuleStatus
from app.domain.scanners.completeness import CompletenessScanner
from tests.unit.scanners_technology.repo_fixture import (
    build_repo,
    context_for,
    findings_for,
    rule_statuses,
)

PYTHON_APP = {"requirements.txt": "fastapi\n", "app/main.py": "app = object()\n"}

BILINGUAL_README = """# Example service

## Installation

```bash
pip install -r requirements.txt
```

## Run

```bash
python app/main.py
```
"""

CHINESE_README = """# 示例服务

## 安装

```bash
pip install -r requirements.txt
```

## 运行

```bash
python app/main.py
```
"""


def scan(files: dict[str, str], **kwargs):
    repo = build_repo(files, **kwargs)
    return CompletenessScanner().scan(context_for(repo))


@pytest.mark.parametrize(
    "readme_name",
    ["README.md", "readme.md", "README.rst", "README.txt", "README", "README.zh-CN.md"],
)
def test_readme_variants_are_accepted(readme_name: str) -> None:
    files = {**PYTHON_APP, readme_name: BILINGUAL_README}
    result = scan(files)
    assert rule_statuses(result)["CMP-001"] is RuleStatus.PASS


def test_missing_readme_fails_cmp_001_with_empty_evidence_path() -> None:
    result = scan(dict(PYTHON_APP))
    statuses = rule_statuses(result)
    assert statuses["CMP-001"] is RuleStatus.FAIL

    findings = findings_for(result, "CMP-001")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity.value == "HIGH"
    assert len(finding.fingerprint) == 32
    assert finding.evidence[0].file_path is None
    assert finding.evidence[0].start_line is None
    assert finding.evidence[0].snippet is None
    assert "README" in finding.title


def test_missing_readme_makes_content_rules_not_applicable() -> None:
    result = scan(dict(PYTHON_APP))
    statuses = rule_statuses(result)
    assert statuses["CMP-002"] is RuleStatus.NOT_APPLICABLE
    assert statuses["CMP-003"] is RuleStatus.NOT_APPLICABLE
    assert result.status.value == "success"


def test_english_readme_install_and_run_pass() -> None:
    result = scan({**PYTHON_APP, "README.md": BILINGUAL_README})
    statuses = rule_statuses(result)
    assert statuses["CMP-002"] is RuleStatus.PASS
    assert statuses["CMP-003"] is RuleStatus.PASS


def test_chinese_readme_install_and_run_pass() -> None:
    result = scan({**PYTHON_APP, "README.md": CHINESE_README})
    statuses = rule_statuses(result)
    assert statuses["CMP-002"] is RuleStatus.PASS
    assert statuses["CMP-003"] is RuleStatus.PASS


def test_missing_install_and_run_sections_fail() -> None:
    readme = "# Demo\n\nThis repository only has prose.\n\n## Notes\n\nNothing else.\n"
    result = scan({**PYTHON_APP, "README.md": readme})
    statuses = rule_statuses(result)
    assert statuses["CMP-002"] is RuleStatus.FAIL
    assert statuses["CMP-003"] is RuleStatus.FAIL
    assert findings_for(result, "CMP-002")[0].evidence[0].file_path == "README.md"


def test_empty_headings_do_not_count_as_instructions() -> None:
    readme = "# Demo\n\n## Installation\n\n## Usage\n"
    result = scan({**PYTHON_APP, "README.md": readme})
    statuses = rule_statuses(result)
    assert statuses["CMP-002"] is RuleStatus.FAIL
    assert statuses["CMP-003"] is RuleStatus.FAIL


def test_prose_mention_is_not_installation_instructions() -> None:
    readme = (
        "# Demo\n\nThis service was installed in 2020 and is still running in production.\n"
        "It has been used by many teams.\n"
    )
    result = scan({**PYTHON_APP, "README.md": readme})
    statuses = rule_statuses(result)
    assert statuses["CMP-002"] is RuleStatus.FAIL
    assert statuses["CMP-003"] is RuleStatus.FAIL


def test_readme_under_docs_directory_is_accepted() -> None:
    result = scan({**PYTHON_APP, "docs/README.md": BILINGUAL_README})
    assert rule_statuses(result)["CMP-001"] is RuleStatus.PASS


def test_node_readme_with_npm_commands_passes() -> None:
    repo = {
        "package.json": '{"name": "web", "scripts": {"start": "node index.js"}}',
        "index.js": "console.log('hi');\n",
        "README.md": "# Web\n\n## Setup\n\n```bash\nnpm ci\n```\n\n## Usage\n\n```bash\nnpm start\n```\n",
    }
    result = scan(repo)
    statuses = rule_statuses(result)
    assert statuses["CMP-002"] is RuleStatus.PASS
    assert statuses["CMP-003"] is RuleStatus.PASS


def test_java_readme_with_maven_commands_passes() -> None:
    repo = {
        "pom.xml": "<project><artifactId>demo</artifactId><packaging>jar</packaging></project>",
        "src/main/java/demo/Main.java": "public class Main { public static void main(String[] a) {} }",
        "README.md": (
            "# Demo\n\n## Build\n\nmvn clean package\n\n## Run\n\njava -jar target/demo.jar\n"
        ),
    }
    result = scan(repo)
    statuses = rule_statuses(result)
    assert statuses["CMP-002"] is RuleStatus.PASS
    assert statuses["CMP-003"] is RuleStatus.PASS
