"""Frozen rule metadata for CMP-001 … CMP-006.

Severity choices are intentionally graded: a missing README or a missing
dependency manifest breaks onboarding, while undocumented environment variables
are a maintenance concern.
"""

from __future__ import annotations

from typing import Final

from app.domain.enums import Confidence, Severity
from app.domain.scanners.technology.support import RuleDefinition

CMP_001_MISSING_README: Final[RuleDefinition] = RuleDefinition(
    rule_id="CMP-001",
    title="README file is missing",
    severity=Severity.HIGH,
    confidence=Confidence.HIGH,
    remediation=(
        "Add a README.md at the repository root describing the project purpose, "
        "installation, usage and configuration."
    ),
)

CMP_002_MISSING_INSTALL_DOCS: Final[RuleDefinition] = RuleDefinition(
    rule_id="CMP-002",
    title="README does not explain installation or dependencies",
    severity=Severity.MEDIUM,
    confidence=Confidence.HIGH,
    remediation=(
        "Document dependency installation (for example 'pip install -r requirements.txt' "
        "or 'npm install') in an Installation / 安装 section of the README."
    ),
)

CMP_003_MISSING_RUN_DOCS: Final[RuleDefinition] = RuleDefinition(
    rule_id="CMP-003",
    title="README does not explain how to run the project",
    severity=Severity.MEDIUM,
    confidence=Confidence.HIGH,
    remediation=(
        "Add a Usage / Run / 运行 section with the exact command that starts the "
        "application or executes the main workflow."
    ),
)

CMP_004_MISSING_MANIFEST: Final[RuleDefinition] = RuleDefinition(
    rule_id="CMP-004",
    title="Dependency manifest is missing for a detected ecosystem",
    severity=Severity.HIGH,
    confidence=Confidence.HIGH,
    remediation=(
        "Commit the dependency manifest of the detected ecosystem (requirements.txt, "
        "pyproject.toml, package.json, pom.xml/build.gradle, go.mod, Cargo.toml or *.csproj)."
    ),
)

CMP_005_MISSING_ENTRYPOINT: Final[RuleDefinition] = RuleDefinition(
    rule_id="CMP-005",
    title="No startup entry point could be identified",
    severity=Severity.MEDIUM,
    confidence=Confidence.MEDIUM,
    remediation=(
        "Provide a real entry point: a start/dev script in package.json, a main module, "
        "a Maven/Gradle run configuration, a Go main package, a Rust binary, a .NET "
        "executable project, or a Dockerfile CMD/ENTRYPOINT."
    ),
)

CMP_006_MISSING_ENVIRONMENT_DOCS: Final[RuleDefinition] = RuleDefinition(
    rule_id="CMP-006",
    title="Required environment configuration is not documented",
    severity=Severity.LOW,
    confidence=Confidence.MEDIUM,
    remediation=(
        "Document the required environment variables and external services, and commit "
        "an .env.example (variable names only, never real secrets)."
    ),
)

ALL_COMPLETENESS_RULES: Final[tuple[RuleDefinition, ...]] = (
    CMP_001_MISSING_README,
    CMP_002_MISSING_INSTALL_DOCS,
    CMP_003_MISSING_RUN_DOCS,
    CMP_004_MISSING_MANIFEST,
    CMP_005_MISSING_ENTRYPOINT,
    CMP_006_MISSING_ENVIRONMENT_DOCS,
)

__all__ = [
    "ALL_COMPLETENESS_RULES",
    "CMP_001_MISSING_README",
    "CMP_002_MISSING_INSTALL_DOCS",
    "CMP_003_MISSING_RUN_DOCS",
    "CMP_004_MISSING_MANIFEST",
    "CMP_005_MISSING_ENTRYPOINT",
    "CMP_006_MISSING_ENVIRONMENT_DOCS",
]
