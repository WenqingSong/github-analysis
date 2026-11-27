"""Frozen rule metadata for PLT-001 … PLT-006.

Base severities are the *typical* grade; each finding may lower (cross-platform
evidence) or raise (the Windows path is the only automation) the effective
severity, and ``RuleResult`` reports the highest severity of its findings.
"""

from __future__ import annotations

from typing import Final

from app.domain.enums import Confidence, Severity
from app.domain.scanners.technology.support import RuleDefinition

PLT_001_WINDOWS_BATCH: Final[RuleDefinition] = RuleDefinition(
    rule_id="PLT-001",
    title="Windows batch script (.bat) present",
    severity=Severity.LOW,
    confidence=Confidence.HIGH,
    remediation=(
        "Provide an equivalent POSIX entry script (or a Docker/Compose entry) next to the "
        ".bat file, or port the automation to a cross-platform runner."
    ),
)

PLT_002_WINDOWS_CMD: Final[RuleDefinition] = RuleDefinition(
    rule_id="PLT-002",
    title="Windows command script (.cmd) present",
    severity=Severity.LOW,
    confidence=Confidence.HIGH,
    remediation=(
        "Provide an equivalent POSIX entry script (or a Docker/Compose entry) next to the "
        ".cmd file, or port the automation to a cross-platform runner."
    ),
)

PLT_003_POWERSHELL_SCRIPT: Final[RuleDefinition] = RuleDefinition(
    rule_id="PLT-003",
    title="PowerShell script (.ps1) present",
    severity=Severity.LOW,
    confidence=Confidence.MEDIUM,
    remediation=(
        "Keep the script if the project targets PowerShell 7 (pwsh) which runs on Linux and "
        "macOS; otherwise add a POSIX equivalent so the workflow is not Windows-only."
    ),
)

PLT_004_VBSCRIPT: Final[RuleDefinition] = RuleDefinition(
    rule_id="PLT-004",
    title="VBScript (.vbs) present",
    severity=Severity.MEDIUM,
    confidence=Confidence.HIGH,
    remediation=(
        "VBScript only runs on the Windows Script Host. Replace it with a Python/shell "
        "script or a PowerShell 7 script that also runs on Linux and macOS."
    ),
)

PLT_005_WINDOWS_COMMANDS: Final[RuleDefinition] = RuleDefinition(
    rule_id="PLT-005",
    title="Windows-only commands used in automation",
    severity=Severity.MEDIUM,
    confidence=Confidence.HIGH,
    remediation=(
        "Replace Windows-only commands (taskkill, xcopy, robocopy, cmd.exe, %APPDATA%, …) "
        "with portable equivalents or isolate them behind an OS check."
    ),
)

PLT_006_WINDOWS_DEPENDENCIES: Final[RuleDefinition] = RuleDefinition(
    rule_id="PLT-006",
    title="Windows-only dependency or system interface",
    severity=Severity.MEDIUM,
    confidence=Confidence.HIGH,
    remediation=(
        "Guard Windows-only dependencies behind an optional extra / platform marker "
        "(e.g. 'pywin32; sys_platform == \"win32\"', [target.'cfg(windows)'.dependencies]) "
        "or provide a portable alternative."
    ),
)

ALL_PLATFORM_RULES: Final[tuple[RuleDefinition, ...]] = (
    PLT_001_WINDOWS_BATCH,
    PLT_002_WINDOWS_CMD,
    PLT_003_POWERSHELL_SCRIPT,
    PLT_004_VBSCRIPT,
    PLT_005_WINDOWS_COMMANDS,
    PLT_006_WINDOWS_DEPENDENCIES,
)

__all__ = [
    "ALL_PLATFORM_RULES",
    "PLT_001_WINDOWS_BATCH",
    "PLT_002_WINDOWS_CMD",
    "PLT_003_POWERSHELL_SCRIPT",
    "PLT_004_VBSCRIPT",
    "PLT_005_WINDOWS_COMMANDS",
    "PLT_006_WINDOWS_DEPENDENCIES",
]
