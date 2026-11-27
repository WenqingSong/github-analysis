"""Portability dimension (BE-04): hardcoded absolute path detection."""

from app.domain.scanners.portability.patterns import (
    ALL_RULES,
    PTH_ENV_BOUND,
    PTH_LINUX_HOME,
    PTH_MACOS_HOME,
    PTH_UNC,
    PTH_WINDOWS,
    PathHit,
    PathRule,
    iter_path_hits,
)
from app.domain.scanners.portability.scanner import (
    SCANNER_ID,
    SCANNER_VERSION,
    FileKind,
    PortabilityScanner,
    classify_path,
    code_prefix_end,
    dockerfile_instruction,
)

__all__ = [
    "ALL_RULES",
    "PTH_ENV_BOUND",
    "PTH_LINUX_HOME",
    "PTH_MACOS_HOME",
    "PTH_UNC",
    "PTH_WINDOWS",
    "SCANNER_ID",
    "SCANNER_VERSION",
    "FileKind",
    "PathHit",
    "PathRule",
    "PortabilityScanner",
    "classify_path",
    "code_prefix_end",
    "dockerfile_instruction",
    "iter_path_hits",
]
