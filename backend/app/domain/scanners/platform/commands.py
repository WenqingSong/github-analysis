"""Windows-only command detection (PLT-005).

Matching is deliberately narrow to avoid the classic false positives:

* only *automation surfaces* are scanned (scripts, Dockerfile/compose, Makefile,
  Procfile, CI YAML and entrypoint-shaped sources);
* in source files a Windows command only counts when the same line uses a
  process-spawning API (``os.system``, ``subprocess``, ``child_process``, …);
* ``.sln`` files, bare backslashes and dependency names containing "win" are
  not commands and are never matched here (the ``darwin``/``winter`` traps are
  covered by the tests).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from app.domain.enums import ManifestKind
from app.domain.scanners.technology.markers import classify_manifest
from app.domain.scanners.technology.support import basename, extension, normalize_path

from .scripts import POSIX_SCRIPT_EXTENSIONS, WINDOWS_SCRIPT_EXTENSIONS


@dataclass(frozen=True, slots=True)
class CommandPattern:
    key: str
    regex: re.Pattern[str]
    description: str


@dataclass(frozen=True, slots=True)
class CommandHit:
    path: str
    line: int
    key: str
    description: str
    snippet: str
    matched: str = ""


COMMAND_PATTERNS: Final[tuple[CommandPattern, ...]] = (
    CommandPattern("taskkill", re.compile(r"\btaskkill(?:\.exe)?\b", re.I), "taskkill"),
    CommandPattern("xcopy", re.compile(r"\bxcopy(?:\.exe)?\b", re.I), "xcopy"),
    CommandPattern("robocopy", re.compile(r"\brobocopy(?:\.exe)?\b", re.I), "robocopy"),
    CommandPattern(
        "cmd.exe",
        re.compile(r"\bcmd(?:\.exe)?\s+/[ck]\b|\bcmd\.exe\b", re.I),
        "cmd.exe",
    ),
    CommandPattern(
        "powershell",
        re.compile(r"\bpowershell(?:\.exe)?\s+-(?:command|file|executionpolicy|noprofile)\b", re.I),
        "powershell.exe invocation",
    ),
    CommandPattern("schtasks", re.compile(r"\bschtasks(?:\.exe)?\b", re.I), "schtasks"),
    CommandPattern("wmic", re.compile(r"\bwmic(?:\.exe)?\b", re.I), "wmic"),
    CommandPattern(
        "reg",
        re.compile(r"\breg(?:\.exe)?\s+(?:add|query|delete|import|export)\b", re.I),
        "reg.exe",
    ),
    CommandPattern(
        "net",
        re.compile(r"\bnet(?:\.exe)?\s+(?:start|stop|use|share|user)\b", re.I),
        "net.exe",
    ),
    CommandPattern(
        "sc",
        re.compile(r"\bsc(?:\.exe)?\s+(?:create|delete|config|start|stop)\b", re.I),
        "sc.exe",
    ),
    CommandPattern("setlocal", re.compile(r"\bsetlocal\b", re.I), "setlocal"),
    CommandPattern("percent-dp0", re.compile(r"%~dp0", re.I), "%~dp0 script directory"),
    CommandPattern(
        "windows-env",
        re.compile(
            r"%(?:APPDATA|LOCALAPPDATA|USERPROFILE|TEMP|TMP|ProgramFiles(?:\(x86\))?|SystemRoot"
            r"|COMSPEC|HOMEPATH|USERNAME|ERRORLEVEL|CD)%",
            re.I,
        ),
        "Windows %VAR% environment variable",
    ),
    CommandPattern("del-flags", re.compile(r"\bdel\s+/[fqsa]\b", re.I), "del /f"),
    CommandPattern("copy-flags", re.compile(r"\bcopy\s+/[yb]\b", re.I), "copy /y"),
    CommandPattern("move-flags", re.compile(r"\bmove\s+/[yb]\b", re.I), "move /y"),
    CommandPattern("dir-flags", re.compile(r"\bdir\s+/[bswa]\b", re.I), "dir /b"),
    CommandPattern("attrib", re.compile(r"\battrib\s+[+-]", re.I), "attrib"),
    CommandPattern("icacls", re.compile(r"\bicacls\b", re.I), "icacls"),
    CommandPattern("cscript", re.compile(r"\bcscript(?:\.exe)?\b", re.I), "cscript"),
    CommandPattern("wscript", re.compile(r"\bwscript(?:\.exe)?\b", re.I), "wscript"),
    CommandPattern("rundll32", re.compile(r"\brundll32(?:\.exe)?\b", re.I), "rundll32"),
    CommandPattern("msiexec", re.compile(r"\bmsiexec(?:\.exe)?\b", re.I), "msiexec"),
    CommandPattern("chcp", re.compile(r"\bchcp\s+\d+", re.I), "chcp"),
    CommandPattern("pause-nul", re.compile(r"\bpause\s*>\s*nul\b", re.I), "pause >nul"),
    CommandPattern("start-wait", re.compile(r"\bstart\s+/wait\b", re.I), "start /wait"),
)

_SPAWN_API_RE: Final[re.Pattern[str]] = re.compile(
    r"os\.system|subprocess|Popen|check_output|check_call|os\.spawn"
    r"|child_process|execSync|spawnSync|execFileSync|spawn\(|exec\("
    r"|Runtime\.getRuntime|ProcessBuilder|exec\.Command|system\(|shell\s*=\s*True",
    re.IGNORECASE,
)

_SOURCE_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".java",
        ".kt",
        ".go",
        ".rs",
        ".cs",
        ".php",
        ".rb",
    }
)

_AUTOMATION_NAME_RE: Final[re.Pattern[str]] = re.compile(
    r"(main|app|cli|run|start|serve|manage|setup|install|deploy|build|tool|script|exec"
    r"|shell|command|service|platform|windows|win32|index|server|config|settings)",
    re.IGNORECASE,
)

_CI_FILENAMES: Final[frozenset[str]] = frozenset(
    {
        ".gitlab-ci.yml",
        ".travis.yml",
        "appveyor.yml",
        "azure-pipelines.yml",
        "bitbucket-pipelines.yml",
    }
)


# ---------------------------------------------------------------------------
# Surface classification
# ---------------------------------------------------------------------------
def is_command_surface(path: str) -> bool:
    """True when a file may legitimately contain shell/automation commands."""
    normalized = normalize_path(path)
    name = basename(normalized).lower()
    suffix = extension(normalized)

    if suffix in WINDOWS_SCRIPT_EXTENSIONS or suffix in POSIX_SCRIPT_EXTENSIONS:
        return True
    if name in {"makefile", "gnumakefile", "procfile"}:
        return True
    marker = classify_manifest(name)
    if marker is not None and marker.kind in {
        ManifestKind.DOCKERFILE,
        ManifestKind.COMPOSE,
        ManifestKind.PACKAGE_JSON,
    }:
        return True
    if suffix in {".yml", ".yaml"}:
        return _is_ci_surface(normalized)
    if suffix in _SOURCE_EXTENSIONS:
        return _AUTOMATION_NAME_RE.search(name.rsplit(".", 1)[0]) is not None
    return False


def _is_ci_surface(path: str) -> bool:
    lowered = normalize_path(path).lower()
    name = basename(lowered)
    if name in _CI_FILENAMES:
        return True
    return "/.github/workflows/" in f"/{lowered}" or lowered.startswith(".github/workflows/")


def _requires_spawn_context(path: str) -> bool:
    """Source code only counts when the same line spawns a process."""
    return extension(path) in _SOURCE_EXTENSIONS


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------
def scan_commands(path: str, text: str) -> tuple[CommandHit, ...]:
    """Return Windows command hits for one file (empty when not a surface)."""
    if not is_command_surface(path):
        return ()
    requires_spawn = _requires_spawn_context(path)
    hits: list[CommandHit] = []
    seen: set[tuple[str, int]] = set()

    for index, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("#", "::", "rem ", "REM ", "//")):
            continue
        if requires_spawn and not _SPAWN_API_RE.search(line):
            continue
        for pattern in COMMAND_PATTERNS:
            match = pattern.regex.search(line)
            if match is None:
                continue
            identity = (pattern.key, index)
            if identity in seen:
                continue
            seen.add(identity)
            hits.append(
                CommandHit(
                    path=normalize_path(path),
                    line=index,
                    key=pattern.key,
                    description=pattern.description,
                    snippet=line[:300],
                    matched=match.group(0)[:80],
                )
            )
    return tuple(hits)


__all__ = [
    "COMMAND_PATTERNS",
    "CommandHit",
    "CommandPattern",
    "is_command_surface",
    "scan_commands",
]
