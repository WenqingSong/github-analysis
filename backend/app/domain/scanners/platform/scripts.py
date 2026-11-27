"""Windows script discovery and cross-platform context (PLT-001 … PLT-004).

Extension alone never condemns a script: a ``.ps1`` that declares PowerShell 7
(``#Requires -Version 7``, a ``pwsh`` shebang, ``$PSVersionTable``) or a
repository whose README documents ``pwsh`` is reported as cross-platform
capable.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from app.domain.models.snapshot import FileEntry
from app.domain.scanners.technology.support import extension

WINDOWS_SCRIPT_EXTENSIONS: Final[dict[str, str]] = {
    ".bat": "bat",
    ".cmd": "cmd",
    ".ps1": "ps1",
    ".vbs": "vbs",
}

POSIX_SCRIPT_EXTENSIONS: Final[frozenset[str]] = frozenset({".sh", ".bash", ".zsh"})

_POWERSHELL7_RE: Final[re.Pattern[str]] = re.compile(
    r"^#!.*\bpwsh\b"
    r"|#Requires\s+-Version\s+7"
    r"|\$PSVersionTable\.PSVersion\.Major\s+-ge\s+7"
    r"|\$IsWindows",
    re.IGNORECASE | re.MULTILINE,
)

_CROSS_PLATFORM_HINT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:pwsh|powershell\s*(?:7|core))\b"
    r"|\b(?:linux|macos|mac\s?os|cross[ -]platform|posix)\b"
    r"|跨平台|多平台",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ScriptRecord:
    path: str
    line_count: int
    cross_platform: bool = False


@dataclass(frozen=True, slots=True)
class ScriptInventory:
    """Scripts grouped by extension plus the context used to grade them."""

    bat: tuple[ScriptRecord, ...] = ()
    cmd: tuple[ScriptRecord, ...] = ()
    ps1: tuple[ScriptRecord, ...] = ()
    vbs: tuple[ScriptRecord, ...] = ()
    posix: tuple[str, ...] = ()
    has_container: bool = False
    has_makefile: bool = False
    has_procfile: bool = False
    has_start_script: bool = False
    readme_cross_platform_hint: bool = False

    @property
    def windows_scripts(self) -> tuple[ScriptRecord, ...]:
        return (*self.bat, *self.cmd, *self.ps1, *self.vbs)

    @property
    def has_posix_alternative(self) -> bool:
        return bool(
            self.posix
            or self.has_container
            or self.has_makefile
            or self.has_procfile
            or self.has_start_script
        )

    @property
    def windows_only_automation(self) -> bool:
        """True when the only automation surface is a Windows script."""
        return bool(self.windows_scripts) and not self.has_posix_alternative


def is_cross_platform_powershell(text: str) -> bool:
    return bool(_POWERSHELL7_RE.search(text))


def mentions_cross_platform(text: str) -> bool:
    return bool(_CROSS_PLATFORM_HINT_RE.search(text))


def collect_scripts(
    entries: Sequence[FileEntry],
    *,
    read: Callable[[str], str | None],
    max_reads: int = 60,
    readme_cross_platform_hint: bool = False,
) -> ScriptInventory:
    """Group scripts by kind and probe ``.ps1`` files for PowerShell 7 support."""
    buckets: dict[str, list[ScriptRecord]] = {"bat": [], "cmd": [], "ps1": [], "vbs": []}
    posix: list[str] = []
    reads = 0

    for entry in entries:
        suffix = extension(entry.path)
        key = WINDOWS_SCRIPT_EXTENSIONS.get(suffix)
        if key is None:
            if suffix in POSIX_SCRIPT_EXTENSIONS:
                posix.append(entry.path)
            continue
        cross_platform = False
        if key == "ps1":
            text: str | None = None
            if not readme_cross_platform_hint and reads < max_reads:
                reads += 1
                text = read(entry.path)
            cross_platform = readme_cross_platform_hint or (
                text is not None and is_cross_platform_powershell(text)
            )
        buckets[key].append(
            ScriptRecord(
                path=entry.path,
                line_count=entry.line_count or 0,
                cross_platform=cross_platform,
            )
        )

    return ScriptInventory(
        bat=tuple(buckets["bat"]),
        cmd=tuple(buckets["cmd"]),
        ps1=tuple(buckets["ps1"]),
        vbs=tuple(buckets["vbs"]),
        posix=tuple(sorted(posix)),
        readme_cross_platform_hint=readme_cross_platform_hint,
    )


def script_paths(records: Iterable[ScriptRecord]) -> tuple[str, ...]:
    return tuple(record.path for record in records)


__all__ = [
    "POSIX_SCRIPT_EXTENSIONS",
    "WINDOWS_SCRIPT_EXTENSIONS",
    "ScriptInventory",
    "ScriptRecord",
    "collect_scripts",
    "is_cross_platform_powershell",
    "mentions_cross_platform",
    "script_paths",
]
