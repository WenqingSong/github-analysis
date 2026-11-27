"""Windows-only dependencies and system interfaces (PLT-006).

Matching uses curated per-ecosystem name tables, never a "contains win"
substring: ``darwin``, ``window``, ``winter`` and ``winning`` are not Windows
bindings, while ``windows-sys`` and ``pywin32`` are.

Optional/gated declarations (``optional = true``, ``sys_platform == "win32"``,
``[target.'cfg(windows)'.dependencies]``, ``net8.0;net8.0-windows`` multi-target)
are graded as optional rather than mandatory.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from app.domain.enums import Ecosystem, ManifestKind
from app.domain.scanners.technology.manifests import ParsedManifest
from app.domain.scanners.technology.support import extension, normalize_path

#: Names that only work on Windows, per ecosystem.
WINDOWS_DEPENDENCIES: Final[dict[Ecosystem, frozenset[str]]] = {
    Ecosystem.PYTHON: frozenset(
        {
            "comtypes",
            "msvcrt",
            "pywin32",
            "pywin32-ctypes",
            "pypiwin32",
            "pythoncom",
            "pywinauto",
            "pywin32-stubs",
            "pywintypes",
            "uiautomation",
            "win32api",
            "win32clipboard",
            "win32com",
            "win32con",
            "win32event",
            "win32file",
            "win32gui",
            "win32process",
            "win32service",
            "win32serviceutil",
            "winreg",
            "winsound",
            "wmi",
        }
    ),
    Ecosystem.NODE: frozenset(
        {
            "@types/winreg",
            "node-window-manager",
            "node-windows",
            "windows-process-tree",
            "windows-registry",
            "win32-api",
            "winreg",
        }
    ),
    Ecosystem.DOTNET: frozenset(
        {
            "microsoft.windows.compatibility",
            "microsoft.windowsappsdk",
            "microsoft.windowsdesktop.app",
            "presentationframework",
            "system.directoryservices",
            "system.drawing.common",
            "system.management",
            "system.windows.forms",
        }
    ),
    Ecosystem.RUST: frozenset(
        {"winapi", "windows", "windows-core", "windows-result", "windows-strings", "windows-sys"}
    ),
}

#: Container images that only run on a Windows host.
WINDOWS_IMAGE_FRAGMENTS: Final[tuple[str, ...]] = (
    "mcr.microsoft.com/windows",
    "microsoft/windowsservercore",
    "nanoserver",
    "windowsservercore",
)

#: .NET target frameworks that bind the assembly to Windows.
_WINDOWS_TFM_RE: Final[re.Pattern[str]] = re.compile(r"-windows\b", re.IGNORECASE)
_FRAMEWORK_TFM_RE: Final[re.Pattern[str]] = re.compile(r"^net(?:4\d|3\d|2\d)", re.IGNORECASE)

SOURCE_API_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "win32 import",
        re.compile(
            r"(?:^|\s)(?:import|from)\s+"
            r"(?:winreg|win32api|win32con|win32gui|win32com|win32service|pythoncom|pywintypes"
            r"|msvcrt|winsound|wmi|pywinauto|comtypes)\b"
        ),
    ),
    ("ctypes.windll", re.compile(r"\bctypes\.windll\b")),
    ("System.Windows.Forms", re.compile(r"\bSystem\.Windows\.Forms\b")),
    ("Microsoft.Win32.Registry", re.compile(r"\bMicrosoft\.Win32\.Registry\b")),
    ("golang.org/x/sys/windows", re.compile(r"golang\.org/x/sys/windows")),
)

_SOURCE_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {".py", ".js", ".mjs", ".cjs", ".ts", ".java", ".kt", ".go", ".rs", ".cs", ".php", ".rb"}
)

#: Explicit platform gating proves the code is portable by design.
_GATED_RE: Final[re.Pattern[str]] = re.compile(
    r"//go:build\s+windows|#\[cfg\(windows\)\]|#if\s+WINDOWS|sys\.platform\s*==\s*['\"]win32['\"]",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class DependencyHit:
    name: str
    path: str
    ecosystem: Ecosystem
    mandatory: bool
    kind: str
    detail: str


@dataclass(frozen=True, slots=True)
class ApiHit:
    path: str
    line: int
    key: str
    snippet: str


def find_windows_dependencies(manifests: Sequence[ParsedManifest]) -> tuple[DependencyHit, ...]:
    """Collect Windows-only dependencies, TFMs and container images."""
    hits: list[DependencyHit] = []
    for manifest in manifests:
        if not manifest.parsed:
            continue
        table = WINDOWS_DEPENDENCIES.get(manifest.ecosystem, frozenset())
        production = {name.lower() for name in manifest.dependencies}
        optional = {name.lower() for name in manifest.optional_dependencies}
        gated = {name.lower() for name in manifest.gated_dependencies}
        for name in sorted((production | optional | gated) & table):
            hits.append(
                DependencyHit(
                    name=name,
                    path=manifest.path,
                    ecosystem=manifest.ecosystem,
                    mandatory=name in production and name not in gated,
                    kind="dependency",
                    detail="declared dependency",
                )
            )

        if manifest.kind is ManifestKind.CSPROJ:
            hits.extend(_csproj_hits(manifest))
        elif manifest.kind is ManifestKind.DOCKERFILE:
            images = (manifest.detail("base_images") or "").lower()
            for fragment in WINDOWS_IMAGE_FRAGMENTS:
                if fragment in images:
                    hits.append(
                        DependencyHit(
                            name=fragment,
                            path=manifest.path,
                            ecosystem=Ecosystem.OTHER,
                            mandatory=True,
                            kind="container",
                            detail=f"Windows container base image ({fragment})",
                        )
                    )
                    break
        elif manifest.kind is ManifestKind.COMPOSE:
            platforms = (manifest.detail("platforms") or "").lower()
            if "windows" in platforms:
                hits.append(
                    DependencyHit(
                        name="compose platform windows",
                        path=manifest.path,
                        ecosystem=Ecosystem.OTHER,
                        mandatory=True,
                        kind="container",
                        detail="compose service pins a Windows platform",
                    )
                )
    return tuple(hits)


def _csproj_hits(manifest: ParsedManifest) -> tuple[DependencyHit, ...]:
    hits: list[DependencyHit] = []
    frameworks = " ".join(
        filter(
            None,
            (
                manifest.detail("TargetFramework"),
                manifest.detail("TargetFrameworks"),
            ),
        )
    )
    framework_list = [item.strip() for item in re.split(r"[;,]", frameworks) if item.strip()]
    windows_targets = [item for item in framework_list if _WINDOWS_TFM_RE.search(item)]
    portable_targets = [item for item in framework_list if not _WINDOWS_TFM_RE.search(item)]
    if windows_targets:
        hits.append(
            DependencyHit(
                name=windows_targets[0].lower(),
                path=manifest.path,
                ecosystem=Ecosystem.DOTNET,
                mandatory=not portable_targets,
                kind="tfm",
                detail=(
                    "multi-targeted with a portable TFM"
                    if portable_targets
                    else "Windows-only target framework"
                ),
            )
        )
    elif any(_FRAMEWORK_TFM_RE.match(item) for item in framework_list):
        hits.append(
            DependencyHit(
                name=framework_list[0].lower(),
                path=manifest.path,
                ecosystem=Ecosystem.DOTNET,
                mandatory=True,
                kind="tfm",
                detail=".NET Framework target (Windows only)",
            )
        )
    if (manifest.detail("UseWPF") or "").lower() == "true":
        hits.append(
            DependencyHit(
                name="wpf",
                path=manifest.path,
                ecosystem=Ecosystem.DOTNET,
                mandatory=True,
                kind="framework",
                detail="WPF desktop UI",
            )
        )
    if (manifest.detail("UseWindowsForms") or "").lower() == "true":
        hits.append(
            DependencyHit(
                name="windows-forms",
                path=manifest.path,
                ecosystem=Ecosystem.DOTNET,
                mandatory=True,
                kind="framework",
                detail="Windows Forms desktop UI",
            )
        )
    if manifest.detail("WindowsTargetPlatformVersion"):
        hits.append(
            DependencyHit(
                name="windows-target-platform",
                path=manifest.path,
                ecosystem=Ecosystem.DOTNET,
                mandatory=True,
                kind="framework",
                detail="explicit Windows target platform",
            )
        )
    return tuple(hits)


def is_source_surface(path: str) -> bool:
    return extension(path) in _SOURCE_EXTENSIONS


def scan_windows_apis(path: str, text: str) -> tuple[ApiHit, ...]:
    """Detect Windows-only system APIs in source that is not already gated."""
    if not is_source_surface(path) or _GATED_RE.search(text):
        return ()
    hits: list[ApiHit] = []
    for index, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith(("#", "//")):
            continue
        for key, pattern in SOURCE_API_PATTERNS:
            if pattern.search(line):
                hits.append(
                    ApiHit(
                        path=normalize_path(path),
                        line=index,
                        key=key,
                        snippet=line[:300],
                    )
                )
                break
    return tuple(hits)


def dedupe_hits(hits: Iterable[ApiHit]) -> tuple[ApiHit, ...]:
    seen: dict[tuple[str, int, str], ApiHit] = {}
    for hit in hits:
        seen.setdefault((hit.path, hit.line, hit.key), hit)
    return tuple(seen.values())


__all__ = [
    "SOURCE_API_PATTERNS",
    "WINDOWS_DEPENDENCIES",
    "WINDOWS_IMAGE_FRAGMENTS",
    "ApiHit",
    "DependencyHit",
    "dedupe_hits",
    "find_windows_dependencies",
    "is_source_surface",
    "scan_windows_apis",
]
