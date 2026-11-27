"""Startup-entry detection shared by the technology detector and CMP-005.

Entry detection is evidence based: a file name alone is not enough for
``main.go``/``*.java`` (they must contain a real ``main`` symbol), while
``package.json`` scripts and ``Dockerfile`` ``CMD`` come from the parsed
manifest. Only a bounded number of files is read.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from app.domain.models.snapshot import FileEntry
from app.domain.ports.files import FileReader

from .manifests import ParsedManifest
from .support import basename, extension, relative_to

_PYTHON_ENTRY_NAMES = frozenset(
    {
        "__main__.py",
        "app.py",
        "asgi.py",
        "cli.py",
        "main.py",
        "manage.py",
        "run.py",
        "server.py",
        "wsgi.py",
    }
)

_SHELL_ENTRY_NAMES = frozenset(
    {"dev.sh", "launch.sh", "main.sh", "run.sh", "serve.sh", "start.sh", "start.bat"}
)

_DOTNET_ENTRY_NAMES = frozenset({"program.cs", "main.cs"})

#: Library source markers: a Cargo package without ``[lib]`` still exposes a
#: library when ``src/lib.rs`` exists, and must not be graded as an application
#: missing a startup entry (CMP-005).
_LIBRARY_SOURCE_NAMES = frozenset({"lib.rs", "src/lib.rs"})

_JAVA_MAIN_RE = re.compile(r"static\s+void\s+main\s*\(", re.MULTILINE)
_GO_MAIN_RE = re.compile(r"^func\s+main\s*\(\s*\)", re.MULTILINE)
_KOTLIN_MAIN_RE = re.compile(r"^fun\s+main\s*\(", re.MULTILINE)
_MAKE_RUN_RE = re.compile(r"^(run|start|dev|serve|start-dev|dev-server)\s*:", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class EntrypointSignals:
    """Evidence collected for one project."""

    paths: tuple[str, ...] = ()
    has_application_entry: bool = False
    library_hint: bool = False


def detect_entrypoints(
    *,
    root: str,
    entries: Sequence[FileEntry],
    manifests: Sequence[ParsedManifest],
    reader: FileReader,
    max_reads: int = 40,
) -> EntrypointSignals:
    """Return startup evidence for the project rooted at ``root``."""
    found: dict[str, None] = {}
    reads = 0
    library_declared = False

    def _add(path: str) -> None:
        found.setdefault(path, None)

    for manifest in manifests:
        if not manifest.parsed:
            continue
        if manifest.declares_app_entry:
            _add(manifest.path)
        if manifest.declares_library:
            library_declared = True

    def _read(path: str) -> str | None:
        nonlocal reads
        if reads >= max_reads:
            return None
        reads += 1
        try:
            return reader.read_text(path)
        except Exception:
            return None

    java_candidates: list[FileEntry] = []

    for entry in sorted(entries, key=lambda item: item.path):
        rel = relative_to(entry.path, root)
        depth = rel.count("/") + 1
        name = basename(rel).lower()
        suffix = extension(rel)
        if suffix == ".java":
            # Java sources sit at src/main/java/...; depth must not hide them.
            java_candidates.append(entry)
            continue
        if depth > 3:
            continue
        if suffix == ".py" and name in _PYTHON_ENTRY_NAMES:
            _add(entry.path)
            continue
        if name == "main.go":
            text = _read(entry.path)
            if text is not None and _GO_MAIN_RE.search(text):
                _add(entry.path)
            continue
        if name == "main.kt":
            text = _read(entry.path)
            if text is not None and _KOTLIN_MAIN_RE.search(text):
                _add(entry.path)
            continue
        if name == "program.cs":
            _add(entry.path)
            continue
        if name in _DOTNET_ENTRY_NAMES:
            _add(entry.path)
            continue
        if rel == "src/main.rs" or (rel.startswith("src/bin/") and suffix == ".rs"):
            _add(entry.path)
            continue
        if name == "procfile":
            _add(entry.path)
            continue
        if name in {"makefile", "gnumakefile"}:
            text = _read(entry.path)
            if text is not None and _MAKE_RUN_RE.search(text):
                _add(entry.path)
            continue
        if suffix in {".sh", ".bash"} and name in _SHELL_ENTRY_NAMES:
            _add(entry.path)
            continue

    java_candidates.sort(key=lambda item: ("main" not in item.path.lower(), item.path))
    for entry in java_candidates[:8]:
        text = _read(entry.path)
        if text is not None and _JAVA_MAIN_RE.search(text):
            _add(entry.path)

    has_package_marker = any(basename(entry.path).lower() == "__init__.py" for entry in entries)
    has_library_source = any(
        relative_to(entry.path, root).lower() in _LIBRARY_SOURCE_NAMES for entry in entries
    )
    has_manifest = any(manifest.parsed for manifest in manifests)
    library_hint = bool(not found) and (
        library_declared or has_package_marker or has_library_source or not has_manifest
    )

    return EntrypointSignals(
        paths=tuple(found),
        has_application_entry=bool(found),
        library_hint=library_hint,
    )


__all__ = ["EntrypointSignals", "detect_entrypoints"]
