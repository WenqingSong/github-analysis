"""Filename tables used to recognise ecosystems, manifests and documentation.

Pure data plus two classifiers. Keeping the tables in one place is what makes
technology detection explainable: every ``Technology``/``DependencyManifest``
record can point at the marker that produced it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from app.domain.enums import Ecosystem, ManifestKind


@dataclass(frozen=True, slots=True)
class ManifestMarker:
    ecosystem: Ecosystem
    kind: ManifestKind


_REQUIREMENTS_RE: Final[re.Pattern[str]] = re.compile(r"^requirements[\w.-]*\.txt$")
_CSPROJ_RE: Final[re.Pattern[str]] = re.compile(r"^[\w.-]+\.(csproj|fsproj|vbproj)$")
_SOLUTION_RE: Final[re.Pattern[str]] = re.compile(r"^[\w.-]+\.sln$")
_GRADLE_RE: Final[re.Pattern[str]] = re.compile(r"^(build|settings)\.gradle(\.kts)?$")
_COMPOSE_RE: Final[re.Pattern[str]] = re.compile(r"^(docker[-_.]?)?compose[\w.-]*\.ya?ml$")
_DOCKERFILE_RE: Final[re.Pattern[str]] = re.compile(r"^(dockerfile|containerfile)(\.[\w.-]+)?$")

_EXACT_MANIFESTS: Final[dict[str, ManifestMarker]] = {
    "package.json": ManifestMarker(Ecosystem.NODE, ManifestKind.PACKAGE_JSON),
    "pyproject.toml": ManifestMarker(Ecosystem.PYTHON, ManifestKind.PYPROJECT),
    "pipfile": ManifestMarker(Ecosystem.PYTHON, ManifestKind.PIPFILE),
    "setup.py": ManifestMarker(Ecosystem.PYTHON, ManifestKind.SETUP_PY),
    "setup.cfg": ManifestMarker(Ecosystem.PYTHON, ManifestKind.OTHER),
    "go.mod": ManifestMarker(Ecosystem.GO, ManifestKind.GO_MOD),
    "pom.xml": ManifestMarker(Ecosystem.JAVA, ManifestKind.POM),
    "cargo.toml": ManifestMarker(Ecosystem.RUST, ManifestKind.CARGO),
    "composer.json": ManifestMarker(Ecosystem.PHP, ManifestKind.COMPOSER),
    "gemfile": ManifestMarker(Ecosystem.RUBY, ManifestKind.GEMFILE),
}

#: Kinds that describe an execution environment rather than project sources.
CONTAINER_MANIFEST_KINDS: Final[frozenset[ManifestKind]] = frozenset(
    {ManifestKind.DOCKERFILE, ManifestKind.COMPOSE}
)

#: Kinds that never count as a dependency manifest of an ecosystem.
NON_DEPENDENCY_MANIFEST_KINDS: Final[frozenset[ManifestKind]] = frozenset(
    {ManifestKind.DOCKERFILE, ManifestKind.COMPOSE, ManifestKind.SOLUTION}
)


def classify_manifest(filename: str) -> ManifestMarker | None:
    """Map a file name to its manifest marker (``None`` when not a manifest)."""
    name = filename.strip().lower()
    if not name:
        return None
    exact = _EXACT_MANIFESTS.get(name)
    if exact is not None:
        return exact
    if _REQUIREMENTS_RE.match(name):
        return ManifestMarker(Ecosystem.PYTHON, ManifestKind.REQUIREMENTS)
    if _CSPROJ_RE.match(name):
        return ManifestMarker(Ecosystem.DOTNET, ManifestKind.CSPROJ)
    if _SOLUTION_RE.match(name):
        return ManifestMarker(Ecosystem.DOTNET, ManifestKind.SOLUTION)
    if _GRADLE_RE.match(name):
        return ManifestMarker(Ecosystem.JAVA, ManifestKind.GRADLE)
    if _COMPOSE_RE.match(name):
        return ManifestMarker(Ecosystem.OTHER, ManifestKind.COMPOSE)
    if _DOCKERFILE_RE.match(name):
        return ManifestMarker(Ecosystem.OTHER, ManifestKind.DOCKERFILE)
    return None


#: Display language for a source file extension.
LANGUAGE_BY_EXTENSION: Final[dict[str, str]] = {
    ".py": "Python",
    ".pyi": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".go": "Go",
    ".rs": "Rust",
    ".cs": "C#",
    ".fs": "F#",
    ".vb": "Visual Basic",
    ".php": "PHP",
    ".rb": "Ruby",
    ".sh": "Shell",
    ".bash": "Shell",
    ".zsh": "Shell",
}

#: Shell scripts only become a *language* when no stronger language exists.
SHELL_LANGUAGES: Final[frozenset[str]] = frozenset({"Shell"})

#: Language -> manifest ecosystem required to build that language.
ECOSYSTEM_BY_LANGUAGE: Final[dict[str, Ecosystem]] = {
    "Python": Ecosystem.PYTHON,
    "JavaScript": Ecosystem.NODE,
    "TypeScript": Ecosystem.NODE,
    "Java": Ecosystem.JAVA,
    "Kotlin": Ecosystem.JAVA,
    "Go": Ecosystem.GO,
    "Rust": Ecosystem.RUST,
    "C#": Ecosystem.DOTNET,
    "F#": Ecosystem.DOTNET,
    "Visual Basic": Ecosystem.DOTNET,
    "PHP": Ecosystem.PHP,
    "Ruby": Ecosystem.RUBY,
}

#: Documentation-only extensions/filenames (never code, never a project marker).
DOCUMENT_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {".md", ".markdown", ".rst", ".txt", ".adoc", ".asciidoc", ".org"}
)

DOCUMENT_FILENAMES: Final[frozenset[str]] = frozenset(
    {
        "authors",
        "changelog",
        "changes",
        "code_of_conduct",
        "contributing",
        "copying",
        "license",
        "licence",
        "notice",
        "readme",
        "security",
    }
)

#: Directories that typically hold the sources of the *root* project.
ROOT_SOURCE_DIRECTORIES: Final[frozenset[str]] = frozenset(
    {
        "app",
        "cli",
        "client",
        "cmd",
        "core",
        "internal",
        "lib",
        "main",
        "pkg",
        "server",
        "src",
        "test",
        "tests",
    }
)

#: Accepted README file names, in priority order.
README_NAMES: Final[tuple[str, ...]] = (
    "readme.md",
    "readme.rst",
    "readme.txt",
    "readme",
    "readme.markdown",
    "readme.adoc",
    "readme.asciidoc",
)

_README_LOCALE_RE: Final[re.Pattern[str]] = re.compile(
    r"^readme\.[a-z]{2}(?:-[a-z]{2,4})?\.(?:md|rst|txt|markdown|adoc)$"
)


def is_readme_name(filename: str) -> bool:
    """Accept ``README``, ``README.md`` and ``README.zh-CN.md`` style names."""
    name = filename.strip().lower()
    if not name:
        return False
    return name in README_NAMES or bool(_README_LOCALE_RE.match(name))


def is_document_path(path: str, *, filename: str | None = None) -> bool:
    """True when a file is documentation rather than code or configuration."""
    name = (filename or path.rsplit("/", 1)[-1]).lower()
    stem = name.rsplit(".", 1)[0]
    if name in DOCUMENT_FILENAMES or stem in DOCUMENT_FILENAMES:
        return True
    if is_readme_name(name):
        return True
    dot = name.rfind(".")
    suffix = name[dot:] if dot > 0 else ""
    return suffix in DOCUMENT_EXTENSIONS


__all__ = [
    "CONTAINER_MANIFEST_KINDS",
    "DOCUMENT_EXTENSIONS",
    "DOCUMENT_FILENAMES",
    "ECOSYSTEM_BY_LANGUAGE",
    "LANGUAGE_BY_EXTENSION",
    "NON_DEPENDENCY_MANIFEST_KINDS",
    "README_NAMES",
    "ROOT_SOURCE_DIRECTORIES",
    "SHELL_LANGUAGES",
    "ManifestMarker",
    "classify_manifest",
    "is_document_path",
    "is_readme_name",
]
