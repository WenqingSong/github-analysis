"""Technology and project detection.

``DefaultTechnologyDetector`` implements the frozen ``TechnologyDetector`` port:
it is synchronous, reads only through ``FileInventory`` + ``FileReader`` and
never consults the GitHub ``primary_language`` field (which is not even part of
its input). Project completeness is therefore decided from repository evidence
alone.

Supported shapes (see BE-03 report for the full matrix):

* single root project, application or library;
* same-language monorepo (``packages/a`` + ``packages/b``);
* multi-language monorepo (``backend`` + ``frontend``);
* several independent sub-projects;
* documentation-only repository (no known technology);
* unknown technology (files exist but no recognisable marker).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Final

from app.domain.enums import (
    Confidence,
    Ecosystem,
    ManifestKind,
    ProjectKind,
    TechnologyKind,
)
from app.domain.models.snapshot import FileEntry, FileInventory
from app.domain.models.technology import (
    DetectedProject,
    Technology,
    TechnologyProfile,
)
from app.domain.ports.files import FileReader

from .entrypoints import EntrypointSignals, detect_entrypoints
from .manifests import ParsedManifest, parse_manifest
from .markers import (
    CONTAINER_MANIFEST_KINDS,
    ECOSYSTEM_BY_LANGUAGE,
    LANGUAGE_BY_EXTENSION,
    ROOT_SOURCE_DIRECTORIES,
    SHELL_LANGUAGES,
    classify_manifest,
    is_document_path,
)
from .support import (
    basename,
    extension,
    is_ignored_path,
    is_ignored_project_root,
    is_under,
    normalize_path,
    parent_dir,
    path_depth,
)

DETECTOR_VERSION: Final[str] = "1.0.0"

_SHA_SUFFIX_RE: Final[re.Pattern[str]] = re.compile(r"-[0-9a-f]{7,40}$")

_NEUTRAL_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".avif",
        ".bmp",
        ".eot",
        ".gif",
        ".ico",
        ".jpeg",
        ".jpg",
        ".otf",
        ".pdf",
        ".png",
        ".svg",
        ".ttf",
        ".webp",
        ".woff",
        ".woff2",
    }
)

_NEUTRAL_FILENAMES: Final[frozenset[str]] = frozenset(
    {
        ".dockerignore",
        ".editorconfig",
        ".gitattributes",
        ".gitignore",
        ".mailmap",
        ".nvmrc",
    }
)

#: (dependency name fragment, technology name, kind, ecosystem)
_FRAMEWORK_MATCHERS: Final[tuple[tuple[str, str, TechnologyKind, Ecosystem], ...]] = (
    ("fastapi", "FastAPI", TechnologyKind.FRAMEWORK, Ecosystem.PYTHON),
    ("django", "Django", TechnologyKind.FRAMEWORK, Ecosystem.PYTHON),
    ("flask", "Flask", TechnologyKind.FRAMEWORK, Ecosystem.PYTHON),
    ("streamlit", "Streamlit", TechnologyKind.FRAMEWORK, Ecosystem.PYTHON),
    ("@nestjs/core", "NestJS", TechnologyKind.FRAMEWORK, Ecosystem.NODE),
    ("express", "Express", TechnologyKind.FRAMEWORK, Ecosystem.NODE),
    ("react", "React", TechnologyKind.FRAMEWORK, Ecosystem.NODE),
    ("vue", "Vue", TechnologyKind.FRAMEWORK, Ecosystem.NODE),
    ("svelte", "Svelte", TechnologyKind.FRAMEWORK, Ecosystem.NODE),
    ("next", "Next.js", TechnologyKind.FRAMEWORK, Ecosystem.NODE),
    ("spring-boot", "Spring Boot", TechnologyKind.FRAMEWORK, Ecosystem.JAVA),
    ("quarkus", "Quarkus", TechnologyKind.FRAMEWORK, Ecosystem.JAVA),
    ("micronaut", "Micronaut", TechnologyKind.FRAMEWORK, Ecosystem.JAVA),
    ("gin-gonic", "Gin", TechnologyKind.FRAMEWORK, Ecosystem.GO),
    ("labstack/echo", "Echo", TechnologyKind.FRAMEWORK, Ecosystem.GO),
    ("axum", "Axum", TechnologyKind.FRAMEWORK, Ecosystem.RUST),
    ("actix-web", "Actix Web", TechnologyKind.FRAMEWORK, Ecosystem.RUST),
    ("microsoft.aspnetcore", "ASP.NET Core", TechnologyKind.FRAMEWORK, Ecosystem.DOTNET),
    ("laravel", "Laravel", TechnologyKind.FRAMEWORK, Ecosystem.PHP),
    ("rails", "Ruby on Rails", TechnologyKind.FRAMEWORK, Ecosystem.RUBY),
)

#: Lockfiles that identify the package manager actually used.
_LOCKFILE_MANAGERS: Final[dict[str, tuple[str, TechnologyKind, Ecosystem]]] = {
    "bun.lockb": ("Bun", TechnologyKind.PACKAGE_MANAGER, Ecosystem.NODE),
    "cargo.lock": ("Cargo", TechnologyKind.PACKAGE_MANAGER, Ecosystem.RUST),
    "composer.lock": ("Composer", TechnologyKind.PACKAGE_MANAGER, Ecosystem.PHP),
    "gemfile.lock": ("Bundler", TechnologyKind.PACKAGE_MANAGER, Ecosystem.RUBY),
    "go.sum": ("Go modules", TechnologyKind.PACKAGE_MANAGER, Ecosystem.GO),
    "gradle.lockfile": ("Gradle", TechnologyKind.BUILD_TOOL, Ecosystem.JAVA),
    "package-lock.json": ("npm", TechnologyKind.PACKAGE_MANAGER, Ecosystem.NODE),
    "packages.lock.json": ("NuGet", TechnologyKind.PACKAGE_MANAGER, Ecosystem.DOTNET),
    "pipfile.lock": ("Pipenv", TechnologyKind.PACKAGE_MANAGER, Ecosystem.PYTHON),
    "pnpm-lock.yaml": ("pnpm", TechnologyKind.PACKAGE_MANAGER, Ecosystem.NODE),
    "poetry.lock": ("Poetry", TechnologyKind.PACKAGE_MANAGER, Ecosystem.PYTHON),
    "uv.lock": ("uv", TechnologyKind.PACKAGE_MANAGER, Ecosystem.PYTHON),
    "yarn.lock": ("Yarn", TechnologyKind.PACKAGE_MANAGER, Ecosystem.NODE),
}

#: Default package manager implied by a manifest kind.
_MANIFEST_MANAGERS: Final[dict[ManifestKind, tuple[str, TechnologyKind]]] = {
    ManifestKind.PACKAGE_JSON: ("npm", TechnologyKind.PACKAGE_MANAGER),
    ManifestKind.POM: ("Maven", TechnologyKind.BUILD_TOOL),
    ManifestKind.GRADLE: ("Gradle", TechnologyKind.BUILD_TOOL),
    ManifestKind.CARGO: ("Cargo", TechnologyKind.PACKAGE_MANAGER),
    ManifestKind.GO_MOD: ("Go modules", TechnologyKind.PACKAGE_MANAGER),
    ManifestKind.CSPROJ: ("NuGet", TechnologyKind.PACKAGE_MANAGER),
    ManifestKind.REQUIREMENTS: ("pip", TechnologyKind.PACKAGE_MANAGER),
    ManifestKind.PYPROJECT: ("pip", TechnologyKind.PACKAGE_MANAGER),
    ManifestKind.SETUP_PY: ("setuptools", TechnologyKind.BUILD_TOOL),
    ManifestKind.PIPFILE: ("Pipenv", TechnologyKind.PACKAGE_MANAGER),
    ManifestKind.COMPOSER: ("Composer", TechnologyKind.PACKAGE_MANAGER),
    ManifestKind.GEMFILE: ("Bundler", TechnologyKind.PACKAGE_MANAGER),
}


@dataclass(frozen=True, slots=True)
class _ProjectScope:
    root: str
    entries: tuple[FileEntry, ...]


class DefaultTechnologyDetector:
    """Marker-table driven detector; deterministic for a given inventory."""

    detector_id = "technology"
    version = DETECTOR_VERSION

    def __init__(
        self,
        *,
        max_projects: int = 40,
        max_manifests: int = 80,
        max_entry_reads: int = 40,
        max_technologies: int = 24,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._max_projects = max(1, max_projects)
        self._max_manifests = max(1, max_manifests)
        self._max_entry_reads = max(0, max_entry_reads)
        self._max_technologies = max(1, max_technologies)
        self._now = now or (lambda: datetime.now(timezone.utc))

    # -- public API --------------------------------------------------------
    def detect(self, inventory: FileInventory, reader: FileReader) -> TechnologyProfile:
        entries = tuple(entry for entry in inventory.files if not is_ignored_path(entry.path))
        repository_name = _repository_name(inventory.root_prefix)
        if _is_documentation_only(entries):
            return TechnologyProfile(
                projects=(
                    DetectedProject(
                        name=repository_name,
                        root_path="",
                        kind=ProjectKind.DOCUMENTATION,
                    ),
                ),
                primary_language=None,
                is_monorepo=False,
                is_multi_language=False,
                is_documentation_only=True,
                is_library_only=False,
                has_known_technology=False,
                detector_version=self.version,
                detected_at=self._now(),
            )

        scopes = self._scopes(entries)
        projects = [
            self._build_project(scope, reader, repository_name, total_scopes=len(scopes))
            for scope in scopes[: self._max_projects]
        ]
        return self._profile(projects)

    # -- project discovery -------------------------------------------------
    def _scopes(self, entries: Sequence[FileEntry]) -> tuple[_ProjectScope, ...]:
        subroots = self._discover_subroots(entries)
        buckets: dict[str, list[FileEntry]] = {root: [] for root in subroots}
        leftovers: list[FileEntry] = []
        ordered_roots = sorted(subroots, key=lambda item: (path_depth(item), item), reverse=True)
        for entry in entries:
            for root in ordered_roots:
                if is_under(entry.path, root):
                    buckets[root].append(entry)
                    break
            else:
                leftovers.append(entry)

        scopes: list[_ProjectScope] = []
        if self._root_project_exists(leftovers):
            scopes.append(_ProjectScope(root="", entries=tuple(leftovers)))
        for root in sorted(buckets):
            project_entries = tuple(buckets[root])
            if project_entries:
                scopes.append(_ProjectScope(root=root, entries=project_entries))
        if not scopes and any(_language_for(entry.path) for entry in entries):
            # Last resort: unrecognised layout, still treat the snapshot as one project.
            scopes.append(_ProjectScope(root="", entries=tuple(entries)))
        return tuple(scopes)

    def _discover_subroots(self, entries: Sequence[FileEntry]) -> tuple[str, ...]:
        roots: set[str] = set()
        for entry in entries:
            marker = classify_manifest(basename(entry.path))
            if marker is None or marker.kind in CONTAINER_MANIFEST_KINDS:
                continue
            root = parent_dir(entry.path)
            if not root or path_depth(root) > 2:
                continue
            if is_ignored_project_root(root):
                continue
            roots.add(root)
        if not roots and not self._root_project_exists(entries):
            # No markers anywhere: a single language directory may still be the project.
            counts = Counter(
                normalize_path(entry.path).split("/")[0]
                for entry in entries
                if _language_for(entry.path) and path_depth(entry.path) >= 2
            )
            for name, count in counts.items():
                if name not in ROOT_SOURCE_DIRECTORIES and count >= 2:
                    roots.add(name)

        # Siblings of a manifest-based sub-project are members too, even when the
        # member itself has no manifest (e.g. packages/api without package.json).
        parents = {parent_dir(root) for root in roots if parent_dir(root)}
        if parents:
            sibling_counts: Counter[str] = Counter()
            for entry in entries:
                if not _language_for(entry.path):
                    continue
                candidate = parent_dir(entry.path)
                if not candidate or candidate in roots:
                    continue
                if parent_dir(candidate) not in parents:
                    continue
                if any(is_under(candidate, root) for root in roots):
                    continue
                sibling_counts[candidate] += 1
            for candidate, count in sibling_counts.items():
                if count >= 2:
                    roots.add(candidate)
        return tuple(sorted(roots))

    @staticmethod
    def _root_project_exists(entries: Sequence[FileEntry]) -> bool:
        for entry in entries:
            path = entry.path
            if classify_manifest(basename(path)) is not None and not parent_dir(path):
                return True
            if not _language_for(path):
                continue
            if path_depth(path) == 1:
                return True
            if normalize_path(path).split("/")[0] in ROOT_SOURCE_DIRECTORIES:
                return True
        return False

    # -- project construction ---------------------------------------------
    def _build_project(
        self,
        scope: _ProjectScope,
        reader: FileReader,
        repository_name: str,
        *,
        total_scopes: int,
    ) -> DetectedProject:
        entries = scope.entries
        manifest_entries = sorted(
            (entry for entry in entries if classify_manifest(basename(entry.path)) is not None),
            key=lambda item: item.path,
        )
        manifests = tuple(
            parse_manifest(entry, reader) for entry in manifest_entries[: self._max_manifests]
        )
        languages, language_paths = _languages(entries)
        signals = detect_entrypoints(
            root=scope.root,
            entries=entries,
            manifests=manifests,
            reader=reader,
            max_reads=self._max_entry_reads,
        )
        is_aggregator = not scope.root and total_scopes > 1
        kind = _project_kind(
            manifests=manifests,
            signals=signals,
            languages=languages,
            is_aggregator=is_aggregator,
        )
        technologies = self._technologies(
            entries=entries,
            languages=languages,
            language_paths=language_paths,
            manifests=manifests,
        )
        name = repository_name if not scope.root else basename(scope.root)
        return DetectedProject(
            name=(name or "project")[:200],
            root_path=scope.root,
            kind=kind,
            languages=languages,
            technologies=technologies,
            manifests=tuple(manifest.manifest for manifest in manifests),
            entrypoints=signals.paths,
            is_monorepo_member=bool(scope.root) and total_scopes > 1,
        )

    def _technologies(
        self,
        *,
        entries: Sequence[FileEntry],
        languages: tuple[str, ...],
        language_paths: dict[str, list[str]],
        manifests: Sequence[ParsedManifest],
    ) -> tuple[Technology, ...]:
        collected: dict[tuple[TechnologyKind, str], Technology] = {}

        def _add(
            name: str,
            kind: TechnologyKind,
            evidence: Sequence[str],
            *,
            confidence: Confidence = Confidence.HIGH,
            version: str | None = None,
        ) -> None:
            key = (kind, name.lower())
            if key in collected:
                return
            collected[key] = Technology(
                name=name[:100],
                kind=kind,
                version=version,
                evidence_paths=tuple(sorted(dict.fromkeys(evidence))[:5]),
                confidence=confidence,
            )

        for language in languages:
            paths = language_paths.get(language, [])
            _add(
                language,
                TechnologyKind.LANGUAGE,
                paths[:5],
                confidence=Confidence.HIGH if len(paths) >= 2 else Confidence.MEDIUM,
            )

        for manifest in manifests:
            if not manifest.parsed:
                continue
            manager = _MANIFEST_MANAGERS.get(manifest.kind)
            if manager is not None:
                _add(manager[0], manager[1], (manifest.path,))

        for entry in entries:
            lockfile = _LOCKFILE_MANAGERS.get(basename(entry.path).lower())
            if lockfile is not None:
                _add(lockfile[0], lockfile[1], (entry.path,))

        containers: dict[str, str] = {}
        for manifest in manifests:
            if manifest.kind is ManifestKind.DOCKERFILE:
                containers.setdefault("Docker", manifest.path)
            elif manifest.kind is ManifestKind.COMPOSE:
                containers.setdefault("Docker Compose", manifest.path)
        for name, path in containers.items():
            _add(name, TechnologyKind.CONTAINER, (path,))

        dependency_names = {name for manifest in manifests for name in manifest.all_dependencies}
        for fragment, name, kind, _ecosystem in _FRAMEWORK_MATCHERS:
            if any(fragment in dependency for dependency in dependency_names):
                evidence = tuple(
                    manifest.path
                    for manifest in manifests
                    if any(fragment in dependency for dependency in manifest.all_dependencies)
                )
                _add(name, kind, evidence)

        if any(basename(entry.path).lower() in {"makefile", "gnumakefile"} for entry in entries):
            makefile = next(
                entry.path
                for entry in entries
                if basename(entry.path).lower() in {"makefile", "gnumakefile"}
            )
            _add("Make", TechnologyKind.BUILD_TOOL, (makefile,), confidence=Confidence.MEDIUM)

        return tuple(list(collected.values())[: self._max_technologies])

    # -- profile -----------------------------------------------------------
    def _profile(self, projects: Sequence[DetectedProject]) -> TechnologyProfile:
        languages = {language for project in projects for language in project.languages}
        has_known = any(project.languages or project.manifests for project in projects)
        is_monorepo = len(projects) > 1
        is_library_only = bool(projects) and all(
            project.kind is ProjectKind.LIBRARY for project in projects
        )
        return TechnologyProfile(
            projects=tuple(projects),
            primary_language=_primary_language(projects),
            is_monorepo=is_monorepo,
            is_multi_language=len(languages) >= 2,
            is_documentation_only=False,
            is_library_only=is_library_only,
            has_known_technology=has_known,
            detector_version=self.version,
            detected_at=self._now(),
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _repository_name(root_prefix: str) -> str:
    name = normalize_path(root_prefix).rsplit("/", 1)[-1]
    stripped = _SHA_SUFFIX_RE.sub("", name)
    return (stripped or name or "repository")[:200]


def _is_neutral(path: str) -> bool:
    name = basename(path).lower()
    return name in _NEUTRAL_FILENAMES or extension(path) in _NEUTRAL_EXTENSIONS


def _is_documentation_only(entries: Sequence[FileEntry]) -> bool:
    if not entries:
        return False
    has_document = any(is_document_path(entry.path) for entry in entries)
    if not has_document:
        return False
    return all(is_document_path(entry.path) or _is_neutral(entry.path) for entry in entries)


def _language_for(path: str) -> str | None:
    return LANGUAGE_BY_EXTENSION.get(extension(path))


def _languages(entries: Sequence[FileEntry]) -> tuple[tuple[str, ...], dict[str, list[str]]]:
    paths: dict[str, list[str]] = {}
    for entry in entries:
        language = _language_for(entry.path)
        if language is None:
            continue
        paths.setdefault(language, []).append(entry.path)
    non_shell = {language for language in paths if language not in SHELL_LANGUAGES}
    if non_shell:
        for shell_language in SHELL_LANGUAGES.intersection(paths):
            del paths[shell_language]
    return tuple(sorted(paths)), paths


def _project_kind(
    *,
    manifests: Sequence[ParsedManifest],
    signals: EntrypointSignals,
    languages: tuple[str, ...],
    is_aggregator: bool,
) -> ProjectKind:
    has_compose = any(manifest.kind is ManifestKind.COMPOSE for manifest in manifests)
    has_code = bool(languages) or any(
        manifest.kind not in CONTAINER_MANIFEST_KINDS for manifest in manifests
    )
    if not has_code and not has_compose:
        return ProjectKind.UNKNOWN
    if is_aggregator and not signals.has_application_entry:
        return ProjectKind.MONOREPO
    if has_compose and (languages or signals.has_application_entry):
        return ProjectKind.SERVICE
    if signals.has_application_entry:
        return ProjectKind.APPLICATION
    if signals.library_hint:
        return ProjectKind.LIBRARY
    if has_code:
        return ProjectKind.APPLICATION
    return ProjectKind.SERVICE


def _primary_language(projects: Sequence[DetectedProject]) -> str | None:
    scores: dict[str, int] = {}
    for project in projects:
        ecosystems = {
            manifest.ecosystem
            for manifest in project.manifests
            if manifest.kind not in CONTAINER_MANIFEST_KINDS
        }
        for language in project.languages:
            score = 1
            if ECOSYSTEM_BY_LANGUAGE.get(language) in ecosystems:
                score += 3
            scores[language] = scores.get(language, 0) + score
    if not scores:
        return None
    return max(sorted(scores), key=lambda language: scores[language])


__all__ = ["DETECTOR_VERSION", "DefaultTechnologyDetector"]
