"""Dependency manifest parsing for BE-03.

Every parser is defensive: repository text is untrusted input and must never
raise into the scanner (CONTRACTS.md §10.6). A manifest that cannot be read or
parsed is reported with ``parsed=False`` and an explicit ``parse_error``; it is
never silently treated as valid.

The parser also surfaces the *facts* the platform scanner needs later
(dependency names, optional groups, target-gated dependencies, container base
images, compose environment variables) so that there is exactly one place that
understands a manifest.
"""

from __future__ import annotations

import configparser
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from app.domain.enums import Ecosystem, ManifestKind
from app.domain.models.snapshot import FileEntry
from app.domain.models.technology import DependencyManifest
from app.domain.ports.files import FileReader

from .markers import ManifestMarker, classify_manifest
from .support import basename

_MAX_PARSE_ERROR: Final[int] = 480
_MAX_TEXT_BYTES: Final[int] = 2 * 1024 * 1024

_WINDOWS_MARKER_RE: Final[re.Pattern[str]] = re.compile(
    r"sys_platform\s*==\s*['\"]win32['\"]"
    r"|platform_system\s*==\s*['\"][Ww]indows['\"]"
    r"|platform_system\s*==\s*['\"]Windows['\"]"
)
_PYTHON_NAME_RE: Final[re.Pattern[str]] = re.compile(r"[\s\[<>=!~;,)]")
_GRADLE_DEP_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:implementation|api|compileOnly|compileOnlyApi|runtimeOnly|kapt|annotationProcessor"
    r"|testImplementation|testRuntimeOnly)\s*[\(\s]\s*['\"]([^'\"]+)['\"]"
)
_SETUP_REQUIRES_RE: Final[re.Pattern[str]] = re.compile(
    r"install_requires\s*=\s*\[(.*?)\]", re.DOTALL
)
_QUOTED_RE: Final[re.Pattern[str]] = re.compile(r"['\"]([^'\"]+)['\"]")
_GEM_RE: Final[re.Pattern[str]] = re.compile(r"^\s*gem\s+['\"]([^'\"]+)['\"]", re.MULTILINE)
_COMPOSE_IMAGE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*image:\s*(\S+)", re.MULTILINE)
_COMPOSE_PLATFORM_RE: Final[re.Pattern[str]] = re.compile(r"^\s*platform:\s*(\S+)", re.MULTILINE)
_COMPOSE_COMMAND_RE: Final[re.Pattern[str]] = re.compile(r"^\s*command:\s*\S", re.MULTILINE)
_COMPOSE_ENV_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s{2,}(?:-\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*[=:]"
)
_DOCKER_FROM_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*FROM\s+(\S+)", re.IGNORECASE | re.MULTILINE
)
_DOCKER_CMD_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(CMD|ENTRYPOINT)\s+", re.IGNORECASE | re.MULTILINE
)


class _ManifestParseError(ValueError):
    """Internal signal: the manifest is recognisable but not parseable."""


@dataclass(frozen=True, slots=True)
class ParsedManifest:
    """A ``DependencyManifest`` plus the extra facts scanners need."""

    manifest: DependencyManifest
    dependencies: tuple[str, ...] = ()
    optional_dependencies: tuple[str, ...] = ()
    gated_dependencies: tuple[str, ...] = ()
    scripts: tuple[str, ...] = ()
    declares_app_entry: bool = False
    declares_library: bool = False
    details: tuple[tuple[str, str], ...] = ()

    @property
    def path(self) -> str:
        return self.manifest.path

    @property
    def ecosystem(self) -> Ecosystem:
        return self.manifest.ecosystem

    @property
    def kind(self) -> ManifestKind:
        return self.manifest.kind

    @property
    def parsed(self) -> bool:
        return self.manifest.parsed

    @property
    def dependency_count(self) -> int | None:
        return self.manifest.dependency_count

    @property
    def all_dependencies(self) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for name in (*self.dependencies, *self.optional_dependencies, *self.gated_dependencies):
            if name:
                seen.setdefault(name, None)
        return tuple(seen)

    def detail(self, key: str, default: str | None = None) -> str | None:
        for name, value in self.details:
            if name == key:
                return value
        return default


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def parse_manifest(entry: FileEntry, reader: FileReader) -> ParsedManifest:
    """Parse one manifest entry; never raises."""
    marker = classify_manifest(basename(entry.path))
    if marker is None:
        return _unparsed(entry, Ecosystem.OTHER, ManifestKind.OTHER, "unrecognised manifest name")
    if not entry.eligible:
        return _unparsed(
            entry, marker.ecosystem, marker.kind, "manifest excluded from the text index"
        )
    if entry.size_bytes > _MAX_TEXT_BYTES:
        return _unparsed(entry, marker.ecosystem, marker.kind, "manifest exceeds the parse limit")
    try:
        text = reader.read_text(entry.path)
    except Exception as error:
        return _unparsed(
            entry,
            marker.ecosystem,
            marker.kind,
            f"manifest could not be read: {type(error).__name__}",
        )
    parser = _PARSERS.get(marker.kind, _parse_unknown)
    try:
        return parser(entry, text, marker)
    except _ManifestParseError as error:
        return _unparsed(entry, marker.ecosystem, marker.kind, str(error))
    except (ValueError, KeyError, TypeError) as error:
        return _unparsed(
            entry,
            marker.ecosystem,
            marker.kind,
            f"manifest parse failed: {type(error).__name__}",
        )
    except ET.ParseError:
        return _unparsed(entry, marker.ecosystem, marker.kind, "malformed XML")
    except Exception as error:
        return _unparsed(
            entry,
            marker.ecosystem,
            marker.kind,
            f"unexpected parse failure: {type(error).__name__}",
        )


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------
def _unparsed(
    entry: FileEntry,
    ecosystem: Ecosystem,
    kind: ManifestKind,
    message: str,
) -> ParsedManifest:
    return ParsedManifest(
        manifest=DependencyManifest(
            path=entry.path,
            ecosystem=ecosystem,
            kind=kind,
            parsed=False,
            parse_error=message[:_MAX_PARSE_ERROR],
        )
    )


def _parsed(
    entry: FileEntry,
    marker: ManifestMarker,
    *,
    dependencies: tuple[str, ...] = (),
    optional_dependencies: tuple[str, ...] = (),
    gated_dependencies: tuple[str, ...] = (),
    dependency_count: int | None = None,
    scripts: tuple[str, ...] = (),
    declares_app_entry: bool = False,
    declares_library: bool = False,
    details: tuple[tuple[str, str], ...] = (),
) -> ParsedManifest:
    return ParsedManifest(
        manifest=DependencyManifest(
            path=entry.path,
            ecosystem=marker.ecosystem,
            kind=marker.kind,
            parsed=True,
            dependency_count=dependency_count,
        ),
        dependencies=dependencies,
        optional_dependencies=optional_dependencies,
        gated_dependencies=gated_dependencies,
        scripts=scripts,
        declares_app_entry=declares_app_entry,
        declares_library=declares_library,
        details=details,
    )


# ---------------------------------------------------------------------------
# Normalisers
# ---------------------------------------------------------------------------
def normalize_python_requirement(spec: str) -> str:
    value = spec.strip().strip("'\"").strip()
    if not value or value.startswith("#") or value.startswith("-"):
        return ""
    if value.startswith(("git+", "http://", "https://", "file:", "ssh+", "svn+")):
        # VCS/URL requirements only expose a name through the #egg= fragment.
        egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", value)
        return egg.group(1).lower() if egg else ""
    name = _PYTHON_NAME_RE.split(value, maxsplit=1)[0]
    return name.strip().lower()


def normalize_ecosystem_name(name: str) -> str:
    return name.strip().strip("'\"").lower()


def _is_windows_gated(spec: str) -> bool:
    return bool(_WINDOWS_MARKER_RE.search(spec))


def _xml_root(text: str) -> ET.Element:
    head = text[:8192].lower()
    if "<!doctype" in head or "<!entity" in head:
        raise _ManifestParseError("XML doctype/entity declarations are not parsed")
    return ET.fromstring(text)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children_text(root: ET.Element, name: str) -> str | None:
    for element in root.iter():
        if _local_name(element.tag) == name and (element.text or "").strip():
            return (element.text or "").strip()
    return None


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------
def _parse_requirements(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    dependencies: list[str] = []
    gated: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            if line.startswith(("-e ", "--editable")):
                candidate = normalize_python_requirement(line.split(None, 1)[-1])
                if candidate:
                    dependencies.append(candidate)
            continue
        name = normalize_python_requirement(line)
        if not name:
            continue
        dependencies.append(name)
        if _is_windows_gated(line):
            gated.append(name)
    details: tuple[tuple[str, str], ...] = ()
    lowered = basename(entry.path).lower()
    if "windows" in lowered:
        details = (("platform_hint", "windows"),)
    return _parsed(
        entry,
        marker,
        dependencies=tuple(dict.fromkeys(dependencies)),
        gated_dependencies=tuple(dict.fromkeys(gated)),
        dependency_count=len(set(dependencies)),
        details=details,
    )


def _parse_pyproject(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    data = tomllib.loads(text)
    if not isinstance(data, dict):
        raise _ManifestParseError("pyproject.toml is not a TOML table")
    project = data.get("project")
    project_table = project if isinstance(project, dict) else {}
    dependencies: list[str] = []
    optional: list[str] = []
    gated: list[str] = []
    raw_dependencies = project_table.get("dependencies") or []
    if isinstance(raw_dependencies, list):
        for spec in raw_dependencies:
            if not isinstance(spec, str):
                continue
            name = normalize_python_requirement(spec)
            if name:
                dependencies.append(name)
                if _is_windows_gated(spec):
                    gated.append(name)
    optional_groups = project_table.get("optional-dependencies") or {}
    if isinstance(optional_groups, dict):
        for specs in optional_groups.values():
            if not isinstance(specs, list):
                continue
            for spec in specs:
                if isinstance(spec, str):
                    name = normalize_python_requirement(spec)
                    if name:
                        optional.append(name)
    poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        poetry_deps = poetry.get("dependencies")
        if isinstance(poetry_deps, dict):
            for name in poetry_deps:
                normalized = normalize_ecosystem_name(str(name))
                if normalized and normalized != "python":
                    dependencies.append(normalized)
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group in groups.values():
                group_deps = group.get("dependencies") if isinstance(group, dict) else None
                if isinstance(group_deps, dict):
                    optional.extend(
                        normalize_ecosystem_name(str(name)) for name in group_deps if name
                    )
    scripts = project_table.get("scripts") or project_table.get("gui-scripts") or {}
    script_names = tuple(sorted(str(name) for name in scripts)) if isinstance(scripts, dict) else ()
    raw_groups = data.get("dependency-groups")
    dependency_groups = (
        tuple(str(name) for name in raw_groups) if isinstance(raw_groups, dict) else ()
    )
    declares_library = bool(project_table.get("name")) and not script_names
    return _parsed(
        entry,
        marker,
        dependencies=tuple(dict.fromkeys(dependencies)),
        optional_dependencies=tuple(dict.fromkeys(optional)),
        gated_dependencies=tuple(dict.fromkeys(gated)),
        dependency_count=len({*dependencies, *optional}),
        scripts=script_names,
        declares_app_entry=bool(script_names),
        declares_library=declares_library,
        details=(("dependency_groups", ",".join(dependency_groups)),) if dependency_groups else (),
    )


def _parse_pipfile(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    data = tomllib.loads(text)
    packages = data.get("packages") or {}
    dev_packages = data.get("dev-packages") or {}
    dependencies = (
        tuple(sorted(str(name) for name in packages)) if isinstance(packages, dict) else ()
    )
    optional = (
        tuple(sorted(str(name) for name in dev_packages)) if isinstance(dev_packages, dict) else ()
    )
    return _parsed(
        entry,
        marker,
        dependencies=dependencies,
        optional_dependencies=optional,
        dependency_count=len(dependencies) + len(optional),
    )


def _parse_setup_py(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    match = _SETUP_REQUIRES_RE.search(text)
    dependencies: tuple[str, ...] = ()
    if match:
        names = [
            normalize_python_requirement(candidate)
            for candidate in _QUOTED_RE.findall(match.group(1))
        ]
        dependencies = tuple(dict.fromkeys(name for name in names if name))
    declares_app_entry = "console_scripts" in text
    return _parsed(
        entry,
        marker,
        dependencies=dependencies,
        dependency_count=len(dependencies) if match else None,
        declares_app_entry=declares_app_entry,
        declares_library=not declares_app_entry,
        details=(("extras", "true"),) if "extras_require" in text else (),
    )


def _parse_setup_cfg(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(text)
    raw = parser.get("options", "install_requires", fallback="")
    names = [
        normalize_python_requirement(line)
        for line in raw.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    dependencies = tuple(dict.fromkeys(name for name in names if name))
    scripts_section = "console_scripts" in text
    return _parsed(
        entry,
        marker,
        dependencies=dependencies,
        dependency_count=len(dependencies),
        declares_app_entry=scripts_section,
        declares_library=not scripts_section,
    )


def _parse_package_json(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise _ManifestParseError("package.json is not a JSON object")
    sections = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
    dependencies: list[str] = []
    optional: list[str] = []
    for section in sections:
        values = data.get(section)
        if not isinstance(values, dict):
            continue
        names = [normalize_ecosystem_name(str(name)) for name in values]
        # Only the production section makes a dependency mandatory.
        if section == "dependencies":
            dependencies.extend(names)
        else:
            optional.extend(names)
    scripts_table = data.get("scripts")
    scripts = (
        tuple(sorted(str(name) for name in scripts_table))
        if isinstance(scripts_table, dict)
        else ()
    )
    start_scripts = {"start", "dev", "serve", "preview", "develop"}
    declares_app_entry = bool(start_scripts.intersection(scripts)) or bool(data.get("bin"))
    declares_library = not declares_app_entry and any(
        key in data for key in ("main", "module", "exports", "types", "files")
    )
    return _parsed(
        entry,
        marker,
        dependencies=tuple(dict.fromkeys(dependencies)),
        optional_dependencies=tuple(dict.fromkeys(optional)),
        dependency_count=len({*dependencies, *optional}),
        scripts=scripts,
        declares_app_entry=declares_app_entry,
        declares_library=declares_library,
    )


def _parse_go_mod(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    dependencies: list[str] = []
    in_block = False
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require"):
            if "(" in line:
                in_block = True
                continue
            parts = line.split()
            if len(parts) >= 2:
                dependencies.append(parts[1].lower())
            continue
        if in_block:
            if line.startswith(")"):
                in_block = False
                continue
            parts = line.split()
            if len(parts) >= 2:
                dependencies.append(parts[0].lower())
    return _parsed(
        entry,
        marker,
        dependencies=tuple(dict.fromkeys(dependencies)),
        dependency_count=len(set(dependencies)),
        declares_library=True,
    )


def _parse_pom(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    root = _xml_root(text)
    dependencies: list[str] = []
    plugin_ids: set[str] = set()
    has_main_class = False
    for element in root.iter():
        name = _local_name(element.tag)
        if name == "dependency":
            artifact = _children_text(element, "artifactId")
            group = _children_text(element, "groupId")
            if artifact:
                dependencies.append(f"{group}:{artifact}".lower() if group else artifact.lower())
        elif name == "plugin":
            artifact = _children_text(element, "artifactId")
            if artifact:
                plugin_ids.add(artifact.lower())
        elif name == "mainClass":
            has_main_class = True
    packaging = (_children_text(root, "packaging") or "jar").lower()
    spring_boot = any("spring-boot" in plugin for plugin in plugin_ids)
    declares_app_entry = has_main_class or spring_boot
    return _parsed(
        entry,
        marker,
        dependencies=tuple(dict.fromkeys(dependencies)),
        dependency_count=len(set(dependencies)),
        declares_app_entry=declares_app_entry,
        declares_library=not declares_app_entry and packaging in {"jar", "pom"},
        details=(("packaging", packaging),),
    )


def _parse_gradle(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    dependencies = tuple(
        dict.fromkeys(normalize_ecosystem_name(match) for match in _GRADLE_DEP_RE.findall(text))
    )
    application_plugin = bool(re.search(r"\bid\s*[\(\s]\s*['\"]application['\"]", text))
    spring_boot = "org.springframework.boot" in text or "bootRun" in text
    library_plugin = bool(re.search(r"\bid\s*[\(\s]\s*['\"]java-library['\"]", text))
    declares_app_entry = application_plugin or spring_boot or "mainClass" in text
    return _parsed(
        entry,
        marker,
        dependencies=dependencies,
        dependency_count=len(dependencies),
        declares_app_entry=declares_app_entry,
        declares_library=library_plugin and not declares_app_entry,
    )


def _parse_cargo(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    data = tomllib.loads(text)
    dependencies: list[str] = []
    optional: list[str] = []
    gated: list[str] = []

    def _collect(table: object, target: list[str], *, is_optional_table: bool) -> None:
        if not isinstance(table, dict):
            return
        for name, spec in table.items():
            normalized = normalize_ecosystem_name(str(name))
            if not normalized:
                continue
            target.append(normalized)
            if is_optional_table and isinstance(spec, dict) and spec.get("optional"):
                optional.append(normalized)

    _collect(data.get("dependencies"), dependencies, is_optional_table=True)
    dependencies = [name for name in dependencies if name not in optional]
    _collect(data.get("dev-dependencies"), optional, is_optional_table=True)
    _collect(data.get("build-dependencies"), optional, is_optional_table=True)
    targets = data.get("target")
    if isinstance(targets, dict):
        for target_name, table in targets.items():
            target_deps = table.get("dependencies") if isinstance(table, dict) else None
            if "windows" not in str(target_name).lower():
                _collect(target_deps, dependencies, is_optional_table=True)
                continue
            if isinstance(target_deps, dict):
                gated.extend(normalize_ecosystem_name(str(name)) for name in target_deps)
    bins = data.get("bin")
    has_bin = bool(bins) if isinstance(bins, list) else isinstance(bins, dict)
    declares_app_entry = has_bin
    declares_library = "lib" in data and not has_bin
    all_dependencies = tuple(dict.fromkeys((*dependencies, *optional, *gated)))
    return _parsed(
        entry,
        marker,
        dependencies=tuple(dict.fromkeys(dependencies)),
        optional_dependencies=tuple(dict.fromkeys(optional)),
        gated_dependencies=tuple(dict.fromkeys(gated)),
        dependency_count=len(all_dependencies),
        declares_app_entry=declares_app_entry,
        declares_library=declares_library,
        details=(("has_lib", "true"),) if "lib" in data else (),
    )


def _parse_csproj(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    root = _xml_root(text)
    dependencies: list[str] = []
    values: dict[str, str] = {}
    for element in root.iter():
        name = _local_name(element.tag)
        if name == "PackageReference":
            include = element.attrib.get("Include")
            if include:
                dependencies.append(normalize_ecosystem_name(include))
        elif name in {
            "OutputType",
            "TargetFramework",
            "TargetFrameworks",
            "UseWPF",
            "UseWindowsForms",
            "WindowsTargetPlatformVersion",
        }:
            text_value = (element.text or "").strip()
            if text_value:
                values.setdefault(name, text_value)
    output_type = values.get("OutputType", "").lower()
    declares_app_entry = output_type in {"exe", "winexe"}
    return _parsed(
        entry,
        marker,
        dependencies=tuple(dict.fromkeys(dependencies)),
        dependency_count=len(set(dependencies)),
        declares_app_entry=declares_app_entry,
        declares_library=output_type in {"", "library"},
        details=tuple(sorted(values.items())),
    )


def _parse_solution(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    project_count = len(re.findall(r"^Project\(", text, re.MULTILINE))
    return _parsed(
        entry,
        marker,
        dependency_count=None,
        details=(("projects", str(project_count)),),
    )


def _parse_dockerfile(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    images = tuple(dict.fromkeys(_DOCKER_FROM_RE.findall(text)))
    has_command = bool(_DOCKER_CMD_RE.search(text))
    return _parsed(
        entry,
        marker,
        dependency_count=None,
        declares_app_entry=has_command,
        details=(
            ("base_images", ",".join(images)),
            ("has_command", "true" if has_command else "false"),
        ),
    )


def _parse_compose(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    images = tuple(dict.fromkeys(_COMPOSE_IMAGE_RE.findall(text)))
    platforms = tuple(dict.fromkeys(_COMPOSE_PLATFORM_RE.findall(text)))
    environment: list[str] = []
    in_environment = False
    environment_indent = 0
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip())
        if stripped.rstrip(":") == "environment" and stripped.endswith(":"):
            in_environment = True
            environment_indent = indent
            continue
        if in_environment:
            if indent <= environment_indent:
                in_environment = False
            else:
                match = _COMPOSE_ENV_KEY_RE.match(raw_line)
                if match:
                    environment.append(match.group(1))
    return _parsed(
        entry,
        marker,
        dependency_count=None,
        declares_app_entry=bool(_COMPOSE_COMMAND_RE.search(text)) or bool(images),
        details=(
            ("images", ",".join(images)),
            ("platforms", ",".join(platforms)),
            ("environment", ",".join(dict.fromkeys(environment))),
        ),
    )


def _parse_composer_json(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise _ManifestParseError("composer.json is not a JSON object")
    require = data.get("require") if isinstance(data.get("require"), dict) else {}
    require_dev = data.get("require-dev") if isinstance(data.get("require-dev"), dict) else {}
    dependencies = tuple(sorted(str(name).lower() for name in require))
    optional = tuple(sorted(str(name).lower() for name in require_dev))
    return _parsed(
        entry,
        marker,
        dependencies=dependencies,
        optional_dependencies=optional,
        dependency_count=len(dependencies) + len(optional),
        declares_library=True,
    )


def _parse_gemfile(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    dependencies = tuple(dict.fromkeys(name.lower() for name in _GEM_RE.findall(text)))
    return _parsed(
        entry,
        marker,
        dependencies=dependencies,
        dependency_count=len(dependencies),
        declares_library=True,
    )


def _parse_unknown(entry: FileEntry, text: str, marker: ManifestMarker) -> ParsedManifest:
    return _parsed(entry, marker, dependency_count=None)


_ManifestParser = Callable[[FileEntry, str, ManifestMarker], ParsedManifest]

_PARSERS: Final[dict[ManifestKind, _ManifestParser]] = {
    ManifestKind.REQUIREMENTS: _parse_requirements,
    ManifestKind.PYPROJECT: _parse_pyproject,
    ManifestKind.SETUP_PY: _parse_setup_py,
    ManifestKind.PIPFILE: _parse_pipfile,
    ManifestKind.PACKAGE_JSON: _parse_package_json,
    ManifestKind.GO_MOD: _parse_go_mod,
    ManifestKind.POM: _parse_pom,
    ManifestKind.GRADLE: _parse_gradle,
    ManifestKind.CARGO: _parse_cargo,
    ManifestKind.COMPOSER: _parse_composer_json,
    ManifestKind.GEMFILE: _parse_gemfile,
    ManifestKind.CSPROJ: _parse_csproj,
    ManifestKind.SOLUTION: _parse_solution,
    ManifestKind.DOCKERFILE: _parse_dockerfile,
    ManifestKind.COMPOSE: _parse_compose,
    ManifestKind.OTHER: _parse_unknown,
}


__all__ = [
    "ParsedManifest",
    "normalize_ecosystem_name",
    "normalize_python_requirement",
    "parse_manifest",
]
