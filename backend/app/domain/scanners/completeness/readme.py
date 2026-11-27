"""README discovery and content analysis (CMP-001 … CMP-003, CMP-006).

The analysis is deliberately keyword based and bilingual (English + Chinese):
the goal is to tell "there is a real installation/run instruction" from "there
is only a heading", not to understand prose.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from app.domain.scanners.technology.markers import README_NAMES, is_readme_name
from app.domain.scanners.technology.support import basename, normalize_path, parent_dir

_HEADING_RE: Final[re.Pattern[str]] = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_RST_UNDERLINE_RE: Final[re.Pattern[str]] = re.compile(r"^([=\-~^*#]{3,})\s*$")
_FENCE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(```|~~~)")

_INSTALL_HEADING_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:install|installation|installing|setup|set[ -]?up|prerequisites?|requirements?|"
    r"dependencies|dependency|getting[ -]started|quick[ -]?start|build|building|compile)\b"
    r"|安装|依赖|环境准备|准备工作|准备环境|快速开始|构建|开始使用",
    re.IGNORECASE,
)
_RUN_HEADING_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:run|running|usage|use|using|start|starting|launch|launching|execute|executing|"
    r"serve|serving|development|quick[ -]?start|quickstart|getting[ -]started)\b"
    r"|运行|启动|使用|执行|开发|快速开始|如何运行|运行方式|使用方式",
    re.IGNORECASE,
)
_CONFIG_HEADING_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:config|configuration|configure|environment|env|variables?|settings?)\b"
    r"|配置|环境变量|设置",
    re.IGNORECASE,
)

_INSTALL_COMMAND_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:pip3?|python\s+-m\s+pip|uv|poetry|pipenv|conda)\s+(?:install|add|sync|lock)\b"
    r"|\b(?:npm|npx|yarn|pnpm|bun)\s+(?:install|add|ci|i|sync)\b"
    r"|\bgo\s+(?:get|mod\s+download)\b"
    r"|\bcargo\s+(?:build|fetch|install)\b"
    r"|\b(?:mvn|mvnw|gradle|gradlew)\b[^\n]*\b(?:install|dependency|package|build|assemble)\b"
    r"|\bdotnet\s+(?:restore|build)\b"
    r"|\b(?:composer|bundle|gem)\s+install\b"
    r"|\b(?:apt-get|apt|brew|choco|winget|dnf|yum|apk)\s+install\b"
    r"|\bdocker\s+(?:build|pull)\b"
    r"|\bmake\s+(?:install|setup|deps)\b",
    re.IGNORECASE,
)
_RUN_COMMAND_RE: Final[re.Pattern[str]] = re.compile(
    r"\bnpm\s+(?:start|run\s+(?:dev|start|serve|preview))\b"
    r"|\b(?:yarn|pnpm|bun)\s+(?:start|dev|serve|run\s+\w+)\b"
    r"|\b(?:python3?|py)\s+[\w./-]+\.py\b"
    r"|\b(?:uvicorn|gunicorn|hypercorn|daphne)\b"
    r"|\bflask\s+run\b|\bfastapi\s+(?:dev|run)\b|\bstreamlit\s+run\b"
    r"|\bmanage\.py\s+runserver\b"
    r"|\bgo\s+run\b"
    r"|\bcargo\s+run\b"
    r"|\bdotnet\s+run\b"
    r"|\b(?:mvn|mvnw|gradle|gradlew)\b[^\n]*\b(?:spring-boot:run|bootRun|exec:java|quarkus:dev|run)\b"
    r"|\bjava\s+-jar\b"
    r"|\bdocker(?:\s+compose|\s+run)\b"
    r"|\bdocker-compose\s+up\b"
    r"|\bmake\s+(?:run|start|dev|serve)\b"
    r"|\b(?:bash|sh|zsh|pwsh|powershell)\s+[\w./-]+\.(?:sh|ps1)\b"
    r"|\bnode\s+[\w./-]+\.(?:js|mjs|cjs)\b"
    r"|\bdeno\s+(?:run|task)\b"
    r"|\b\./[\w./-]+\b",
    re.IGNORECASE,
)

_ENV_VAR_RE: Final[re.Pattern[str]] = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b")
_CROSS_PLATFORM_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:linux|macos|mac\s?os|unix|posix|cross[ -]platform)\b|跨平台|多平台",
    re.IGNORECASE,
)
_PWSH_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:pwsh|powershell\s*(?:7|core)|powershell\s+7)\b", re.IGNORECASE
)


@dataclass(frozen=True, slots=True)
class Section:
    title: str
    line: int
    level: int
    body: tuple[tuple[int, str], ...]

    @property
    def has_content(self) -> bool:
        for _, raw_line in self.body:
            stripped = raw_line.strip()
            if not stripped or _FENCE_RE.match(stripped) or stripped.startswith("[!["):
                continue
            if sum(character.isalnum() for character in stripped) >= 3:
                return True
        return False


@dataclass(frozen=True, slots=True)
class ReadmeSignals:
    path: str
    line_count: int
    has_install_instructions: bool
    install_line: int | None
    install_snippet: str | None
    has_run_instructions: bool
    run_line: int | None
    run_snippet: str | None
    config_line: int | None
    config_snippet: str | None
    env_names: tuple[str, ...]
    mentions_environment: bool
    mentions_cross_platform: bool
    mentions_pwsh: bool
    first_line: int | None
    first_snippet: str | None


def find_readme(paths: Iterable[str], root: str = "") -> str | None:
    """Locate the README of ``root`` (``docs/README.md`` fallback for the root)."""
    root_value = normalize_path(root)
    normalized = [normalize_path(path) for path in paths]
    candidates = [
        path
        for path in normalized
        if parent_dir(path) == root_value and is_readme_name(basename(path))
    ]
    if not candidates and not root_value:
        candidates = [
            path
            for path in normalized
            if parent_dir(path).lower() in {"doc", "docs"} and is_readme_name(basename(path))
        ]
    if not candidates:
        return None

    def _rank(path: str) -> tuple[int, str]:
        name = basename(path).lower()
        try:
            index = README_NAMES.index(name)
        except ValueError:
            index = len(README_NAMES)
        return (index, path)

    return min(candidates, key=_rank)


def analyse_readme(path: str, text: str) -> ReadmeSignals:
    """Extract install/run/config evidence from README text."""
    lines = text.splitlines()
    sections = _sections(lines)

    install_section = _first_section(sections, _INSTALL_HEADING_RE)
    run_section = _first_section(sections, _RUN_HEADING_RE)
    config_section = _first_section(sections, _CONFIG_HEADING_RE)

    install_command = _first_command(lines, _INSTALL_COMMAND_RE)
    run_command = _first_command(lines, _RUN_COMMAND_RE)

    has_install = install_command is not None or (
        install_section is not None and install_section.has_content
    )
    has_run = run_command is not None or (run_section is not None and run_section.has_content)

    install_line, install_snippet = _evidence_pair(install_command, install_section)
    run_line, run_snippet = _evidence_pair(run_command, run_section)
    config_line, config_snippet = _evidence_pair(None, config_section)
    first_line, first_snippet = _first_meaningful_line(lines)

    env_names: dict[str, None] = {}
    for match in _ENV_VAR_RE.findall(text):
        if len(match) <= 64:
            env_names.setdefault(match, None)
    mentions_environment = config_section is not None or bool(env_names)

    return ReadmeSignals(
        path=normalize_path(path),
        line_count=len(lines),
        has_install_instructions=has_install,
        install_line=install_line,
        install_snippet=install_snippet,
        has_run_instructions=has_run,
        run_line=run_line,
        run_snippet=run_snippet,
        config_line=config_line,
        config_snippet=config_snippet,
        env_names=tuple(sorted(env_names)[:20]),
        mentions_environment=mentions_environment,
        mentions_cross_platform=bool(_CROSS_PLATFORM_RE.search(text)),
        mentions_pwsh=bool(_PWSH_RE.search(text)),
        first_line=first_line,
        first_snippet=first_snippet,
    )


def _sections(lines: Sequence[str]) -> tuple[Section, ...]:
    sections: list[Section] = []
    titles: list[str] = []
    starts: list[int] = []
    levels: list[int] = []
    bodies: list[list[tuple[int, str]]] = []
    in_fence = False

    for index, raw_line in enumerate(lines):
        stripped = raw_line.strip()
        if _FENCE_RE.match(stripped):
            in_fence = not in_fence
            if bodies:
                bodies[-1].append((index + 1, raw_line))
            continue
        if in_fence:
            if bodies:
                bodies[-1].append((index + 1, raw_line))
            continue

        title: str | None = None
        level = 0
        heading = _HEADING_RE.match(raw_line)
        if heading is not None:
            title = heading.group(2).strip()
            level = len(heading.group(1))
        elif (
            stripped
            and len(stripped) <= 80
            and not raw_line.startswith((" ", "\t"))
            and index + 1 < len(lines)
            and _RST_UNDERLINE_RE.match(lines[index + 1])
            and stripped[0].isalnum()
        ):
            title = stripped
            level = 1

        if title:
            titles.append(title)
            starts.append(index + 1)
            levels.append(level)
            bodies.append([])
        elif bodies:
            bodies[-1].append((index + 1, raw_line))

    for title, start, level, body in zip(titles, starts, levels, bodies, strict=True):
        sections.append(Section(title=title, line=start, level=level, body=tuple(body)))
    return tuple(sections)


def _first_section(sections: Sequence[Section], pattern: re.Pattern[str]) -> Section | None:
    for section in sections:
        if pattern.search(section.title):
            return section
    return None


def _first_command(lines: Sequence[str], pattern: re.Pattern[str]) -> tuple[int, str] | None:
    for index, raw_line in enumerate(lines):
        if pattern.search(raw_line):
            return index + 1, raw_line.strip()
    return None


def _evidence_pair(
    command: tuple[int, str] | None,
    section: Section | None,
) -> tuple[int | None, str | None]:
    if command is not None:
        return command[0], command[1][:300]
    if section is not None:
        return section.line, section.title[:300]
    return None, None


def _first_meaningful_line(lines: Sequence[str]) -> tuple[int | None, str | None]:
    for index, raw_line in enumerate(lines):
        stripped = raw_line.strip().lstrip("#").strip()
        if sum(character.isalnum() for character in stripped) >= 3:
            return index + 1, stripped[:300]
    return None, None


__all__ = ["ReadmeSignals", "Section", "analyse_readme", "find_readme"]
