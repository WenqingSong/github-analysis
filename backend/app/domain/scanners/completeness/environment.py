"""Environment-variable / external-configuration dependency detection (CMP-006).

A project only needs environment documentation when something actually reads
configuration from the environment. Declaring ``pywin32`` or having a README is
not enough; the signals below are collected from templates, manifests, compose
files and configuration modules.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from app.domain.enums import ManifestKind
from app.domain.models.snapshot import FileEntry
from app.domain.scanners.completeness.readme import ReadmeSignals
from app.domain.scanners.technology.manifests import ParsedManifest
from app.domain.scanners.technology.support import basename, normalize_path

ENV_TEMPLATE_NAMES: Final[frozenset[str]] = frozenset(
    {
        ".env.defaults",
        ".env.dist",
        ".env.example",
        ".env.sample",
        ".env.template",
        "env.example",
        "example.env",
    }
)

#: Dependencies that exist to read configuration from the environment.
ENV_DEPENDENCIES: Final[frozenset[str]] = frozenset(
    {
        "@nestjs/config",
        "config",
        "dotenv",
        "dotenv-cli",
        "dotenv-expand",
        "dotenv-safe",
        "dotenvy",
        "dynaconf",
        "environs",
        "figment",
        "github.com/caarlos0/env/v11",
        "github.com/joho/godotenv",
        "github.com/spf13/viper",
        "pydantic-settings",
        "python-decouple",
        "python-dotenv",
    }
)

ENV_USAGE_RE: Final[re.Pattern[str]] = re.compile(
    r"os\.environ|os\.getenv|from\s+os\s+import\s+getenv|process\.env\.|Deno\.env"
    r"|os\.Getenv|os\.LookupEnv|GetEnvironmentVariable|Environment\.GetEnvironmentVariable"
    r"|std::env::var|env::var\(|ENV\[|System\.getenv|getenv\("
)

_COMPOSE_ENV_DETAIL: Final[str] = "environment"


@dataclass(frozen=True, slots=True)
class EnvironmentEvidence:
    """What CMP-006 needs to decide applicability and documentation."""

    required: bool
    documented: bool
    templates: tuple[str, ...] = ()
    evidence_paths: tuple[str, ...] = ()
    variables: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()


def detect_environment_requirements(
    *,
    entries: Sequence[FileEntry],
    manifests: Sequence[ParsedManifest],
    config_texts: Mapping[str, str],
    readme: ReadmeSignals | None,
) -> EnvironmentEvidence:
    """Collect environment/config signals from the snapshot."""
    templates = tuple(
        sorted(
            entry.path for entry in entries if basename(entry.path).lower() in ENV_TEMPLATE_NAMES
        )
    )
    reasons: list[str] = []
    evidence_paths: list[str] = list(templates)
    variables: dict[str, None] = {}

    if templates:
        reasons.append(f"environment template(s) present: {', '.join(templates[:3])}")

    for manifest in manifests:
        names = {name.lower() for name in manifest.all_dependencies}
        matched = sorted(names.intersection(ENV_DEPENDENCIES))
        if matched:
            reasons.append(f"{manifest.path} depends on {', '.join(matched[:3])}")
            evidence_paths.append(manifest.path)
        if manifest.kind is ManifestKind.COMPOSE:
            compose_variables = (manifest.detail(_COMPOSE_ENV_DETAIL) or "").split(",")
            compose_variables = [name for name in compose_variables if name]
            if compose_variables:
                reasons.append(f"{manifest.path} declares container environment variables")
                evidence_paths.append(manifest.path)
                for name in compose_variables:
                    variables.setdefault(name, None)

    for path, text in config_texts.items():
        if ENV_USAGE_RE.search(text):
            reasons.append(f"{path} reads configuration from the environment")
            evidence_paths.append(path)

    if readme is not None:
        for name in readme.env_names:
            variables.setdefault(name, None)

    required = bool(reasons)
    documented = bool(templates)
    if not documented and readme is not None:
        documented = readme.config_line is not None or bool(readme.env_names)
    if not documented:
        documented = bool(variables)

    unique_evidence = tuple(sorted(dict.fromkeys(normalize_path(path) for path in evidence_paths)))
    return EnvironmentEvidence(
        required=required,
        documented=documented,
        templates=templates,
        evidence_paths=unique_evidence[:20],
        variables=tuple(sorted(variables)[:20]),
        reasons=tuple(dict.fromkeys(reasons)),
    )


__all__ = [
    "ENV_DEPENDENCIES",
    "ENV_TEMPLATE_NAMES",
    "ENV_USAGE_RE",
    "EnvironmentEvidence",
    "detect_environment_requirements",
]
