"""File context classification for the security scanner.

The same credential in ``README.md`` and in ``app/settings.py`` is still a leak
(CONTRACTS.md §10.9 forbids silently ignoring ``docs/``/``tests/``), but the
confidence must reflect that documentation frequently contains fake examples.
This module is the single place that decides the context flags.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath

_DOC_SUFFIXES = frozenset({".md", ".markdown", ".mdx", ".rst", ".adoc", ".asciidoc", ".org"})
_DOC_PREFIXES = ("docs/", "doc/", "documentation/", "website/", "site/", "blog/")
_DOC_NAMES = frozenset(
    {
        "readme",
        "license",
        "licence",
        "changelog",
        "changes",
        "contributing",
        "authors",
        "notice",
        "security",
        "code_of_conduct",
        "support",
        "faq",
    }
)
_EXAMPLE_PREFIXES = ("examples/", "example/", "samples/", "sample/", "demo/", "demos/")
_TEST_PREFIXES = ("tests/", "test/", "spec/", "specs/", "__tests__/", "testing/")
_TEST_SUFFIXES = (".test", ".spec")
_CONFIG_SUFFIXES = frozenset(
    {
        ".cfg",
        ".conf",
        ".cs",
        ".env",
        ".go",
        ".ini",
        ".java",
        ".js",
        ".json",
        ".kt",
        ".php",
        ".properties",
        ".py",
        ".rb",
        ".rs",
        ".sh",
        ".toml",
        ".ts",
        ".xml",
        ".yaml",
        ".yml",
    }
)
_CONFIG_NAMES = frozenset(
    {
        "dockerfile",
        "containerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "makefile",
        "procfile",
    }
)
_ENV_TEMPLATE_MARKERS = (".example", ".sample", ".template", ".dist", ".defaults", ".tpl")


@dataclass(frozen=True, slots=True)
class FileFlags:
    """How a path should influence confidence (never whether it is scanned)."""

    is_documentation: bool
    is_example: bool
    is_test: bool
    is_env_file: bool
    is_env_template: bool
    is_config: bool

    @property
    def is_low_signal_context(self) -> bool:
        """Documentation, examples, tests and templates carry fake values often."""
        return self.is_documentation or self.is_example or self.is_test or self.is_env_template


def basename(path: str) -> str:
    return PurePosixPath(path.replace("\\", "/")).name


def is_env_template_name(name: str) -> bool:
    lowered = name.lower()
    if not lowered.startswith(".env") and not lowered.endswith(".env"):
        return False
    return any(marker in lowered for marker in _ENV_TEMPLATE_MARKERS)


def is_env_file_name(name: str) -> bool:
    lowered = name.lower()
    if is_env_template_name(lowered):
        return False
    return lowered == ".env" or lowered.startswith(".env.")


def classify_file(path: str) -> FileFlags:
    normalized = path.replace("\\", "/")
    lowered = normalized.lower()
    name = basename(lowered)
    suffix = PurePosixPath(name).suffix

    is_template = is_env_template_name(name)
    is_env_file = is_env_file_name(name)
    is_documentation = (
        suffix in _DOC_SUFFIXES
        or lowered.startswith(_DOC_PREFIXES)
        or name.rsplit(".", 1)[0] in _DOC_NAMES
    )
    is_example = lowered.startswith(_EXAMPLE_PREFIXES) or (
        ("example" in name or "sample" in name) and not is_template
    )
    is_test = (
        lowered.startswith(_TEST_PREFIXES)
        or name.startswith("test_")
        or "_test." in name
        or name.endswith(_TEST_SUFFIXES)
        or ".test." in name
        or ".spec." in name
    )
    is_config = (
        is_env_file
        or is_template
        or suffix in _CONFIG_SUFFIXES
        or name in _CONFIG_NAMES
        or name.startswith("dockerfile.")
    )
    return FileFlags(
        is_documentation=is_documentation,
        is_example=is_example,
        is_test=is_test,
        is_env_file=is_env_file,
        is_env_template=is_template,
        is_config=is_config,
    )


__all__ = [
    "FileFlags",
    "basename",
    "classify_file",
    "is_env_file_name",
    "is_env_template_name",
]
