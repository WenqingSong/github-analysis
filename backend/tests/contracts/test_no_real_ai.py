"""Real AI is opt-in and no provider SDK or alternative endpoint is bundled."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app.core.config import Settings
from app.domain.enums import AIMode

APP_ROOT = Path(__file__).resolve().parents[2] / "app"

FORBIDDEN_IMPORT_ROOTS = {
    "openai",
    "anthropic",
    "google",
    "litellm",
    "ollama",
    "cohere",
    "mistralai",
    "transformers",
    "langchain",
    "llama_index",
}

FORBIDDEN_HOSTS = (
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.cohere.ai",
    "api.mistral.ai",
)


def _python_files() -> list[Path]:
    return sorted(APP_ROOT.rglob("*.py"))


def test_application_source_exists() -> None:
    assert len(_python_files()) >= 20


@pytest.mark.parametrize("path", _python_files(), ids=lambda path: path.name)
def test_no_llm_sdk_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in FORBIDDEN_IMPORT_ROOTS, (
                    f"{path.name} imports {alias.name}"
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in FORBIDDEN_IMPORT_ROOTS, (
                f"{path.name} imports from {node.module}"
            )


@pytest.mark.parametrize("path", _python_files(), ids=lambda path: path.name)
def test_no_provider_endpoints(path: Path) -> None:
    source = path.read_text(encoding="utf-8").lower()
    for host in FORBIDDEN_HOSTS:
        assert host not in source, f"{path.name} references {host}"


def test_default_mode_is_mock() -> None:
    settings = Settings(_env_file=None)
    assert settings.ai_mode is AIMode.mock


def test_disabled_mode_needs_no_credentials() -> None:
    settings = Settings(_env_file=None, ai_mode="disabled")
    assert settings.ai_real_available is False
