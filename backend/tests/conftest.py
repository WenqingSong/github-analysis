"""Shared test fixtures.

Rules (see CONTRACTS.md §9): no network, no real secrets, no real LLM, each test
gets its own SQLite path, and no test may pass with an empty body.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from tests.factories.builders import (
    make_coverage,
    make_finding,
    make_inventory,
    make_report,
    make_scan_context,
    make_score,
)
from tests.fakes.fakes import InMemoryFileReader


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        app_env="test",
        log_level="WARNING",
        database_url=f"sqlite:///{tmp_path / 'repolens-test.db'}",
        work_dir=tmp_path / "work",
        ai_mode="mock",
        evidence_hmac_key="test-only-hmac-key",
    )


@pytest.fixture()
def client(settings: Settings) -> Iterator[TestClient]:
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def inventory():
    return make_inventory()


@pytest.fixture()
def reader() -> InMemoryFileReader:
    return InMemoryFileReader(
        {
            "README.md": "# Demo\n",
            "requirements.txt": "fastapi==0.115.0\n",
            "app/main.py": "print('hello')\n",
        }
    )


@pytest.fixture()
def scan_context(inventory, reader):
    return make_scan_context(inventory=inventory, reader=reader)


@pytest.fixture()
def finding():
    return make_finding()


@pytest.fixture()
def coverage():
    return make_coverage()


@pytest.fixture()
def score():
    return make_score()


@pytest.fixture()
def report(finding, coverage, score):
    return make_report(findings=(finding,), coverage=coverage, score=score)
