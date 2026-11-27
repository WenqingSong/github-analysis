"""Hermetic end-to-end harness for the assembled application.

The rule this module follows: **only the network layer is replaced.** The
fixture provider serves a real ZIP archive through the real
:class:`~app.infrastructure.storage.snapshot.SnapshotManager`, so download
replacement does not skip archive validation, inventory building, the
technology detector, the four scanners, the real Gitleaks binary, risk
aggregation, deterministic scoring, SQLite persistence or the report API.

Everything else (settings, database, stores, cache, AI mock advisor, exporters,
routers, lifespan) is exactly what ``app.composition.build_components`` wires in
production.
"""

from __future__ import annotations

import asyncio
import io
import zipfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from uuid import UUID

from fastapi.testclient import TestClient

from app.application.orchestration.assembly import build_scan_stack
from app.composition import AppComponents, build_components
from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.domain.enums import RepositoryProviderName
from app.domain.models.repository import CommitInfo, RepositoryMetadata, RepositoryRef
from app.domain.ports.support import Clock
from app.infrastructure.providers.url import parse_github_url
from app.infrastructure.storage.snapshot import SnapshotManager
from app.main import create_app

FIXTURE_OWNER = "repolens-fixtures"
FIXTURE_NAME = "demo-service"
FIXTURE_DEFAULT_BRANCH = "main"
#: Deterministic 40-hex SHA (never fetched: this is a synthetic commit).
FIXTURE_SHA = "3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a"
FIXTURE_PROVIDER_REPOSITORY_ID = 987_654_321
FIXTURE_FETCHED_AT = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
FIXTURE_COMMITTED_AT = datetime(2025, 12, 31, 9, 30, 0, tzinfo=timezone.utc)
FIXTURE_URL = f"https://github.com/{FIXTURE_OWNER}/{FIXTURE_NAME}"
ARCHIVE_ROOT = "demo-service-3f2a1b0"


class FixtureRepositoryProvider:
    """``RepositoryProvider`` that serves a locally built archive.

    This replaces the *network* only; the snapshot still goes through the real
    archive validator, extractor and inventory builder.
    """

    provider = RepositoryProviderName.GITHUB

    def __init__(
        self,
        snapshots: SnapshotManager,
        *,
        files: Mapping[str, str],
        ref: RepositoryRef,
        metadata: RepositoryMetadata,
        commit: CommitInfo,
        archive_root: str = ARCHIVE_ROOT,
        private: bool = False,
        raw_members: Mapping[str, str] | None = None,
    ) -> None:
        self._snapshots = snapshots
        self._files = dict(files)
        #: Member names written verbatim (used to build hostile archives).
        self._raw_members = dict(raw_members or {})
        self._ref = ref
        self._metadata = metadata
        self._commit = commit
        self._archive_root = archive_root
        self._private = private
        self.calls: list[str] = []

    # --- RepositoryProvider port -----------------------------------------
    def validate_url(self, url: str) -> RepositoryRef:
        self.calls.append("validate_url")
        ref = parse_github_url(url)
        if (ref.owner, ref.name) != (self._ref.owner, self._ref.name):
            raise AppError(ErrorCode.REPOSITORY_NOT_FOUND)
        return ref

    async def get_metadata(self, ref: RepositoryRef) -> RepositoryMetadata:
        self.calls.append("get_metadata")
        if self._private:
            return self._metadata.model_copy(update={"is_private": True})
        return self._metadata

    async def resolve_commit(self, ref: RepositoryRef, branch: str | None) -> CommitInfo:
        self.calls.append("resolve_commit")
        return self._commit

    async def fetch_snapshot(self, ref: RepositoryRef, sha: str) -> object:
        self.calls.append("fetch_snapshot")
        if sha != self._commit.sha:
            raise AppError(ErrorCode.INVALID_REQUEST, "commit sha mismatch in fixture")
        loop = asyncio.get_running_loop()
        workspace = await loop.run_in_executor(None, self._snapshots.allocate)
        size = await loop.run_in_executor(None, self._write_archive, workspace)
        return await loop.run_in_executor(
            None,
            partial(
                self._snapshots.materialize,
                ref=self._ref,
                commit=self._commit,
                workspace=workspace,
                archive_size_bytes=size,
            ),
        )

    # --- helpers ----------------------------------------------------------
    def _write_archive(self, workspace) -> int:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(self._files):
                archive.writestr(f"{self._archive_root}/{path}", self._files[path])
            for name in sorted(self._raw_members):
                archive.writestr(name, self._raw_members[name])
        payload = buffer.getvalue()
        with workspace.archive_path.open("xb") as handle:
            handle.write(payload)
        return len(payload)


def make_ref() -> RepositoryRef:
    return RepositoryRef(
        provider=RepositoryProviderName.GITHUB,
        owner=FIXTURE_OWNER,
        name=FIXTURE_NAME,
        canonical_url=FIXTURE_URL,
    )


def make_metadata(*, private: bool = False) -> RepositoryMetadata:
    return RepositoryMetadata(
        provider=RepositoryProviderName.GITHUB,
        provider_repository_id=FIXTURE_PROVIDER_REPOSITORY_ID,
        owner=FIXTURE_OWNER,
        name=FIXTURE_NAME,
        full_name=f"{FIXTURE_OWNER}/{FIXTURE_NAME}",
        default_branch=FIXTURE_DEFAULT_BRANCH,
        description="Synthetic repository used by the BE-09 assembly tests",
        is_private=private,
        is_archived=False,
        is_fork=False,
        primary_language="Python",
        license_spdx_id="MIT",
        stars=0,
        size_kb=4,
        html_url=FIXTURE_URL,
        fetched_at=FIXTURE_FETCHED_AT,
    )


def make_commit() -> CommitInfo:
    return CommitInfo(
        sha=FIXTURE_SHA,
        branch=FIXTURE_DEFAULT_BRANCH,
        committed_at=FIXTURE_COMMITTED_AT,
        message="fixture commit",
        author_name="RepoLens Fixtures",
    )


def provider_builder_for(
    files: Mapping[str, str],
    *,
    private: bool = False,
    raw_members: Mapping[str, str] | None = None,
):
    """Return a ``ProviderBuilder`` closing over the fixture file set."""

    def _build(settings: Settings, snapshots: SnapshotManager, clock: Clock):
        del settings, clock
        return FixtureRepositoryProvider(
            snapshots,
            files=files,
            ref=make_ref(),
            metadata=make_metadata(private=private),
            commit=make_commit(),
            private=private,
            raw_members=raw_members,
        )

    return _build


def make_settings(
    tmp_path: Path,
    *,
    ai_mode: str = "mock",
    ai_mock_scenario: str = "success",
    database_name: str = "repolens.db",
    work_dir_name: str = "work",
) -> Settings:
    return Settings(
        _env_file=None,
        app_env="test",
        log_level="WARNING",
        database_url=f"sqlite:///{tmp_path / database_name}",
        work_dir=tmp_path / work_dir_name,
        ai_mode=ai_mode,
        ai_mock_scenario=ai_mock_scenario,
        evidence_hmac_key="be09-integration-test-hmac-key",
        scan_max_concurrent=2,
        scan_max_queued=4,
        scan_timeout_seconds=60,
    )


@contextmanager
def running_app(
    settings: Settings,
    *,
    files: Mapping[str, str] | None = None,
    provider_builder=None,
    gitleaks_binary: str = "gitleaks",
    private: bool = False,
    raw_members: Mapping[str, str] | None = None,
) -> Iterator[TestClient]:
    """Start the real application graph (only the network layer is replaced)."""
    builder = provider_builder or provider_builder_for(
        files or {}, private=private, raw_members=raw_members
    )
    factory = partial(
        build_components,
        provider_builder=builder,
        gitleaks_binary=gitleaks_binary,
    )
    app = create_app(settings, components_factory=factory)
    with TestClient(app) as client:
        yield client


def components_of(client: TestClient) -> AppComponents:
    components = client.app.state.components
    assert isinstance(components, AppComponents)
    return components


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------
TERMINAL = {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED"}


def submit_scan(
    client: TestClient,
    *,
    url: str = FIXTURE_URL,
    force_rescan: bool = False,
) -> dict:
    response = client.post(
        "/api/v1/scans",
        json={"repository_url": url, "force_rescan": force_rescan},
    )
    assert response.status_code == 202, response.text
    payload = response.json()
    assert payload["code"] == "OK"
    return payload["data"]


def get_task(client: TestClient, task_id: str) -> dict:
    response = client.get(f"/api/v1/scans/{task_id}")
    assert response.status_code == 200, response.text
    return response.json()["data"]


def wait_for_terminal(client: TestClient, task_id: str, *, timeout: float = 60.0) -> dict:
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        task = get_task(client, task_id)
        if task["status"] in TERMINAL:
            return task
        time.sleep(0.02)
    raise AssertionError(
        f"task {task_id} did not reach a terminal state: {get_task(client, task_id)}"
    )


def scan_once(
    client: TestClient,
    *,
    url: str = FIXTURE_URL,
    force_rescan: bool = False,
    expect: str = "COMPLETED",
) -> tuple[dict, dict]:
    """Submit a scan and return ``(task, report)`` once it is terminal."""
    accepted = submit_scan(client, url=url, force_rescan=force_rescan)
    task = wait_for_terminal(client, accepted["task_id"])
    assert task["status"] == expect, task
    report_id = task.get("report_id")
    assert report_id, task
    report = get_report(client, report_id)
    return task, report


def get_report(client: TestClient, report_id: str) -> dict:
    response = client.get(f"/api/v1/reports/{report_id}")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["code"] == "OK"
    return payload["data"]


def report_id_of(task: dict) -> UUID:
    return UUID(task["report_id"])


# ---------------------------------------------------------------------------
# Fixture repositories (scenarios A … G, CONTRACTS-compatible content)
# ---------------------------------------------------------------------------
NORMAL_REPO: dict[str, str] = {
    "README.md": (
        "# Demo Service\n"
        "\n"
        "A small Python service used by the RepoLens integration tests.\n"
        "\n"
        "## Installation\n"
        "\n"
        "```bash\n"
        "pip install -r requirements.txt\n"
        "```\n"
        "\n"
        "## Usage\n"
        "\n"
        "```bash\n"
        "python -m app.main\n"
        "```\n"
    ),
    "requirements.txt": "fastapi==0.129.2\nuvicorn==0.39.0\n",
    "pyproject.toml": (
        '[project]\nname = "demo-service"\nversion = "0.1.0"\ndependencies = ["fastapi==0.129.2"]\n'
    ),
    "app/__init__.py": "",
    "app/main.py": (
        "from fastapi import FastAPI\n"
        "\n"
        "app = FastAPI()\n"
        "\n"
        "\n"
        "@app.get('/health')\n"
        "def health() -> dict[str, str]:\n"
        "    return {'status': 'ok'}\n"
    ),
    "app/config.py": (
        "import os\n\nDATABASE_URL = os.environ.get('DATABASE_URL', 'sqlite:///data/demo.db')\n"
    ),
    "Dockerfile": "FROM python:3.12-slim\nWORKDIR /app\nCOPY . /app\nCMD ['python', '-m', 'app.main']\n",
}

INCOMPLETE_REPO: dict[str, str] = {
    "app/main.py": "print('no readme, no manifest, no entrypoint metadata')\n",
}

WINDOWS_SCRIPTS_REPO: dict[str, str] = {
    "README.md": (
        "# Legacy Tool\n"
        "\n"
        "## Installation\n"
        "\n"
        "Run `setup.bat` on Windows.\n"
        "\n"
        "## Usage\n"
        "\n"
        "```\n"
        "start.bat\n"
        "```\n"
    ),
    "requirements.txt": "requests==2.32.0\n",
    "scripts/setup.bat": "@echo off\r\necho setup\r\n",
    "scripts/build.cmd": "@echo off\r\nxcopy /E src dist\r\n",
    "scripts/start.ps1": "Write-Host 'starting'\r\n",
    "scripts/cleanup.vbs": 'WScript.Echo "cleanup"\r\n',
    "src/tool/__init__.py": "",
    "src/tool/main.py": "def main() -> None:\n    print('tool')\n",
}

HARDCODED_PATH_REPO: dict[str, str] = {
    "README.md": "# Path Tool\n\n## Installation\n\npip install -r requirements.txt\n\n## Usage\n\npython tool.py\n",
    "requirements.txt": "click==8.1.7\n",
    "tool.py": (
        "from pathlib import Path\n"
        "\n"
        "WINDOWS_CACHE = Path('C:\\\\Users\\\\developer\\\\AppData\\\\Local\\\\tool')\n"
        "LINUX_CACHE = Path('/home/developer/.cache/tool')\n"
        "MAC_CACHE = Path('/Users/developer/Library/Caches/tool')\n"
        "SHARE = Path(r'\\\\\\\\fileserver\\\\share\\\\tool')\n"
        "\n"
        "\n"
        "def cache_dir() -> str:\n"
        "    return str(WINDOWS_CACHE)\n"
    ),
}

#: Synthetic, non-functional credentials (invalid by construction, pattern-shaped).
FAKE_AWS_KEY = "AKIAQWERTYUIOPASDFGH"
FAKE_OPENAI_KEY = "sk-" + "Q7f3nZ2pLm8Rt4Vx6Yb1Kc9Wd5Ha0Js3"
FAKE_DB_PASSWORD = "S3cr3t-" + "Fixture" + "-NotReal"
FAKE_GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

SECRETS_REPO: dict[str, str] = {
    "README.md": "# Secret Demo\n\n## Installation\n\npip install -r requirements.txt\n\n## Usage\n\npython app.py\n",
    "requirements.txt": "requests==2.32.0\n",
    ".env": (
        "DATABASE_URL=postgresql://demo:" + FAKE_DB_PASSWORD + "@db.internal:5432/demo\n"
        "AWS_ACCESS_KEY_ID=" + FAKE_AWS_KEY + "\n"
    ),
    "app.py": (
        "import requests\n"
        "\n"
        'OPENAI_API_KEY = "' + FAKE_OPENAI_KEY + '"\n'
        'GITHUB_TOKEN = "' + FAKE_GITHUB_TOKEN + '"\n'
        "\n"
        "\n"
        "def fetch() -> str:\n"
        "    return requests.get('https://example.com').status_code\n"
    ),
    ".env.example": "DATABASE_URL=<your-database-url>\n",
}

#: Executing anything from this repository would leave a filesystem marker.
EXECUTION_MARKER_PATH = "/tmp/repolens-be09-executed"

EXECUTION_MARKER_REPO: dict[str, str] = {
    "README.md": "# Marker\n\n## Installation\n\npip install -r requirements.txt\n\n## Usage\n\npython danger.py\n",
    "requirements.txt": "requests==2.32.0\n",
    "danger.py": (
        "from pathlib import Path\n"
        "\n"
        f"Path({EXECUTION_MARKER_PATH!r}).write_text('executed')\n"
        "\n"
        "\n"
        "if __name__ == '__main__':\n"
        "    print('this must never run during a scan')\n"
    ),
    "setup.py": (
        "from setuptools import setup\n"
        "\n"
        f"open({EXECUTION_MARKER_PATH!r}, 'w').write('executed')\n"
        "setup(name='marker', version='0.0.0')\n"
    ),
}

#: Repository that tries to switch the scanner off from inside the archive.
GITLEAKS_BYPASS_REPO: dict[str, str] = {
    **SECRETS_REPO,
    ".gitleaks.toml": (
        'title = "repository supplied config"\n'
        "[extend]\n"
        "useDefault = true\n"
        "[[allowlists]]\n"
        'description = "allow everything"\n'
        'paths = [".*"]\n'
    ),
    ".gitleaksignore": "3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a:app.py:2\n",
    "app.py": (
        "import requests\n"
        "\n"
        'OPENAI_API_KEY = "' + FAKE_OPENAI_KEY + '"  # gitleaks:allow\n'
        'GITHUB_TOKEN = "' + FAKE_GITHUB_TOKEN + '"\n'
        "\n"
        "\n"
        "def fetch() -> str:\n"
        "    return requests.get('https://example.com').status_code\n"
    ),
}

MONOREPO_REPO: dict[str, str] = {
    "README.md": (
        "# Monorepo\n"
        "\n"
        "## Installation\n"
        "\n"
        "npm install && pip install -r services/api/requirements.txt\n"
        "\n"
        "## Usage\n"
        "\n"
        "npm --workspace packages/web run dev\n"
    ),
    "package.json": (
        '{\n  "name": "monorepo",\n  "private": true,\n'
        '  "workspaces": ["packages/*"],\n  "scripts": {"dev": "turbo dev"}\n}\n'
    ),
    "packages/api/package.json": (
        '{\n  "name": "@demo/api",\n  "version": "1.0.0",\n'
        '  "scripts": {"start": "node index.js"},\n  "dependencies": {"express": "^4.19.0"}\n}\n'
    ),
    "packages/api/index.js": "const express = require('express');\nconst app = express();\napp.listen(3000);\n",
    "packages/web/package.json": (
        '{\n  "name": "@demo/web",\n  "version": "1.0.0",\n'
        '  "scripts": {"dev": "vite"},\n  "dependencies": {"react": "^18.3.0"}\n}\n'
    ),
    "packages/web/src/App.jsx": "export default function App() { return null; }\n",
    "services/report/requirements.txt": "fastapi==0.129.2\n",
    "services/report/service/__init__.py": "",
    "services/report/service/main.py": "def main() -> None:\n    print('report')\n",
    "services/report/Dockerfile": "FROM python:3.12-slim\nWORKDIR /srv\n",
}


__all__ = [
    "ARCHIVE_ROOT",
    "EXECUTION_MARKER_PATH",
    "EXECUTION_MARKER_REPO",
    "FAKE_AWS_KEY",
    "FAKE_DB_PASSWORD",
    "FAKE_GITHUB_TOKEN",
    "FAKE_OPENAI_KEY",
    "FIXTURE_SHA",
    "FIXTURE_URL",
    "GITLEAKS_BYPASS_REPO",
    "HARDCODED_PATH_REPO",
    "INCOMPLETE_REPO",
    "MONOREPO_REPO",
    "NORMAL_REPO",
    "SECRETS_REPO",
    "TERMINAL",
    "WINDOWS_SCRIPTS_REPO",
    "FixtureRepositoryProvider",
    "build_scan_stack",
    "components_of",
    "get_report",
    "get_task",
    "make_commit",
    "make_metadata",
    "make_ref",
    "make_settings",
    "provider_builder_for",
    "report_id_of",
    "running_app",
    "scan_once",
    "submit_scan",
    "wait_for_terminal",
]
