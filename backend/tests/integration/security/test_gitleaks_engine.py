"""Real Gitleaks integration: risk, no-risk, failure, timeout, cancellation.

These tests execute the binary installed in the development image.  They are
skipped when ``gitleaks`` is not on ``PATH`` (host Python) and marked ``slow``
so the default offline suite never depends on a subprocess.
"""

from __future__ import annotations

import os
import shutil
import threading
import time
from pathlib import Path

import pytest

from app.domain.enums import EngineStatus, ExcludedReason, FindingSource, ScannerStatus
from app.domain.models.scanning import CancellationToken
from app.domain.scanners.security import SecurityScanner
from app.infrastructure.security.gitleaks import GitleaksSecretEngine
from app.infrastructure.security.redactor import HmacRedactor
from tests.factories import make_file_entry, make_inventory, make_scan_context
from tests.fakes import InMemoryFileReader
from tests.unit.scanners_security.support import (
    AWS_ACCESS_KEY,
    GITHUB_TOKEN,
    OPENAI_KEY,
    TENCENT_ID,
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.slow,
    pytest.mark.skipif(
        shutil.which("gitleaks") is None,
        reason="gitleaks binary is not installed on this host",
    ),
]

REDACTOR = HmacRedactor("be04-integration-hmac-key")
SECOND_AWS_KEY = "ASIAQWERTYUIOPASDFGH"


def build_inventory(files: dict[str, str]):
    entries = [
        make_file_entry(path, size_bytes=len(text), line_count=max(1, len(text.splitlines())))
        for path, text in files.items()
    ]
    return make_inventory(entries)


def run_engine(tmp_path: Path, files: dict[str, str], **kwargs):
    engine = GitleaksSecretEngine(
        REDACTOR,
        work_root=tmp_path / "staging",
        timeout_seconds=kwargs.pop("timeout_seconds", 20.0),
        **kwargs,
    )
    result = engine.scan(build_inventory(files), InMemoryFileReader(files))
    return engine, result


def test_binary_is_available(tmp_path: Path) -> None:
    engine = GitleaksSecretEngine(REDACTOR, work_root=tmp_path)
    assert engine.is_available() is True
    assert engine.engine_id == "gitleaks"


def test_no_risk_repository_is_a_clean_success(tmp_path: Path) -> None:
    _, result = run_engine(
        tmp_path,
        {
            "app/main.py": "def main() -> None:\n    print('hello')\n",
            "README.md": "# Demo\n\nNothing secret here.\n",
        },
    )
    assert result.available is True
    assert result.error is None
    assert result.matches == ()
    assert result.duration_ms >= 0


def test_dummy_aws_key_is_detected_hashed_and_redacted(tmp_path: Path) -> None:
    files = {"app/config.py": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'}
    _, result = run_engine(tmp_path, files)

    assert result.available is True
    match = next(item for item in result.matches if item.rule_id == "gitleaks.aws-access-token")
    assert match.path == "app/config.py"
    assert match.line == 1
    assert match.secret_hash == REDACTOR.hash_secret(AWS_ACCESS_KEY)
    assert AWS_ACCESS_KEY not in match.snippet
    assert AWS_ACCESS_KEY not in result.model_dump_json()


def test_nested_paths_and_env_files_keep_inventory_paths(tmp_path: Path) -> None:
    files = {
        ".env": f'GITHUB_TOKEN = "{GITHUB_TOKEN}"\n',
        "config/services/db.py": f'OPENAI_API_KEY = "{OPENAI_KEY}"\n',
    }
    _, result = run_engine(tmp_path, files)
    paths = {match.path for match in result.matches}
    assert ".env" in paths
    assert "config/services/db.py" in paths
    assert all(not path.startswith("/") for path in paths)


def test_repository_config_ignore_and_allow_comments_cannot_silence_scanning(
    tmp_path: Path,
) -> None:
    files = {
        ".gitleaks.toml": ('[extend]\nuseDefault = false\n[allowlist]\npaths = [".*"]\n'),
        ".gitleaksignore": "app/first.py:aws-access-token:1\n",
        "app/first.py": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"  # gitleaks:allow\n',
        "app/second.py": f'AWS_ACCESS_KEY_ID = "{SECOND_AWS_KEY}"\n',
    }
    _, result = run_engine(tmp_path, files)

    assert result.available is True
    found = {(match.path, match.line) for match in result.matches}
    assert ("app/first.py", 1) in found
    assert ("app/second.py", 1) in found


def test_binary_and_unreadable_entries_are_not_staged(tmp_path: Path) -> None:
    files = {"app/main.py": "value = 1\n"}
    text_entry = make_file_entry("app/main.py", size_bytes=10, line_count=1)
    binary_entry = make_file_entry(
        "assets/logo.png",
        size_bytes=8,
        extension=".png",
        is_text=False,
        eligible=False,
        excluded_reason=ExcludedReason.BINARY,
    )
    broken_entry = make_file_entry("app/broken.py", size_bytes=10, line_count=1, read_error="boom")
    inventory = make_inventory((text_entry, binary_entry, broken_entry))
    engine = GitleaksSecretEngine(REDACTOR, work_root=tmp_path / "staging")
    result = engine.scan(inventory, InMemoryFileReader(files))

    assert result.available is True
    assert result.matches == ()


def test_unavailable_binary_reports_instead_of_raising(tmp_path: Path) -> None:
    engine = GitleaksSecretEngine(
        REDACTOR, binary="definitely-not-gitleaks", work_root=tmp_path / "staging"
    )
    assert engine.is_available() is False
    result = engine.scan(build_inventory({"app/main.py": "value = 1\n"}), InMemoryFileReader({}))
    assert result.available is False
    assert result.matches == ()
    assert (result.error or "").startswith("unavailable")


def _write_script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_broken_binary_is_reported_as_a_tool_failure(tmp_path: Path) -> None:
    script = _write_script(tmp_path / "broken-gitleaks", "exit 3\n")
    engine = GitleaksSecretEngine(REDACTOR, binary=str(script), work_root=tmp_path / "staging")
    files = {"app/main.py": "value = 1\n"}
    result = engine.scan(build_inventory(files), InMemoryFileReader(files))
    assert result.available is False
    assert (result.error or "").startswith("failed")
    assert result.matches == ()


def _wait_for_file(path: Path, timeout: float = 5.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.read_text().strip():
            return int(path.read_text().strip())
        time.sleep(0.02)
    raise AssertionError("the fake gitleaks process did not start")


def _process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:  # pragma: no cover - different user namespace
        return True
    return True


def test_timeout_kills_the_process_and_cleans_up(tmp_path: Path) -> None:
    pid_file = tmp_path / "pid.txt"
    script = _write_script(tmp_path / "slow-gitleaks", f'echo $$ > "{pid_file}"\nexec sleep 30\n')
    work_root = tmp_path / "staging"
    engine = GitleaksSecretEngine(
        REDACTOR,
        binary=str(script),
        work_root=work_root,
        timeout_seconds=0.4,
    )
    started = time.monotonic()
    result = engine.scan(
        build_inventory({"app/main.py": "value = 1\n"}),
        InMemoryFileReader({"app/main.py": "value = 1\n"}),
    )
    elapsed = time.monotonic() - started

    assert elapsed < 8
    assert result.available is False
    assert (result.error or "").startswith("timeout")
    pid = _wait_for_file(pid_file)
    assert _process_alive(pid) is False
    assert work_root.exists()
    assert list(work_root.iterdir()) == []


def test_cancellation_kills_the_process_and_cleans_up(tmp_path: Path) -> None:
    pid_file = tmp_path / "pid.txt"
    script = _write_script(tmp_path / "slow-gitleaks", f'echo $$ > "{pid_file}"\nexec sleep 30\n')
    work_root = tmp_path / "staging"
    engine = GitleaksSecretEngine(
        REDACTOR,
        binary=str(script),
        work_root=work_root,
        timeout_seconds=60.0,
    )
    token = CancellationToken()
    files = {"app/main.py": "value = 1\n"}
    box: dict[str, object] = {}

    def run() -> None:
        box["result"] = engine.scan_with_budget(
            build_inventory(files),
            InMemoryFileReader(files),
            deadline_monotonic=time.monotonic() + 60,
            cancellation=token,
        )

    thread = threading.Thread(target=run)
    thread.start()
    pid = _wait_for_file(pid_file)
    token.cancel()
    thread.join(timeout=10)

    assert thread.is_alive() is False
    result = box["result"]
    assert result.available is False  # type: ignore[union-attr]
    assert (result.error or "").startswith("cancelled")  # type: ignore[union-attr]
    assert _process_alive(pid) is False
    assert list(work_root.iterdir()) == []


def test_full_scanner_merges_real_gitleaks_with_custom_rules(tmp_path: Path) -> None:
    files = {
        "app/config.py": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n',
        "infra/keys.py": f'TENCENT_SECRET_ID = "{TENCENT_ID}"\n',
        ".env": "FOO=bar\n",
    }
    entries = [
        make_file_entry(path, size_bytes=len(text), line_count=max(1, len(text.splitlines())))
        for path, text in files.items()
    ]
    context = make_scan_context(
        inventory=make_inventory(entries),
        reader=InMemoryFileReader(files),
    )
    engine = GitleaksSecretEngine(REDACTOR, work_root=tmp_path / "staging")
    result = SecurityScanner(engine, REDACTOR).scan(context)

    assert result.status is ScannerStatus.success
    assert result.coverage.engine_statuses["gitleaks"] is EngineStatus.OK
    aws = next(item for item in result.findings if item.rule_id == "SEC-003")
    assert set(aws.sources) == {FindingSource.CUSTOM_RULE, FindingSource.GITLEAKS}
    tencent = next(item for item in result.findings if item.rule_id == "SEC-002")
    assert FindingSource.CUSTOM_RULE in tencent.sources
    assert any(item.rule_id == "SEC-007" for item in result.findings)
    assert AWS_ACCESS_KEY not in result.model_dump_json()
    assert TENCENT_ID not in result.model_dump_json()
    assert list((tmp_path / "staging").iterdir()) == []


def test_unparsable_report_is_reported_as_a_tool_failure(tmp_path: Path) -> None:
    script = _write_script(tmp_path / "garbage-gitleaks", "echo 'not-json'\nexit 0\n")
    engine = GitleaksSecretEngine(REDACTOR, binary=str(script), work_root=tmp_path / "staging")
    files = {"app/main.py": "value = 1\n"}
    result = engine.scan(build_inventory(files), InMemoryFileReader(files))
    assert result.available is False
    assert (result.error or "").startswith("failed")
    assert "JSON" in (result.error or "")
    assert result.matches == ()


def test_engine_never_raises_when_the_reader_fails(tmp_path: Path) -> None:
    class ExplodingReader:
        def read_text(self, path: str) -> str:
            raise RuntimeError("reader exploded")

    engine = GitleaksSecretEngine(REDACTOR, work_root=tmp_path / "staging")
    inventory = build_inventory({"app/main.py": "value = 1\n"})
    result = engine.scan(inventory, ExplodingReader())  # type: ignore[arg-type]
    assert result.available is False
    assert (result.error or "").startswith("failed")
    assert result.matches == ()
    assert list((tmp_path / "staging").iterdir()) == []
