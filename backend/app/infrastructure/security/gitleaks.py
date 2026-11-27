"""Real Gitleaks 8.30.1 adapter (``SecretEngine`` port).

Isolation model
---------------
* Gitleaks runs with a **server-side** config (``[extend] useDefault = true``),
  never with ``.gitleaks.toml`` from the scanned repository.
* ``-i`` points at an empty directory, so a committed ``.gitleaksignore`` has no
  effect; ``--ignore-gitleaks-allow`` neutralises ``gitleaks:allow`` comments.
* ``--redact`` ensures logs and the JSON report never contain the raw value.
* The engine never writes a report to disk: JSON is captured from stdout in a
  bounded in-memory buffer and parsed immediately.
* ``subprocess`` is invoked with an argument vector (no shell), in a new
  process group, and is always terminated and reaped before the staging
  directory is removed.

Secret identity
---------------
``--redact`` removes the value from the report, so the engine recovers the
secret from the *source position* reported by Gitleaks (``File`` +
``StartLine`` + columns) through the trusted ``FileReader``.  When the position
does not yield a plausible token (multi-line matches, future format changes) it
falls back to a location-only HMAC.  Either way the raw value never leaves the
process and never reaches a log, a report or a domain object.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from app.domain.models.risk import SecretMatch, SecretScanResult
from app.domain.models.scanning import CancellationToken
from app.domain.models.snapshot import FileEntry, FileInventory
from app.domain.ports.files import FileReader, FileReadError
from app.domain.ports.support import Redactor
from app.domain.scanners.security.placeholders import is_literal_secret, mask_span
from app.infrastructure.security.staging import (
    create_staging,
    write_private_bytes,
    write_private_text,
)

logger = logging.getLogger("repolens.security.gitleaks")

ENGINE_ID = "gitleaks"
SCANNER_PREFIX = "gitleaks."

#: Trusted configuration: the embedded ruleset, no repository input.
TRUSTED_CONFIG_TOML = (
    'title = "RepoLens server-side gitleaks configuration"\n[extend]\nuseDefault = true\n'
)

_UNTRUSTED_ENV_VARS = frozenset(
    {"GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML", "GITLEAKS_IGNORE", "GITLEAKS_BASELINE"}
)
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,80}$")
_PEM_RE = re.compile(
    r"-----BEGIN (?P<kind>(?:[A-Z0-9]+ )*)PRIVATE KEY(?: BLOCK)?-----(?P<body>.*?)"
    r"-----END (?P=kind)PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL,
)
_WHITESPACE = re.compile(r"\s+")


@dataclass(slots=True)
class _BoundedBuffer:
    limit: int
    data: bytearray = field(default_factory=bytearray)
    overflow: bool = False

    def append(self, chunk: bytes) -> None:
        remaining = self.limit - len(self.data)
        if remaining <= 0:
            self.overflow = True
            return
        self.data.extend(chunk[:remaining])
        if len(chunk) > remaining:
            self.overflow = True

    def text(self) -> str:
        return self.data.decode("utf-8", "replace")


@dataclass(slots=True)
class _ProcessOutcome:
    returncode: int | None
    stdout: str
    stderr: str
    stop_reason: str | None = None
    overflow: bool = False


class GitleaksSecretEngine:
    """Synchronous, bounded, killable Gitleaks wrapper."""

    engine_id = ENGINE_ID

    def __init__(
        self,
        redactor: Redactor,
        *,
        binary: str = "gitleaks",
        timeout_seconds: float = 30.0,
        max_stdout_bytes: int = 8 * 1024 * 1024,
        max_stderr_bytes: int = 64 * 1024,
        max_files: int = 20_000,
        max_total_bytes: int = 256 * 1024 * 1024,
        work_root: str | Path | None = None,
        poll_interval: float = 0.05,
    ) -> None:
        if redactor is None:
            raise TypeError("GitleaksSecretEngine requires a Redactor")
        self._redactor = redactor
        self._binary = binary
        self._timeout_seconds = max(0.1, float(timeout_seconds))
        self._max_stdout_bytes = max(1024, int(max_stdout_bytes))
        self._max_stderr_bytes = max(1024, int(max_stderr_bytes))
        self._max_files = max(1, int(max_files))
        self._max_total_bytes = max(1024, int(max_total_bytes))
        self._work_root = Path(work_root) if work_root is not None else None
        self._poll_interval = min(0.5, max(0.01, poll_interval))

    # -- SecretEngine port -------------------------------------------------
    def is_available(self) -> bool:
        try:
            resolved = shutil.which(self._binary)
        except (TypeError, OSError):  # pragma: no cover - defensive
            return False
        return bool(resolved) and os.access(resolved, os.X_OK)

    def scan(self, inventory: FileInventory, reader: FileReader) -> SecretScanResult:
        return self.scan_with_budget(
            inventory,
            reader,
            deadline_monotonic=time.monotonic() + self._timeout_seconds,
            cancellation=None,
        )

    # -- extended API ------------------------------------------------------
    def scan_with_budget(
        self,
        inventory: FileInventory,
        reader: FileReader,
        *,
        deadline_monotonic: float,
        cancellation: CancellationToken | None = None,
    ) -> SecretScanResult:
        started = time.monotonic()
        try:
            return self._scan_with_budget(
                inventory,
                reader,
                deadline_monotonic=deadline_monotonic,
                cancellation=cancellation,
                started=started,
            )
        except Exception as error:  # the SecretEngine port must never raise
            return self._unavailable(
                started, f"failed: gitleaks engine aborted ({type(error).__name__})"
            )

    def _scan_with_budget(
        self,
        inventory: FileInventory,
        reader: FileReader,
        *,
        deadline_monotonic: float,
        cancellation: CancellationToken | None,
        started: float,
    ) -> SecretScanResult:
        if cancellation is not None and cancellation.is_cancelled:
            return self._unavailable(
                started, "cancelled: the scan was cancelled before gitleaks started"
            )
        if not self.is_available():
            return self._unavailable(
                started,
                f"unavailable: gitleaks binary {self._binary!r} was not found or is not executable",
            )

        deadline = min(float(deadline_monotonic), started + self._timeout_seconds)
        if deadline <= time.monotonic():
            return self._unavailable(started, "timeout: no scan budget was left for gitleaks")

        try:
            staging = create_staging(self._work_root)
        except OSError as error:
            return self._unavailable(
                started, f"failed: could not create the staging directory ({type(error).__name__})"
            )

        try:
            return self._scan_in_root(
                staging.root,
                inventory=inventory,
                reader=reader,
                deadline=deadline,
                cancellation=cancellation,
                started=started,
            )
        finally:
            # Every process has been terminated and reaped by _scan_in_root
            # before this point (CONTRACTS.md §4 lifecycle rule 3). ``close`` is
            # idempotent, unregisters the directory and never raises; a process
            # that is killed before this line leaves an orphan that the startup
            # ``SnapshotManager.cleanup_orphans`` pass removes (BE-AUD-004).
            staging.close()

    def _stage(
        self,
        repo_dir: Path,
        inventory: FileInventory,
        reader: FileReader,
        deadline: float,
        cancellation: CancellationToken | None,
    ) -> tuple[dict[str, str], int, str | None]:
        """Write eligible text files into a private directory.

        Returns ``(texts, largest_file_bytes, error)``.  Only inventory entries
        that the reader accepts are staged, so file size/coverage limits are the
        same as the rest of the scan.
        """
        texts: dict[str, str] = {}
        total = 0
        largest = 0
        entries: tuple[FileEntry, ...] = tuple(
            entry
            for entry in inventory.files
            if entry.eligible and entry.is_text and not entry.has_read_error
        )
        for entry in entries:
            if cancellation is not None and cancellation.is_cancelled:
                return texts, largest, "cancelled: staging interrupted"
            if time.monotonic() >= deadline:
                return texts, largest, "timeout: staging did not finish before the deadline"
            try:
                text = reader.read_text(entry.path)
            except FileReadError:
                continue
            encoded = text.encode("utf-8", "replace")
            if len(texts) >= self._max_files or total + len(encoded) > self._max_total_bytes:
                return (
                    texts,
                    largest,
                    "failed: the staging area exceeded the engine safety limits",
                )
            target = repo_dir.joinpath(*entry.path.split("/"))
            if not target.resolve().is_relative_to(repo_dir.resolve()):
                return texts, largest, "failed: staging path escapes the private directory"
            try:
                # 0600: staged repository content is plaintext by definition.
                write_private_bytes(target, encoded)
            except OSError as error:
                return (
                    texts,
                    largest,
                    f"failed: could not stage input ({type(error).__name__})",
                )
            texts[entry.path] = text
            total += len(encoded)
            largest = max(largest, len(encoded))
        return texts, largest, None

    def _scan_in_root(
        self,
        root: Path,
        *,
        inventory: FileInventory,
        reader: FileReader,
        deadline: float,
        cancellation: CancellationToken | None,
        started: float,
    ) -> SecretScanResult:
        repo_dir = root / "repo"
        config_dir = root / "config"
        ignore_dir = root / "ignore"
        for directory in (repo_dir, config_dir, ignore_dir):
            directory.mkdir(mode=0o700, exist_ok=True)
        config_path = config_dir / "repolens.toml"
        write_private_text(config_path, TRUSTED_CONFIG_TOML)

        texts, largest, staging_error = self._stage(
            repo_dir, inventory, reader, deadline, cancellation
        )
        if staging_error is not None:
            return self._unavailable(started, staging_error)
        if not texts:
            return SecretScanResult(
                engine_id=ENGINE_ID,
                available=True,
                matches=(),
                duration_ms=_elapsed_ms(started),
            )

        max_target_mb = max(1, math.ceil(largest / (1024 * 1024)))
        cli_timeout = max(1, math.ceil(deadline - time.monotonic()))
        args = [
            self._binary,
            "dir",
            str(repo_dir),
            "-c",
            str(config_path),
            "-i",
            str(ignore_dir),
            "--ignore-gitleaks-allow",
            "--redact",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--no-banner",
            "--no-color",
            "--log-level",
            "error",
            "--max-target-megabytes",
            str(max_target_mb),
            "--timeout",
            str(cli_timeout),
            "--exit-code",
            "1",
        ]
        outcome = self._run(args, cwd=root, deadline=deadline, cancellation=cancellation)
        if outcome.stop_reason is not None:
            if outcome.stop_reason == "cancelled":
                return self._unavailable(
                    started, "cancelled: the scan was cancelled while gitleaks was running"
                )
            if outcome.stop_reason == "timeout":
                return self._unavailable(
                    started, "timeout: gitleaks did not finish before the scan deadline"
                )
            return self._unavailable(started, outcome.stop_reason[:1000])
        if outcome.overflow:
            return self._unavailable(started, "failed: gitleaks output exceeded the bounded buffer")
        matches, error = self._parse(outcome, repo_dir=repo_dir, texts=texts)
        if error is not None:
            return self._unavailable(started, error)
        return SecretScanResult(
            engine_id=ENGINE_ID,
            available=True,
            matches=tuple(matches),
            duration_ms=_elapsed_ms(started),
        )

    # -- process boundary --------------------------------------------------
    def _run(
        self,
        args: list[str],
        *,
        cwd: Path,
        deadline: float,
        cancellation: CancellationToken | None,
    ) -> _ProcessOutcome:
        env = self._clean_env()
        try:
            process = subprocess.Popen(
                args,
                cwd=str(cwd),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as error:
            return _ProcessOutcome(
                returncode=None,
                stdout="",
                stderr="",
                stop_reason=f"failed: {type(error).__name__}",
            )

        stdout = _BoundedBuffer(self._max_stdout_bytes)
        stderr = _BoundedBuffer(self._max_stderr_bytes)
        threads = [
            threading.Thread(target=_pump, args=(process.stdout, stdout), daemon=True),
            threading.Thread(target=_pump, args=(process.stderr, stderr), daemon=True),
        ]
        for thread in threads:
            thread.start()

        stop_reason: str | None = None
        try:
            while True:
                if process.poll() is not None:
                    break
                if cancellation is not None and cancellation.is_cancelled:
                    stop_reason = "cancelled"
                    break
                if time.monotonic() >= deadline:
                    stop_reason = "timeout"
                    break
                time.sleep(self._poll_interval)
        finally:
            _terminate(process)
            with suppress(subprocess.TimeoutExpired):  # pragma: no cover - SIGKILL fallback
                process.wait(timeout=5)
            for thread in threads:
                thread.join(timeout=2)

        return _ProcessOutcome(
            returncode=process.returncode,
            stdout=stdout.text(),
            stderr=stderr.text(),
            stop_reason=stop_reason,
            overflow=stdout.overflow,
        )

    @staticmethod
    def _clean_env() -> dict[str, str]:
        env = {key: value for key, value in os.environ.items() if key not in _UNTRUSTED_ENV_VARS}
        env["NO_COLOR"] = "1"
        return env

    # -- report parsing ----------------------------------------------------
    def _parse(
        self,
        outcome: _ProcessOutcome,
        *,
        repo_dir: Path,
        texts: dict[str, str],
    ) -> tuple[list[SecretMatch], str | None]:
        returncode = outcome.returncode
        if returncode not in {0, 1}:
            return [], f"failed: gitleaks exited with code {returncode}"
        payload_text = outcome.stdout.strip()
        if not payload_text:
            return [], (
                "failed: gitleaks produced no report "
                f"(exit code {returncode}); diagnostics are suppressed"
            )
        try:
            payload = json.loads(payload_text)
        except json.JSONDecodeError:
            return [], "failed: gitleaks produced an unparsable JSON report"
        if payload is None:
            payload = []
        if not isinstance(payload, list):
            return [], "failed: gitleaks report is not a JSON array"

        matches: list[SecretMatch] = []
        for item in payload:
            match = self._parse_item(item, repo_dir=repo_dir, texts=texts)
            if match is not None:
                matches.append(match)
        matches.sort(key=lambda match: (match.path, match.line, match.rule_id))
        return matches, None

    def _parse_item(
        self,
        item: object,
        *,
        repo_dir: Path,
        texts: dict[str, str],
    ) -> SecretMatch | None:
        if not isinstance(item, dict):
            return None
        rule_id = str(item.get("RuleID") or "").strip()
        if not _RULE_ID_RE.fullmatch(rule_id):
            return None
        raw_path = item.get("File")
        if not isinstance(raw_path, str) or not raw_path:
            return None
        path = _relative_path(raw_path, repo_dir)
        if path is None or path not in texts:
            return None
        line = _positive_int(item.get("StartLine"))
        if line is None:
            return None
        end_line = _positive_int(item.get("EndLine")) or line
        start_column = _non_negative_int(item.get("StartColumn")) or 0
        end_column = _non_negative_int(item.get("EndColumn")) or 0
        entropy = _non_negative_float(item.get("Entropy"))
        redacted_match = item.get("Match") if isinstance(item.get("Match"), str) else ""

        secret = _recover_secret(
            texts[path],
            start_line=line,
            end_line=end_line,
            start_column=start_column,
            end_column=end_column,
        )
        if secret is not None:
            secret_hash = self._redactor.hash_secret(secret)
        else:
            secret_hash = self._redactor.hash_secret(
                "gitleaks-location|"
                + "|".join(
                    (
                        rule_id,
                        path,
                        str(line),
                        str(end_line),
                        str(start_column),
                        str(end_column),
                        redacted_match[:120],
                    )
                )
            )

        return SecretMatch(
            engine_id=ENGINE_ID,
            rule_id=f"{SCANNER_PREFIX}{rule_id}",
            path=path,
            line=line,
            secret_hash=secret_hash,
            snippet=_snippet(
                texts[path],
                line=line,
                end_line=end_line,
                start_column=start_column,
                end_column=end_column,
                rule_id=rule_id,
                redactor=self._redactor,
            ),
            entropy=entropy,
        )

    # -- helpers -----------------------------------------------------------
    def _unavailable(self, started: float, error: str) -> SecretScanResult:
        return SecretScanResult(
            engine_id=ENGINE_ID,
            available=False,
            error=error[:1000],
            duration_ms=_elapsed_ms(started),
        )


# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------
def _pump(stream, buffer: _BoundedBuffer) -> None:
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            buffer.append(chunk)
    except (OSError, ValueError):  # pragma: no cover - stream closed during kill
        pass
    finally:
        with suppress(OSError):  # pragma: no cover - defensive
            stream.close()


def _terminate(process: subprocess.Popen) -> None:
    """Terminate the whole process group and reap it (idempotent)."""
    if process.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            process.terminate()
        except OSError:  # pragma: no cover - already gone
            return
    try:
        process.wait(timeout=0.5)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            process.kill()
        except OSError:  # pragma: no cover - already gone
            return
    with suppress(subprocess.TimeoutExpired):  # pragma: no cover - defensive
        process.wait(timeout=5)


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------
def _relative_path(raw: str, repo_dir: Path) -> str | None:
    value = raw.replace("\\", "/")
    try:
        relative = os.path.relpath(os.path.join(str(repo_dir), value), str(repo_dir))
    except (OSError, ValueError):
        return None
    normalized = relative.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized or normalized == ".." or normalized.startswith("../"):
        return None
    return normalized


def _recover_secret(
    text: str,
    *,
    start_line: int,
    end_line: int,
    start_column: int,
    end_column: int,
) -> str | None:
    lines = text.split("\n")
    if start_line < 1 or start_line > len(lines):
        return None
    if end_line <= start_line:
        line = lines[start_line - 1]
        if start_column >= 1 and end_column >= start_column:
            candidate = line[start_column - 1 : end_column]
            if _plausible_secret(candidate):
                return candidate
        return None
    block = "\n".join(lines[start_line - 1 : min(len(lines), end_line)])
    match = _PEM_RE.search(block)
    if match is None:
        return None
    compact = _WHITESPACE.sub("", match.group("body"))
    return compact if len(compact) >= 100 else None


def _plausible_secret(value: str) -> bool:
    if not value or len(value) < 8 or len(value) > 512:
        return False
    if any(character in value for character in " \t\r\n\"'`<>{}()[]$,;"):
        return False
    return is_literal_secret(value, min_length=8, min_entropy=2.5)


def _snippet(
    text: str,
    *,
    line: int,
    end_line: int,
    start_column: int,
    end_column: int,
    rule_id: str,
    redactor: Redactor,
) -> str:
    fallback = f"<REDACTED> ({rule_id})"
    lines = text.split("\n")
    if not (1 <= line <= len(lines)):
        return fallback
    source = lines[line - 1]
    if end_line > line:
        header = source.strip()
        return redactor.redact(f"{header} [redacted key body]")[:300] or fallback
    # Only include source context when the redactor actually recognised and
    # masked something in the line; otherwise an unknown high-entropy token
    # could survive partially masked columns.
    if redactor.redact(source) == source:
        return fallback
    if start_column >= 1 and end_column >= start_column:
        masked = redactor.redact(mask_span(source, start_column - 1, end_column)).strip()
        return masked[:300] or fallback
    return redactor.redact(source.strip())[:300] or fallback


def _positive_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and value >= 1:
        return int(value)
    return None


def _non_negative_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and value >= 0:
        return int(value)
    return None


def _non_negative_float(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and value >= 0:
        return float(value)
    return None


def _elapsed_ms(started: float) -> float:
    return round((time.monotonic() - started) * 1000, 3)


__all__ = [
    "ENGINE_ID",
    "SCANNER_PREFIX",
    "TRUSTED_CONFIG_TOML",
    "GitleaksSecretEngine",
]
