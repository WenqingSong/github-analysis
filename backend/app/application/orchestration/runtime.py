"""Operational limits and the immutable scan policy used by the orchestrator.

``ScanLimits`` is the runtime (queue/heartbeat/deadline) view of
:class:`app.core.config.Settings`; :func:`build_scan_policy` projects the same
settings into the frozen :class:`~app.domain.models.scanning.ScanPolicy` that
participates in the report cache key.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.config import Settings
from app.core.limits import (
    DEFAULT_EXCLUDED_PATTERNS,
    MAX_CONCURRENT_SCANS_HARD_LIMIT,
    MAX_TEXT_BYTES_PER_FILE,
)
from app.core.versions import RULE_VERSION, SCAN_POLICY_VERSION
from app.domain.models.scanning import RuleConfig, ScanPolicy

#: Contract value (CONTRACTS.md §6.5): SSE heartbeat every 15 seconds.
DEFAULT_HEARTBEAT_SECONDS = 15.0
#: How long ``stop()`` waits for in-flight work before cancelling it.
DEFAULT_SHUTDOWN_GRACE_SECONDS = 5.0
#: How long a pipeline waits for a thread it released / cancelled.
DEFAULT_ABANDON_GRACE_SECONDS = 5.0
#: Extra time granted to the cooperative path before the independent watchdog
#: declares ``SCAN_TIMEOUT`` (BE-AUD-001). Scanners are expected to observe the
#: budget themselves; this window only covers the unwinding of a scanner that
#: is about to return, so the watchdog never pre-empts the normal path.
DEFAULT_DEADLINE_GRACE_SECONDS = 1.0


@dataclass(frozen=True, slots=True)
class ScanLimits:
    """Bounded-worker settings for the in-process task queue."""

    timeout_seconds: int = 180
    max_concurrent: int = 3
    max_queued: int = 20
    heartbeat_seconds: float = DEFAULT_HEARTBEAT_SECONDS
    shutdown_grace_seconds: float = DEFAULT_SHUTDOWN_GRACE_SECONDS
    #: How long a pipeline waits for a thread it released / cancelled. It is a
    #: *reporting* window, not a capacity hand-over: the worker slot stays
    #: occupied until the thread really returned (BE-FIX-01 §4.3).
    abandon_grace_seconds: float = DEFAULT_ABANDON_GRACE_SECONDS
    #: Watchdog grace on top of ``timeout_seconds``. The watchdog is independent
    #: of the scanners' cooperative ``check_budget()`` calls.
    deadline_grace_seconds: float = DEFAULT_DEADLINE_GRACE_SECONDS

    def __post_init__(self) -> None:
        if not 1 <= self.max_concurrent <= MAX_CONCURRENT_SCANS_HARD_LIMIT:
            raise ValueError(
                f"max_concurrent must be between 1 and {MAX_CONCURRENT_SCANS_HARD_LIMIT}"
            )
        if not 1 <= self.max_queued <= 200:
            raise ValueError("max_queued must be between 1 and 200")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if self.heartbeat_seconds <= 0:
            raise ValueError("heartbeat_seconds must be positive")
        if self.shutdown_grace_seconds < 0:
            raise ValueError("shutdown_grace_seconds must not be negative")
        if self.abandon_grace_seconds < 0:
            raise ValueError("abandon_grace_seconds must not be negative")
        if self.deadline_grace_seconds < 0:
            raise ValueError("deadline_grace_seconds must not be negative")

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        heartbeat_seconds: float = DEFAULT_HEARTBEAT_SECONDS,
        shutdown_grace_seconds: float = DEFAULT_SHUTDOWN_GRACE_SECONDS,
        abandon_grace_seconds: float = DEFAULT_ABANDON_GRACE_SECONDS,
    ) -> ScanLimits:
        return cls(
            timeout_seconds=settings.scan_timeout_seconds,
            max_concurrent=settings.scan_max_concurrent,
            max_queued=settings.scan_max_queued,
            heartbeat_seconds=heartbeat_seconds,
            shutdown_grace_seconds=shutdown_grace_seconds,
            abandon_grace_seconds=abandon_grace_seconds,
        )


def build_scan_policy(settings: Settings) -> ScanPolicy:
    """Project settings into the immutable per-scan policy snapshot."""
    max_file_bytes = settings.scan_max_file_bytes
    return ScanPolicy(
        version=SCAN_POLICY_VERSION,
        max_archive_bytes=settings.scan_max_archive_bytes,
        max_extracted_bytes=settings.scan_max_extracted_bytes,
        max_files=settings.scan_max_files,
        max_file_bytes=max_file_bytes,
        max_text_bytes=min(MAX_TEXT_BYTES_PER_FILE, max_file_bytes),
        timeout_seconds=settings.scan_timeout_seconds,
        max_concurrent=settings.scan_max_concurrent,
        max_queued=settings.scan_max_queued,
        excluded_patterns=DEFAULT_EXCLUDED_PATTERNS,
    )


def build_rule_config() -> RuleConfig:
    """Server-side rule selection. The scanned repository never contributes."""
    return RuleConfig(ruleset_version=RULE_VERSION)


__all__ = [
    "DEFAULT_ABANDON_GRACE_SECONDS",
    "DEFAULT_HEARTBEAT_SECONDS",
    "DEFAULT_SHUTDOWN_GRACE_SECONDS",
    "ScanLimits",
    "build_rule_config",
    "build_scan_policy",
]
