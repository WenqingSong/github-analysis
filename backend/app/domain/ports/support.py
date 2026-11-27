"""Supporting ports: secret engine, redaction, export, pipeline, clock."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from app.domain.enums import ExportFormat
from app.domain.models.report import Report
from app.domain.models.risk import SecretScanResult
from app.domain.models.snapshot import FileInventory
from app.domain.ports.files import FileReader


@runtime_checkable
class SecretEngine(Protocol):
    """Wraps an external secret scanner (gitleaks) behind a safe boundary.

    Implementations must hash secrets themselves and return only
    :class:`~app.domain.models.risk.SecretMatch` values: raw secrets must never
    leave the engine. Unavailability is reported through
    ``SecretScanResult(available=False, error=...)`` instead of silent success.
    """

    engine_id: str

    def is_available(self) -> bool: ...

    def scan(self, inventory: FileInventory, reader: FileReader) -> SecretScanResult:
        """Scan eligible text files. Never raises on engine failure."""
        ...


@runtime_checkable
class Redactor(Protocol):
    """Redaction and HMAC hashing with a server-side key."""

    def redact(self, text: str) -> str: ...

    def hash_secret(self, value: str) -> str:
        """Stable truncated HMAC digest (16+ hex chars); never reversible."""
        ...


@runtime_checkable
class ReportExporter(Protocol):
    exporter_id: str
    format: ExportFormat
    media_type: str

    def export(self, report: Report) -> str: ...


@runtime_checkable
class ScanPipeline(Protocol):
    """Orchestration boundary owned by BE-07."""

    async def run(self, task_id: UUID) -> None:
        """Execute the full pipeline for an accepted task (never raises)."""
        ...

    async def cancel(self, task_id: UUID) -> bool:
        """Request cancellation; returns False for terminal/unknown tasks."""
        ...


@runtime_checkable
class Clock(Protocol):
    """Injectable time source (deterministic tests)."""

    def now(self) -> datetime: ...

    def monotonic(self) -> float: ...


__all__ = [
    "Clock",
    "Redactor",
    "ReportExporter",
    "ScanPipeline",
    "SecretEngine",
]
