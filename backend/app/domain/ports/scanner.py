"""Scanner and technology detector ports."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from app.domain.enums import RiskCategory
from app.domain.models.scanning import ScanContext, ScannerResult
from app.domain.models.snapshot import FileInventory
from app.domain.models.technology import TechnologyProfile
from app.domain.ports.files import FileReader


@runtime_checkable
class Scanner(Protocol):
    """Synchronous, side-effect free analysis of one dimension.

    Contract:
    * runs inside a worker thread, never on the event loop;
    * must not access the database, network or AI;
    * must not compute or return a total score;
    * must poll ``context.check_budget()`` at safe points (cooperative cancel);
    * must report every rule it evaluated, including PASS / NOT_APPLICABLE /
      NOT_EVALUATED, so coverage stays explainable;
    * must return ``ScannerResult`` even when degraded, using ``status=partial``.
    """

    scanner_id: str
    category: RiskCategory
    version: str

    def scan(self, context: ScanContext) -> ScannerResult: ...


@runtime_checkable
class TechnologyDetector(Protocol):
    """Synchronous technology/project detection over the file inventory."""

    detector_id: str
    version: str

    def detect(self, inventory: FileInventory, reader: FileReader) -> TechnologyProfile: ...


__all__ = ["Scanner", "TechnologyDetector"]
