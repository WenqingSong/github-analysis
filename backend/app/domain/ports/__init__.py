"""Frozen module interfaces (ports).

Implementations live in ``app.infrastructure`` (adapters) or ``app.domain``
(pure analysis). Nothing outside a port module may add methods to these
Protocols without a contract change request.
"""

from __future__ import annotations

from app.domain.ports.files import (
    FileDecodeError,
    FileNotEligibleError,
    FileNotFoundInSnapshotError,
    FileReader,
    FileReadError,
    FileTooLargeError,
    SnapshotAccess,
)
from app.domain.ports.llm import (
    LLMProvider,
    LLMProviderError,
    LLMProviderNotConfiguredError,
    LLMProviderTimeoutError,
)
from app.domain.ports.persistence import (
    AIAdviceStore,
    FindingQuery,
    FindingStore,
    ReportCache,
    ReportStore,
    RepositoryStore,
    ScanTaskStore,
)
from app.domain.ports.repository import RepositoryProvider
from app.domain.ports.scanner import Scanner, TechnologyDetector
from app.domain.ports.scoring import RiskAggregator, ScoreEngine
from app.domain.ports.support import (
    Clock,
    Redactor,
    ReportExporter,
    ScanPipeline,
    SecretEngine,
)

__all__ = [
    "AIAdviceStore",
    "Clock",
    "FileDecodeError",
    "FileNotEligibleError",
    "FileNotFoundInSnapshotError",
    "FileReadError",
    "FileReader",
    "FileTooLargeError",
    "FindingQuery",
    "FindingStore",
    "LLMProvider",
    "LLMProviderError",
    "LLMProviderNotConfiguredError",
    "LLMProviderTimeoutError",
    "Redactor",
    "ReportCache",
    "ReportExporter",
    "ReportStore",
    "RepositoryProvider",
    "RepositoryStore",
    "RiskAggregator",
    "ScanPipeline",
    "ScanTaskStore",
    "Scanner",
    "ScoreEngine",
    "SecretEngine",
    "SnapshotAccess",
    "TechnologyDetector",
]
