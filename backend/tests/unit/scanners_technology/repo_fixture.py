"""In-memory repository fixtures for the BE-03 scanner tests.

Everything is built from ``tests.factories`` + ``InMemoryFileReader`` so the
suite never touches the network or the filesystem (CONTRACTS.md §13.3).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from app.domain.enums import ExcludedReason, RuleStatus
from app.domain.models.scanning import CancellationToken, ScanContext, ScannerResult
from app.domain.models.snapshot import FileEntry, FileInventory
from app.domain.models.technology import TechnologyProfile
from app.domain.scanners.technology import DefaultTechnologyDetector
from tests.factories.builders import make_file_entry, make_inventory, make_scan_context
from tests.fakes.fakes import InMemoryFileReader


@dataclass(frozen=True, slots=True)
class RepoFixture:
    files: Mapping[str, str]
    entries: tuple[FileEntry, ...]
    inventory: FileInventory
    reader: InMemoryFileReader

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(self.files)


def build_repo(
    files: Mapping[str, str],
    *,
    binary: Iterable[str] = (),
    too_large: Iterable[str] = (),
    undecodable: Iterable[str] = (),
    root_prefix: str = "",
) -> RepoFixture:
    """Build a deterministic inventory + reader pair from ``path -> text``."""
    binary_paths = set(binary)
    entries: list[FileEntry] = []
    for path, text in files.items():
        is_binary = path in binary_paths
        entries.append(
            make_file_entry(
                path,
                size_bytes=max(1, len(text.encode("utf-8"))),
                is_text=not is_binary,
                encoding=None if is_binary else "utf-8",
                line_count=None if is_binary else text.count("\n") + 1,
                eligible=not is_binary,
                excluded_reason=ExcludedReason.BINARY if is_binary else None,
            )
        )
    inventory = make_inventory(tuple(entries), root_prefix=root_prefix)
    reader = InMemoryFileReader(
        dict(files),
        too_large=too_large,
        undecodable=undecodable,
    )
    return RepoFixture(
        files=dict(files),
        entries=tuple(entries),
        inventory=inventory,
        reader=reader,
    )


def detect_profile(repo: RepoFixture) -> TechnologyProfile:
    return DefaultTechnologyDetector().detect(repo.inventory, repo.reader)


def context_for(
    repo: RepoFixture,
    *,
    technology: TechnologyProfile | None = None,
    deadline_seconds: float = 60.0,
    cancellation: CancellationToken | None = None,
    rule_config=None,
) -> ScanContext:
    return make_scan_context(
        inventory=repo.inventory,
        reader=repo.reader,
        technology=technology or detect_profile(repo),
        deadline_seconds=deadline_seconds,
        cancellation=cancellation,
        rule_config=rule_config,
    )


def rule_statuses(result: ScannerResult) -> dict[str, RuleStatus]:
    return {rule.rule_id: rule.status for rule in result.rule_results}


def rule_by_id(result: ScannerResult, rule_id: str):
    return next(rule for rule in result.rule_results if rule.rule_id == rule_id)


def findings_for(result: ScannerResult, rule_id: str):
    return tuple(finding for finding in result.findings if finding.rule_id == rule_id)


__all__ = [
    "RepoFixture",
    "build_repo",
    "context_for",
    "detect_profile",
    "findings_for",
    "rule_by_id",
    "rule_statuses",
]
