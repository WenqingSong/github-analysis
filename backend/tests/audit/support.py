"""Helpers for the BE-10 audit tests.

The harness reuses ``tests.integration.assembly.support`` (the BE-09 hermetic
end-to-end harness) and adds three things the audit needs:

* a settings factory with an isolated SQLite file / ``WORK_DIR`` per test;
* the ability to replace the registered *scanners* (and the runtime
  ``ScanLimits``) while keeping every real collaborator (stores, cache, event
  bus, orchestrator, HTTP layer, Gitleaks engine);
* a byte-level ZIP builder so hostile archives can be constructed without
  ``zipfile`` normalising them.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from app.application.orchestration.assembly import build_scan_stack
from app.application.orchestration.runtime import ScanLimits
from app.composition import AppComponents, build_components
from app.core.config import Settings
from app.domain.enums import RepositoryProviderName
from app.domain.models.repository import CommitInfo, RepositoryMetadata, RepositoryRef
from app.domain.models.scanning import ScanPolicy
from app.domain.ports.scanner import Scanner
from app.infrastructure.providers.url import parse_github_url
from app.infrastructure.storage.policy import scan_policy_from_settings
from tests.integration.assembly.support import (
    FIXTURE_FETCHED_AT,
    FixtureRepositoryProvider,
    make_commit,
    provider_builder_for,
)


class MultiRepositoryProvider:
    """Offline provider that serves several distinct repositories.

    The single-repository fixture provider merges every submission into one scan
    (same repository id + commit), which makes queue/cancellation scenarios
    unreachable. This provider derives the repository identity from the URL so
    two submissions address two different repositories.
    """

    provider = RepositoryProviderName.GITHUB

    def __init__(self, snapshots, *, files: Mapping[str, str]) -> None:
        self._snapshots = snapshots
        self._files = dict(files)
        self._inner: dict[str, FixtureRepositoryProvider] = {}
        self.calls: list[str] = []

    def _provider_for(self, ref: RepositoryRef) -> FixtureRepositoryProvider:
        existing = self._inner.get(ref.full_name)
        if existing is not None:
            return existing
        provider_id = 100_000 + (zlib.crc32(ref.full_name.encode()) % 800_000)
        metadata = RepositoryMetadata(
            provider=RepositoryProviderName.GITHUB,
            provider_repository_id=provider_id,
            owner=ref.owner,
            name=ref.name,
            full_name=ref.full_name,
            default_branch="main",
            description=f"audit fixture for {ref.full_name}",
            is_private=False,
            is_archived=False,
            is_fork=False,
            primary_language="Python",
            license_spdx_id="MIT",
            stars=0,
            size_kb=1,
            html_url=ref.canonical_url,
            fetched_at=FIXTURE_FETCHED_AT,
        )
        provider = FixtureRepositoryProvider(
            self._snapshots,
            files=self._files,
            ref=ref,
            metadata=metadata,
            commit=make_commit(),
        )
        self._inner[ref.full_name] = provider
        return provider

    # --- RepositoryProvider port -----------------------------------------
    def validate_url(self, url: str) -> RepositoryRef:
        self.calls.append("validate_url")
        return parse_github_url(url)

    async def get_metadata(self, ref: RepositoryRef) -> RepositoryMetadata:
        self.calls.append("get_metadata")
        return await self._provider_for(ref).get_metadata(ref)

    async def resolve_commit(self, ref: RepositoryRef, branch: str | None) -> CommitInfo:
        self.calls.append("resolve_commit")
        return await self._provider_for(ref).resolve_commit(ref, branch)

    async def fetch_snapshot(self, ref: RepositoryRef, sha: str) -> object:
        self.calls.append("fetch_snapshot")
        return await self._provider_for(ref).fetch_snapshot(ref, sha)


def multi_repo_provider_builder(files: Mapping[str, str]):
    """A ``ProviderBuilder`` that serves any GitHub URL with the same file set."""

    def _build(settings: Settings, snapshots, clock):
        del settings, clock
        return MultiRepositoryProvider(snapshots, files=files)

    return _build


def audit_settings(tmp_path: Path, *, name: str = "audit", **overrides: Any) -> Settings:
    """Isolated settings: own database file, own work directory, mock AI."""
    values: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "log_level": "WARNING",
        "database_url": f"sqlite:///{tmp_path / f'{name}.db'}",
        "work_dir": tmp_path / f"work-{name}",
        "ai_mode": "mock",
        "evidence_hmac_key": "be10-audit-only-hmac-key",
        "scan_max_concurrent": 2,
        "scan_max_queued": 4,
        "scan_timeout_seconds": 60,
    }
    values.update(overrides)
    return Settings(**values)


def audit_policy(settings: Settings, **overrides: Any) -> ScanPolicy:
    """The production policy projection, optionally narrowed for a test."""
    policy = scan_policy_from_settings(settings)
    return policy.model_copy(update=overrides) if overrides else policy


def fast_limits(*, timeout_seconds: int = 60, **overrides: Any) -> ScanLimits:
    """Runtime limits with short shutdown/drain windows for lifecycle tests."""
    values: dict[str, Any] = {
        "timeout_seconds": timeout_seconds,
        "max_concurrent": 2,
        "max_queued": 4,
        "heartbeat_seconds": 15.0,
        "shutdown_grace_seconds": 0.5,
        "abandon_grace_seconds": 0.5,
    }
    values.update(overrides)
    return ScanLimits(**values)


def components_factory(
    *,
    files: Mapping[str, str],
    scanners: Sequence[Scanner],
    limits: ScanLimits | None = None,
    raw_members: Mapping[str, str] | None = None,
    gitleaks_binary: str = "gitleaks",
    provider_builder=None,
    multi_repo: bool = False,
) -> Callable[[Settings], Any]:
    """Return a ``ComponentsFactory`` that rewires scanners/limits only.

    Every other collaborator is the production one built by
    :func:`app.composition.build_components`; only the registry content and the
    runtime limits differ. The original (unused) stack is replaced, never
    started.
    """

    async def _factory(settings: Settings) -> AppComponents:
        if provider_builder is not None:
            builder = provider_builder
        elif multi_repo:
            builder = multi_repo_provider_builder(files)
        else:
            builder = provider_builder_for(files, raw_members=raw_members)
        components = await build_components(
            settings,
            provider_builder=builder,
            gitleaks_binary=gitleaks_binary,
        )
        resolved_limits = limits or ScanLimits.from_settings(settings)
        stack = build_scan_stack(
            settings=settings,
            clock=components.clock,
            provider=components.provider,
            snapshot_access=components.snapshots,
            inventory_loader=components.snapshots.inventory_for,
            technology_detector=components.technology_detector,
            scanners=scanners,
            aggregator=components.aggregator,
            score_engine=components.score_engine,
            repository_store=components.stores.repositories,
            task_store=components.stores.scan_tasks,
            report_store=components.stores.reports,
            finding_store=components.stores.findings,
            report_cache=components.report_cache,
            ai_advice_store=components.stores.ai_advice,
            ai_advisor=components.ai_advisor,
            exporters=components.exporters,
            mark_repository_scanned=components.stores.repositories.mark_scanned,
            limits=resolved_limits,
            policy=components.policy,
            rule_config=components.rule_config,
        )
        return replace(components, stack=stack, scanners=tuple(scanners))

    return _factory


# ---------------------------------------------------------------------------
# Byte level ZIP construction (hostile archives, no zipfile normalisation)
# ---------------------------------------------------------------------------
#: General purpose bit 11: the member name is UTF-8 (set for every entry so
#: ``zipfile`` never re-decodes it as cp437).
_UTF8_FLAG = 0x800


def _local_header(name: bytes, data: bytes, crc: int, declared: int) -> bytes:
    return (
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            _UTF8_FLAG,
            0,
            0,
            0,
            crc,
            len(data),
            declared,
            len(name),
            0,
        )
        + name
        + data
    )


def _central_header(name: bytes, crc: int, size: int, offset: int) -> bytes:
    return (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            _UTF8_FLAG,
            0,
            0,
            0,
            crc,
            size,
            size,
            len(name),
            0,
            0,
            0,
            0,
            0,
            offset,
        )
        + name
    )


def build_raw_zip(entries: Sequence[tuple[str, bytes, int | None]]) -> bytes:
    """Build a stored (uncompressed) ZIP, optionally lying about the size.

    ``entries`` is ``(name, data, declared_size)``; ``declared_size=None`` writes
    the real size. Local and central headers are patched consistently so
    ``zipfile`` reads the archive without complaint and the byte-count check in
    :class:`SafeArchiveReader` is what detects the lie.
    """
    payload = bytearray()
    central = bytearray()
    for name, data, declared in entries:
        encoded = name.encode("utf-8")
        crc = zlib.crc32(data) & 0xFFFFFFFF
        size = len(data) if declared is None else declared
        offset = len(payload)
        payload += _local_header(encoded, data, crc, size)
        central += _central_header(encoded, crc, size, offset)
    payload += central
    payload += struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        len(entries),
        len(entries),
        len(central),
        len(payload) - len(central),
        0,
    )
    return bytes(payload)


def write_zip(path: Path, entries: Sequence[tuple[str, bytes, int | None]]) -> Path:
    path.write_bytes(build_raw_zip(entries))
    return path
