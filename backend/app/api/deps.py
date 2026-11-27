"""Shared FastAPI dependencies.

BE-09 owns final dependency wiring; BE-01 froze the entry points that other
modules are allowed to extend (append a provider, never change an existing
signature). The accessors below read the single graph built by
:mod:`app.composition` from ``app.state``: one orchestrator, one queue, one
EventBus and one database handle per process, never one per request.
"""

from __future__ import annotations

from uuid import UUID, uuid4

from fastapi import Request

from app.core.clock import SystemClock
from app.core.config import Settings
from app.core.errors import AppError, ErrorCode
from app.core.logging import get_request_id
from app.domain.ports.persistence import ReportCache
from app.domain.ports.support import Clock
from app.infrastructure.persistence import StoreBundle
from app.infrastructure.persistence.database import Database


def get_settings_dep(request: Request) -> Settings:
    """Application settings attached to ``app.state`` at startup."""
    return request.app.state.settings


def get_clock() -> Clock:
    """Default clock. Override in tests via dependency_overrides."""
    return SystemClock()


def current_request_id() -> UUID:
    """Request id from the correlation context, or a fresh one if absent."""
    raw = get_request_id()
    if raw:
        try:
            return UUID(raw)
        except ValueError:
            pass
    return uuid4()


def _require(request: Request, name: str):
    value = getattr(request.app.state, name, None)
    if value is None:
        raise AppError(
            ErrorCode.INTERNAL_ERROR,
            "application dependencies are not initialised",
        )
    return value


def get_components(request: Request):
    """The wired application graph (``None`` only before startup or after stop)."""
    return _require(request, "components")


def get_store_bundle(request: Request) -> StoreBundle:
    """All six persistence ports sharing one ``Database`` handle."""
    return _require(request, "stores")


def get_database(request: Request) -> Database:
    """The single SQLite handle of this process."""
    return _require(request, "database")


def get_report_cache(request: Request) -> ReportCache:
    """Versioned report cache index (same database as the stores)."""
    return _require(request, "report_cache")


__all__ = [
    "current_request_id",
    "get_clock",
    "get_components",
    "get_database",
    "get_report_cache",
    "get_settings_dep",
    "get_store_bundle",
]
