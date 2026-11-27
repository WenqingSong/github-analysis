"""Real health check (the only implemented business route in BE-01)."""

from __future__ import annotations

import re
import shutil
import sqlite3
import subprocess
from datetime import datetime, timezone
from functools import lru_cache

from fastapi import APIRouter, Request, Response

from app.api.deps import current_request_id
from app.api.schemas.common import ApiEnvelope
from app.api.schemas.health import ComponentCheck, GitleaksCheck, HealthChecks, HealthDTO
from app.core.config import Settings
from app.core.versions import ENGINE_VERSION, SCAN_POLICY_VERSION, SCHEMA_VERSION

router = APIRouter(tags=["system"])

_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")
_SQLITE_PREFIX = "sqlite:///"


def _check_database(database_url: str) -> ComponentCheck:
    if not database_url.startswith(_SQLITE_PREFIX):
        return ComponentCheck(status="unavailable", detail="only sqlite:/// URLs are supported")
    path = database_url[len(_SQLITE_PREFIX) :] or ":memory:"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(path, timeout=2.0)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("SELECT 1")
        mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()
        if mode and str(mode[0]).lower() != "wal":
            return ComponentCheck(status="degraded", detail=f"journal_mode={mode[0]}")
    except sqlite3.Error as exc:
        return ComponentCheck(status="unavailable", detail=str(exc)[:200])
    finally:
        if conn is not None:
            conn.close()
    return ComponentCheck(status="ok")


@lru_cache(maxsize=1)
def _gitleaks_probe() -> tuple[bool, str | None, str | None]:
    binary = shutil.which("gitleaks")
    if binary is None:
        return False, None, "gitleaks binary not found on PATH"
    try:
        completed = subprocess.run(
            [binary, "version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, None, f"gitleaks probe failed: {exc}"[:200]
    output = f"{completed.stdout}\n{completed.stderr}"
    match = _VERSION_RE.search(output)
    if completed.returncode != 0 or match is None:
        return False, None, "gitleaks did not report a version"
    return True, match.group(1), None


def _check_gitleaks() -> GitleaksCheck:
    available, version, error = _gitleaks_probe()
    if available:
        return GitleaksCheck(status="ok", version=version)
    return GitleaksCheck(status="unavailable", detail=error)


@router.get(
    "/health",
    response_model=ApiEnvelope[HealthDTO],
    summary="Health check",
    description="Reports real dependency state; returns 503 when the database is unusable.",
)
def health(request: Request, response: Response) -> ApiEnvelope[HealthDTO]:
    settings: Settings = request.app.state.settings
    started_at: datetime = request.app.state.started_at

    database = _check_database(settings.database_url)
    gitleaks = _check_gitleaks()

    if database.status != "ok":
        response.status_code = 503
    overall = "ok" if database.status == "ok" and gitleaks.status == "ok" else "degraded"
    uptime = max((datetime.now(tz=timezone.utc) - started_at).total_seconds(), 0.0)

    dto = HealthDTO(
        status=overall,
        app_name=settings.app_name,
        app_env=settings.app_env,
        engine_version=ENGINE_VERSION,
        schema_version=SCHEMA_VERSION,
        scan_policy_version=SCAN_POLICY_VERSION,
        ai_mode=settings.ai_mode,
        uptime_seconds=round(uptime, 3),
        checks=HealthChecks(database=database, gitleaks=gitleaks),
    )
    return ApiEnvelope[HealthDTO](data=dto, request_id=current_request_id())


__all__ = ["router"]
