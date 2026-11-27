"""Health check DTOs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.domain.enums import AIMode

CheckStatus = Literal["ok", "degraded", "unavailable"]


class ComponentCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: CheckStatus
    detail: str | None = Field(default=None, max_length=500)


class GitleaksCheck(ComponentCheck):
    version: str | None = Field(default=None, max_length=40)


class HealthChecks(BaseModel):
    model_config = ConfigDict(extra="forbid")

    database: ComponentCheck
    gitleaks: GitleaksCheck


class HealthDTO(BaseModel):
    """Real runtime state, never a hard-coded ``ok``."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded"]
    app_name: str
    app_env: str
    engine_version: str
    schema_version: str
    scan_policy_version: str
    ai_mode: AIMode
    uptime_seconds: float = Field(ge=0)
    checks: HealthChecks


__all__ = ["ComponentCheck", "GitleaksCheck", "HealthChecks", "HealthDTO"]
