"""Single API router registry.

Ownership: BE-01 created this file, BE-09 owns it from now on. Business agents
must add their router module under ``app/api/routes/`` and request exactly one
``include_router`` line here instead of editing it themselves.

Registered contract (CONTRACTS.md §6.2, all real implementations):

    POST   /scans
    GET    /scans/{id}
    GET    /scans/{id}/events
    POST   /scans/{id}/cancel
    GET    /reports/{id}
    GET    /reports/{id}/findings
    GET    /reports/{id}/findings/{finding_id}
    GET    /reports/{id}/score
    POST   /reports/{id}/ai
    GET    /reports/{id}/ai
    GET    /reports/{id}/export

P2 routes (``GET /repositories/{id}/reports``, ``GET /reports/compare``) are not
implemented and are therefore absent from OpenAPI: this build never advertises a
route it cannot serve.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.routes import health
from app.api.routes import reports as reports_routes
from app.api.routes import scans as scans_routes

API_PREFIX = "/api/v1"

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(scans_routes.router)
api_router.include_router(reports_routes.router)

__all__ = ["API_PREFIX", "api_router"]
