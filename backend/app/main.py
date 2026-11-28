"""FastAPI application factory.

Ownership: BE-01 created the skeleton; BE-09 owns final assembly (dependency
wiring, task queue startup, router registration).

Lifespan (single instance, single worker):

startup   configuration → logging → runtime directories → SQLite (WAL) → stores
          → report cache → snapshot manager (+ orphan cleanup) → Gitleaks engine
          → four scanners → aggregator/score engine → AI advisor + exporters →
          ``ScanStack`` (recover stale tasks, then start the worker pool) →
          ``app.state``
shutdown  stop accepting → cancel running scans → wait for worker threads →
          close SSE subscriptions → release snapshots → close HTTPX → dispose
          the SQLite pool

A test may install its own ``app.state.scan_stack`` before entering the context;
that stack owns its lifecycle and the production graph is not built next to it.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from os import environ
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.deps import current_request_id
from app.api.router import API_PREFIX, api_router
from app.composition import AppComponents, build_components, prepare_runtime_directories
from app.core.config import Settings, get_settings
from app.core.errors import AppError, ErrorCode, http_status_for
from app.core.logging import configure_logging, reset_request_id, set_request_id
from app.core.versions import ENGINE_VERSION

logger = logging.getLogger("repolens.api")
_WEB_ROOT = Path(
    environ.get("REPOLENS_WEB_DIR", Path(__file__).resolve().parents[2] / "frontend" / "dist")
)

_HTTP_ERROR_CODES: dict[int, ErrorCode] = {
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.NOT_FOUND,
    405: ErrorCode.METHOD_NOT_ALLOWED,
}


def _envelope(
    *,
    code: str,
    message: str,
    request_id: uuid.UUID,
) -> dict[str, object]:
    return {
        "code": code,
        "message": message,
        "data": None,
        "request_id": str(request_id),
    }


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        logger.warning(
            "application error",
            extra={"context": {"code": exc.code.value, "path": request.url.path}},
        )
        return JSONResponse(
            status_code=exc.http_status,
            content=_envelope(
                code=exc.code.value,
                message=exc.message,
                request_id=current_request_id(),
            ),
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {}
        location = ".".join(str(part) for part in first.get("loc", ()))
        detail = f"{location}: {first.get('type', 'invalid')}" if location else "invalid payload"
        return JSONResponse(
            status_code=http_status_for(ErrorCode.INVALID_REQUEST),
            content=_envelope(
                code=ErrorCode.INVALID_REQUEST.value,
                message=f"Request validation failed ({detail})",
                request_id=current_request_id(),
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _HTTP_ERROR_CODES.get(exc.status_code, ErrorCode.INTERNAL_ERROR)
        return JSONResponse(
            status_code=exc.status_code,
            content=_envelope(
                code=code.value,
                message=str(exc.detail) if exc.detail else code.value,
                request_id=current_request_id(),
            ),
        )


def _register_components(app: FastAPI, components: AppComponents) -> None:
    """Expose the wired graph on ``app.state`` for routes and diagnostics."""
    app.state.components = components
    app.state.scan_stack = components.stack
    app.state.stores = components.stores
    app.state.database = components.database
    app.state.report_cache = components.report_cache
    app.state.ai_advisor = components.ai_advisor
    app.state.snapshots = components.snapshots
    app.state.redactor = components.redactor
    app.state.policy = components.policy


#: Builds the application graph. Overridable so a test can keep the real
#: lifespan and swap *only* the network layer (see ``build_components``).
ComponentsFactory = Callable[[Settings], Awaitable[AppComponents]]


def create_app(
    settings: Settings | None = None,
    *,
    components_factory: ComponentsFactory | None = None,
) -> FastAPI:
    resolved = settings or get_settings()
    configure_logging(resolved.log_level)
    build_graph = components_factory or build_components

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.started_at = datetime.now(tz=timezone.utc)
        prepare_runtime_directories(resolved)
        logger.info("application starting", extra={"context": resolved.public_dict()})

        # A caller that installed its own ScanStack (tests, embedded apps) owns
        # that stack's lifecycle; the production graph must not start a second
        # queue/EventBus next to it.
        if getattr(app.state, "scan_stack", None) is not None:
            logger.info("injected scan stack detected; application graph not built")
            try:
                yield
            finally:
                logger.info("application stopped (injected stack left untouched)")
            return

        components: AppComponents | None = None
        try:
            components = await build_graph(resolved)
            startup = await components.start()
            _register_components(app, components)
            app.state.startup_report = startup
            logger.info(
                "application started",
                extra={
                    "context": {
                        **resolved.public_dict(),
                        "interrupted_tasks": startup.interrupted_tasks,
                        "scanners": len(components.stack.registry),
                    }
                },
            )
            yield
        finally:
            if components is not None:
                await components.stop()
                # Drop the references so a second lifespan on the same app
                # instance builds a fresh graph instead of reusing a stopped one.
                for name in (
                    "components",
                    "scan_stack",
                    "stores",
                    "database",
                    "report_cache",
                    "ai_advisor",
                    "snapshots",
                    "redactor",
                    "policy",
                    "startup_report",
                ):
                    setattr(app.state, name, None)
            logger.info("application stopped")

    app = FastAPI(
        title="RepoLens API",
        version=ENGINE_VERSION,
        description=(
            "Repository health-check backend. Public GitHub repositories only. "
            "Every response uses the {code, message, data, request_id} envelope."
        ),
        lifespan=lifespan,
    )
    app.state.settings = resolved
    app.state.started_at = datetime.now(tz=timezone.utc)

    if resolved.cors_origin_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved.cors_origin_list),
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type", "X-Request-ID"],
        )

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        raw = request.headers.get("X-Request-ID", "")
        try:
            request_id = str(uuid.UUID(raw))
        except ValueError:
            request_id = str(uuid.uuid4())
        token = set_request_id(request_id)
        try:
            response = await call_next(request)
        except Exception:
            logger.exception("unhandled error", extra={"context": {"path": request.url.path}})
            response = JSONResponse(
                status_code=http_status_for(ErrorCode.INTERNAL_ERROR),
                content=_envelope(
                    code=ErrorCode.INTERNAL_ERROR.value,
                    message=ErrorCode.INTERNAL_ERROR.value,
                    request_id=uuid.UUID(request_id),
                ),
            )
        finally:
            reset_request_id(token)
        response.headers["X-Request-ID"] = request_id
        return response

    _register_exception_handlers(app)
    app.include_router(api_router, prefix=API_PREFIX)
    assets = _WEB_ROOT / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")

    @app.get("/", include_in_schema=False)
    async def web_home() -> FileResponse:
        index = _WEB_ROOT / "index.html"
        if not assets.is_dir() or not index.is_file():
            raise AppError(
                ErrorCode.INTERNAL_ERROR,
                "The web UI is not built. Run npm ci and npm run build in frontend/.",
                http_status=503,
            )
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return app


app = create_app()

__all__ = ["app", "create_app"]
