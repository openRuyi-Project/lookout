# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""FastAPI application factory, request-scoped SQLite readers, probes, and RFC 9457 errors."""

import sqlite3
import time
from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import asdict, dataclass
from http import HTTPStatus
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from jinja2 import Environment
from starlette.exceptions import HTTPException as StarletteHTTPException

from lookout import __version__
from lookout.config import CatalogManager, ResolvedCatalog
from lookout.config.runtime import DEFAULT_RULE_REPO_URL, parse_rule_repo_url
from lookout.kernel import QueryError, StorageError, open_reader, read_meta_state
from lookout.web.packages import create_jinja_env, resolve_theme
from lookout.web.packages import router as packages_router
from lookout.web.status import router as status_router

PROBLEM_MEDIA_TYPE = "application/problem+json"


def _wall_clock_sec() -> int:
    return int(time.time())


@dataclass(frozen=True, slots=True)
class ProblemDetails:
    """RFC 9457 Problem Details payload for structured HTTP error responses."""

    title: str
    status: int
    detail: str
    instance: str
    type: str = "about:blank"


@dataclass(frozen=True, slots=True)
class HealthStatus:
    """Process liveness probe response."""

    status: str


@dataclass(frozen=True, slots=True)
class ReadinessStatus:
    """SQLite WAL read-plane readiness probe response."""

    status: str
    revision: int
    catalog_digest: str


@dataclass(frozen=True, slots=True)
class _WebRuntimeState:
    db_path: Path
    current_snapshot: Callable[[], tuple[ResolvedCatalog, str | None]]
    jinja: Environment
    clock: Callable[[], int]

    def reader(self) -> closing[sqlite3.Connection]:
        # Each synchronous route opens, reads and closes on the same worker thread.
        return closing(open_reader(self.db_path))


def _prefers_html_error(request: Request) -> bool:
    path = request.url.path
    if path.startswith("/api/") or path in ("/healthz", "/readyz"):
        return False
    accept = request.headers.get("Accept", "")
    return "text/html" in accept and PROBLEM_MEDIA_TYPE not in accept


def _render_problem(
    request: Request,
    status: int,
    detail: str,
    headers: Mapping[str, str] | None = None,
) -> Response:
    problem = ProblemDetails(HTTPStatus(status).phrase, status, detail, request.url.path)
    response_headers = {"Cache-Control": "no-store", **(headers or {})}
    if _prefers_html_error(request):
        state: _WebRuntimeState = request.app.state.lookout
        html = state.jinja.get_template("error.html").render(
            problem=problem, theme=resolve_theme(request)
        )
        return HTMLResponse(html, status_code=status, headers=response_headers)
    return JSONResponse(
        content=asdict(problem),
        status_code=status,
        headers=response_headers,
        media_type=PROBLEM_MEDIA_TYPE,
    )


def _format_validation_errors(exc: RequestValidationError) -> str:
    parts: list[str] = []
    for item in exc.errors():
        loc = ".".join(str(seg) for seg in item.get("loc", ()))
        msg = str(item.get("msg", "invalid value"))
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(parts) if parts else "request parameter validation failed"


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(QueryError)
    def handle_query_error(request: Request, exc: QueryError) -> Response:
        return _render_problem(request, 422, str(exc))

    @app.exception_handler(RequestValidationError)
    def handle_validation_error(request: Request, exc: RequestValidationError) -> Response:
        return _render_problem(request, 422, _format_validation_errors(exc))

    @app.exception_handler(sqlite3.Error)
    @app.exception_handler(StorageError)
    def handle_storage_error(request: Request, _exc: StorageError | sqlite3.Error) -> Response:
        return _render_problem(request, 503, "Read-only SQLite data is unavailable.")

    @app.exception_handler(StarletteHTTPException)
    def handle_http_exception(request: Request, exc: StarletteHTTPException) -> Response:
        return _render_problem(request, exc.status_code, exc.detail, exc.headers)


_PROBLEM: dict[str, object] = {"model": ProblemDetails, "content": {PROBLEM_MEDIA_TYPE: {}}}


def _register_probe_routes(app: FastAPI) -> None:
    @app.get("/healthz", response_model=HealthStatus)
    def healthz() -> HealthStatus:
        """Confirm web worker process liveness without touching SQLite."""
        return HealthStatus(status="ok")

    @app.get("/readyz", response_model=ReadinessStatus, responses={503: _PROBLEM})
    def readyz(request: Request) -> ReadinessStatus:
        """Confirm read-only SQLite WAL connection and Schema v1 meta_state availability."""
        state: _WebRuntimeState = request.app.state.lookout
        with state.reader() as conn:
            meta = read_meta_state(conn)
        return ReadinessStatus(
            status="ready",
            revision=meta.revision,
            catalog_digest=meta.catalog_digest,
        )


def create_app(
    *,
    db_path: Path | None = None,
    catalog: ResolvedCatalog | None = None,
    manager: CatalogManager | None = None,
    rule_repo_url: str | None = DEFAULT_RULE_REPO_URL,
    clock: Callable[[], int] = _wall_clock_sec,
) -> FastAPI:
    """Assemble the read-only FastAPI web and JSON API v1 application."""
    if manager is not None:
        if db_path is not None or catalog is not None:
            raise ValueError("pass either manager or (db_path, catalog), not both")
        # Keep db_path process-bound while hot-reloading catalog rules and UI links per request.
        db_path = manager.settings.db_path

        def current_snapshot() -> tuple[ResolvedCatalog, str | None]:
            active_catalog, settings = manager.reload_snapshot()
            return active_catalog, settings.rule_repo_url

    else:
        if db_path is None or catalog is None:
            raise ValueError("create_app requires either manager or both db_path and catalog")

        if rule_repo_url is not None:
            rule_repo_url = parse_rule_repo_url(rule_repo_url, "rule_repo_url")

        def current_snapshot() -> tuple[ResolvedCatalog, str | None]:
            return catalog, rule_repo_url

    app = FastAPI(title="openRuyi Lookout", version=__version__)
    app.state.lookout = _WebRuntimeState(db_path, current_snapshot, create_jinja_env(), clock)
    _register_exception_handlers(app)
    _register_probe_routes(app)
    errors: dict[int | str, dict[str, object]] = {404: _PROBLEM, 422: _PROBLEM, 503: _PROBLEM}
    app.include_router(packages_router, responses={304: {"description": "Not Modified"}, **errors})
    app.include_router(status_router, responses=errors)

    # FastAPI attaches additional response models to the success media type.
    for path in app.openapi()["paths"].values():
        for response in path.get("get", {}).get("responses", {}).values():
            content = response.get("content", {})
            if PROBLEM_MEDIA_TYPE in content and "application/json" in content:
                content[PROBLEM_MEDIA_TYPE] = content.pop("application/json")
    return app


__all__ = [
    "PROBLEM_MEDIA_TYPE",
    "HealthStatus",
    "ProblemDetails",
    "ReadinessStatus",
    "create_app",
]
