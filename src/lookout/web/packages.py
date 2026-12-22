# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Package HTTP adapters. HTML and JSON share queries, not representation validators."""

import sqlite3
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal, cast
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from pydantic import BaseModel, ConfigDict, Field

from lookout.config import BuildTarget, ResolvedCatalog, StreamConfig
from lookout.domains.monitoring.models import github_link, is_advisory_url
from lookout.domains.obs_build.models import describe_obs_status
from lookout.domains.requires.models import describe_requires_state
from lookout.domains.requires.repository import indexable_unknown, is_buildroot_bound
from lookout.domains.rpm_spec.models import PACKAGE_NAME_RE, SpecFact
from lookout.domains.upstream_requirements.models import describe_upstream_requirements_state
from lookout.domains.upstream_version.models import describe_version_state
from lookout.kernel import (
    PROJECTION_DOMAIN_COLUMNS,
    PROJECTION_FACET_COLUMNS,
    FilterQuery,
    QueryError,
    SortOrder,
    read_meta_state,
    read_published_head,
    read_tx,
)
from lookout.kernel.query import MAX_PER_PAGE, MAX_QUERY_NODES, MAX_SEARCH_LEN, PackageQuery
from lookout.web import PROBLEM_RESPONSE
from lookout.web.actions import action_scope
from lookout.web.cache import CACHE_CONTROL_REVALIDATE
from lookout.web.detail import (
    MonitoringView,
    PackageDetailView,
    dependency_lines,
    detail_snapshot,
    gap_review,
    release_comparison,
    reviewed_item,
    worklist_monitoring,
)
from lookout.web.listing import (
    DOMAIN_LABELS,
    Action,
    PackageListItem,
    PackageListView,
    build_groups,
    facet_title,
    listing_controls,
    listing_snapshot,
    listing_targets,
    public_item,
    review_domains,
    review_signals,
)

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_ALLOWED_THEMES = frozenset({"light", "dark"})
_HTML_VARY = "Cookie"
_JSON_VARY = "Accept-Encoding"

# OpenAPI whitespace classes omit characters that Python's str.strip removes.
StreamParam = Annotated[str, Field(min_length=1, pattern=r"[^\s\x1c-\x1f\x85]")]
_PackageName = Annotated[str, Field(pattern=PACKAGE_NAME_RE.pattern)]

# Describe the wire syntax, not a second parser. The kernel trims before counting
# characters and the published inventory decides which build targets exist.
_FACETS = "|".join(sorted(PROJECTION_DOMAIN_COLUMNS.keys() | PROJECTION_FACET_COLUMNS.keys()))
_Selection = Annotated[
    str,
    Field(json_schema_extra={
        "format": "lookout-facet",
        "pattern": (
            r"^\s*(?:check(?::|\s*=\s*)(?:ok|stale|error)|"
            rf"(?:{_FACETS}|build:[^\s=]+)\s*=\s*\S.*)\s*$"
        ),
    }),
]


def _spec_versions_diverge(fact: SpecFact) -> bool:
    versions = {t.version for t in fact.targets.values() if t.status == "ok" and t.version}
    return len(versions) > 1


def detail_href(package_name: str, query: str) -> str:
    return f"/packages/{quote(package_name, safe='')}{query}"


def review_query(stream: str, path: str, query: str, page: int) -> str:
    # Pass the report identity and selection, never a user-controlled return URL.
    options = dict(parse_qsl(urlsplit(query).query))
    options.pop("stream", None)
    if page > 1:
        options["page"] = str(page)
    args = {"stream": stream, "via": path.removeprefix("/")}
    if options:
        args["context"] = urlencode(options)
    return "?" + urlencode(args)


def _domain_label(key: str) -> str:
    return DOMAIN_LABELS.get(key, key)


def _utc_clock(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat(timespec="minutes")


def create_jinja_env() -> Environment:
    """Build the zero-logic Jinja2 environment with mandatory HTML escaping and StrictUndefined."""
    env = Environment(
        loader=FileSystemLoader(_TEMPLATES_DIR),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    filters = cast(dict[str, Any], env.filters)
    cast(dict[str, Any], env.tests).update(
        buildroot_bound=is_buildroot_bound, indexable_unknown=indexable_unknown
    )
    filters["dependency_lines"] = dependency_lines
    filters["gap_review"] = gap_review
    filters["release_comparison"] = release_comparison
    filters["utc_clock"] = _utc_clock
    filters["github_link"] = github_link
    filters["advisory_link"] = is_advisory_url
    filters["facet_title"] = facet_title
    filters["domain_label"] = _domain_label
    filters["review_signals"] = review_signals
    filters["build_groups"] = build_groups
    filters["obs_status"] = describe_obs_status
    filters["requires_status"] = describe_requires_state
    filters["upstream_requirements_status"] = describe_upstream_requirements_state
    filters["version_status"] = describe_version_state
    filters["spec_versions_diverge"] = _spec_versions_diverge
    cast(dict[str, Any], env.globals).update(
        detail_href=detail_href, review_query=review_query, summary_only=False
    )
    return env


def resolve_theme(request: Request) -> str:
    """Read optional __Host-theme cookie without creating stateful sessions."""
    cookie_val = request.cookies.get("__Host-theme", "").strip().lower()
    return cookie_val if cookie_val in _ALLOWED_THEMES else "auto"


def resolve_stream(catalog: ResolvedCatalog, stream_id: str | None) -> StreamConfig:
    if not catalog.streams:
        raise HTTPException(status_code=503, detail="no active streams configured in catalog")
    if stream_id is None:
        return next(iter(catalog.streams.values()))
    cleaned = stream_id.strip()
    stream = catalog.streams.get(cleaned)
    if stream is None:
        raise HTTPException(status_code=404, detail=f"unknown stream {cleaned!r}")
    return stream


class ListingParams(BaseModel):
    """Query strings accepted by both the matrix and its API."""

    model_config = ConfigDict(extra="forbid")
    stream: StreamParam | None = None
    q: str = Field(default="", json_schema_extra={
        "pattern": rf"^\s*[^\x00-\x1f\x7f]{{0,{MAX_SEARCH_LEN}}}\s*$",
    })
    select: tuple[_Selection, ...] = Field(default=(), max_length=MAX_QUERY_NODES)
    sort: SortOrder = "name"
    page: int = Field(default=1, ge=1)
    per_page: int = Field(default=100, ge=1, le=MAX_PER_PAGE)
    action: Action | None = None

    def package_query(self, stream_id: str) -> PackageQuery:
        return PackageQuery(
            stream_id,
            self.q,
            FilterQuery.from_select_params(self.select),
            self.sort,
            self.page,
            self.per_page,
        )

    def query(self) -> str:
        return "?" + urlencode(self.model_dump(exclude_defaults=True), doseq=True)


class _DetailParams(ListingParams):
    via: Literal["packages", "security", "kev", "dependencies", "status"] | None = None
    context: str = Field(default="", max_length=8192)

    def back(self, detail: PackageDetailView) -> tuple[str, str] | None:
        if self.via in (None, "packages"):
            return None
        if self.via in ("dependencies", "security") and not detail.inventory_published:
            return None
        labels = {"security": "Security", "kev": "KEV", "dependencies": "Dependencies",
                  "status": "Collection"}
        fields = dict(parse_qsl(self.context))
        fields["stream"] = detail.stream_id
        return labels[self.via], f"/{self.via}?" + urlencode(fields)


def _reviewed_items(
    conn: sqlite3.Connection, catalog: ResolvedCatalog, stream_id: str, now: int,
    items: tuple[PackageListItem, ...],
    evidence: dict[str, dict[str, MonitoringView]] | None = None,
) -> tuple[PackageListItem, ...]:
    # A lease alone cannot certify a changed rule or candidate. Reuse dossier
    # checks, reading only positive findings, batched by domain rather than package.
    if evidence is None:
        evidence = {}
        names: dict[str, list[str]] = {}
        for item in items:
            for domain in review_domains(item):
                names.setdefault(domain, []).append(item.name)
        for domain, selected in names.items():
            batch = worklist_monitoring(
                conn, catalog, stream_id, tuple(selected), now, domains=frozenset({domain})
            )
            for name, checks in batch.items():
                evidence.setdefault(name, {}).update(checks)
    return tuple(
        reviewed_item(item, evidence[item.name]) if item.name in evidence else item
        for item in items
    )


def _listing(
    request: Request, params: ListingParams, representation: str, theme: str = ""
) -> tuple[str, PackageListView | None]:
    state = request.app.state.lookout
    catalog = state.current_catalog()
    stream = resolve_stream(catalog, params.stream)
    query = params.package_query(stream.stream_id)
    with state.reader() as conn, read_tx(conn):
        now = state.clock()
        query = action_scope(conn, catalog, query, params.action, now)
        etag, view = listing_snapshot(
            conn,
            catalog,
            query,
            representation=representation,
            theme=theme,
            if_none_match=request.headers.get("If-None-Match"),
            ts=now,
            action=params.action,
        )
        if view and view.inventory_published:
            items = _reviewed_items(conn, catalog, stream.stream_id, now, view.items)
            view = replace(view, items=items)
        return etag, view


def _detail(
    request: Request, name: str, stream: str | None, representation: str, theme: str = ""
) -> tuple[str, PackageDetailView | None]:
    state = request.app.state.lookout
    catalog = state.current_catalog()
    selected = resolve_stream(catalog, stream)
    with state.reader() as conn:
        return detail_snapshot(
            conn,
            catalog,
            selected,
            name,
            representation=representation,
            theme=theme,
            if_none_match=request.headers.get("If-None-Match"),
            ts=state.clock(),
        )


def _headers(etag: str, vary: str) -> dict[str, str]:
    return {"ETag": etag, "Cache-Control": CACHE_CONTROL_REVALIDATE, "Vary": vary}


router = APIRouter()
_CACHE_RESPONSES: dict[int | str, dict[str, object]] = {304: {"description": "Not Modified"}}


@router.get("/", response_class=HTMLResponse, include_in_schema=False, responses=_CACHE_RESPONSES)
def list_packages_html(request: Request, params: Annotated[ListingParams, Query()]) -> Response:
    theme = resolve_theme(request)
    etag, view = _listing(request, params, "matrix-page-v14", theme)
    headers = _headers(etag, _HTML_VARY)
    if view is None:
        return Response(status_code=304, headers=headers)
    context = ListingParams(
        stream=view.stream_id,
        q=view.q,
        sort=view.sort,
        page=view.page,
        per_page=view.per_page,
        select=view.select_params,
        action=view.action,
    )
    env = request.app.state.lookout.jinja
    html = env.get_template("packages.html").render(
        view=view,
        theme=theme,
        detail_query=context.query(),
        **listing_controls(view, summary_only=env.globals["summary_only"]),
    )
    return HTMLResponse(html, headers=headers)


@router.get("/api/v1/packages", response_model=PackageListView, responses=_CACHE_RESPONSES)
def list_packages_api(
    request: Request, response: Response, params: Annotated[ListingParams, Query()]
) -> PackageListView | Response:
    """Return the package listing and disjunctive facet counts."""
    etag, view = _listing(request, params, "json-matrix-v5")
    headers = _headers(etag, _JSON_VARY)
    if view is None:
        return Response(status_code=304, headers=headers)
    response.headers.update(headers)
    return view


@router.get(
    "/packages/{name}",
    response_class=HTMLResponse,
    include_in_schema=False,
    responses=_CACHE_RESPONSES,
)
def get_package_detail_html(
    name: _PackageName, request: Request, params: Annotated[_DetailParams, Query()]
) -> Response:
    theme = resolve_theme(request)
    if params.context and params.via in (None, "packages"):
        raise QueryError("Missing report for this selection")
    etag, detail = _detail(request, name, params.stream, f"dossier-v15:{params.query()}", theme)
    headers = _headers(etag, _HTML_VARY)
    if detail is None:
        return Response(status_code=304, headers=headers)
    listing = params.model_copy(update={"via": None, "context": ""})
    if params.action and not detail.inventory_published:
        listing = listing.model_copy(update={"action": None})
    html = request.app.state.lookout.jinja.get_template("package_detail.html").render(
        detail=detail,
        theme=theme,
        listing_href="/" + listing.query(),
        report_back=params.back(detail),
        focus_row=params.via == "packages" and listing.action == params.action,
    )
    return HTMLResponse(html, headers=headers)


@router.get("/api/v1/packages/{name}", response_model=PackageDetailView, responses=_CACHE_RESPONSES)
def get_package_detail_api(
    name: _PackageName, request: Request, response: Response, stream: StreamParam | None = None
) -> PackageDetailView | Response:
    """Return observed evidence and current source agreement for one package."""
    etag, detail = _detail(request, name, stream, "json-detail-v11")
    headers = _headers(etag, _JSON_VARY)
    if detail is None:
        return Response(status_code=304, headers=headers)
    response.headers.update(headers)
    return detail


@dataclass(frozen=True, slots=True)
class Worklist:
    """One shareable matrix selection, including coordinates and the observation clock."""

    stream_id: str
    targets: tuple[BuildTarget, ...]
    revision: int
    git_head_commit: str
    catalog_digest: str
    sampled_at: int
    q: str
    select: tuple[str, ...]
    sort: SortOrder
    total: int
    items: tuple[PackageListItem, ...]
    monitoring: dict[str, dict[str, MonitoringView]]
    action: Action | None


class WorklistParams(ListingParams):
    monitoring: bool = False
    revision: int | None = None


@router.get(
    "/api/v1/worklist", responses={409: {**PROBLEM_RESPONSE, "description": "Revision changed"}}
)
def export_worklist(
    request: Request, response: Response, params: Annotated[WorklistParams, Query()]
) -> Worklist:
    """Download every match, ignoring pagination. Refuse unpublished or oversized selections."""
    state = request.app.state.lookout
    catalog = state.current_catalog()
    stream = resolve_stream(catalog, params.stream)
    query = params.package_query(stream.stream_id)
    with state.reader() as conn, read_tx(conn):
        meta = read_meta_state(conn)
        if params.revision is not None and params.revision != meta.revision:
            raise HTTPException(409, "Inventory changed; refresh the listing before exporting")
        head = read_published_head(conn, catalog, stream.stream_id)
        if head is None:
            raise HTTPException(503, "No SPEC inventory published for the active catalog")
        now = state.clock()
        bound = listing_targets(conn, stream, query)
        query = action_scope(conn, catalog, query, params.action, now)
        rows = query.worklist(conn, now)
        items = tuple(public_item(row, catalog, bound, now) for row in rows)
        evidence = (
            worklist_monitoring(conn, catalog, stream.stream_id, tuple(i.name for i in items), now)
            if params.monitoring else {}
        )
        items = _reviewed_items(
            conn, catalog, stream.stream_id, now, items, evidence if params.monitoring else None
        )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Disposition"] = (
        f'attachment; filename="worklist-{meta.revision}.json"'
    )
    return Worklist(
        stream.stream_id,
        tuple(stream.targets.values()),
        meta.revision,
        head,
        meta.catalog_digest,
        now,
        query.q,
        query.filters.to_select_params(),
        query.sort,
        len(rows),
        items,
        evidence,
        params.action,
    )
