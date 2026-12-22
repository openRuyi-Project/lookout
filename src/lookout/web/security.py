# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Inventory coverage and CISA additions are different populations, even on the same day."""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date
from typing import Annotated, Literal
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from lookout.domains.monitoring.kev import FeedState, KevEntry, read_kev
from lookout.kernel import read_meta_state, read_published_head, read_tx
from lookout.web.detail import SECURITY_MESSAGES, SecurityRow, SecurityState, security_rows
from lookout.web.listing import StreamTab, published_tabs, stream_tabs
from lookout.web.packages import StreamParam, resolve_stream, resolve_theme

router = APIRouter()
_NO_STORE = {"Cache-Control": "no-store"}
_PAGE = 50
type Selection = SecurityState | Literal["missing", "kev", "unverified"]


class _Filter(BaseModel):
    model_config = ConfigDict(extra="forbid")
    stream: StreamParam | None = None


class SecurityFilter(_Filter):
    state: Selection | None = None


class EventFilter(_Filter):
    since: date | None = None

    @field_validator("since", mode="before")
    @classmethod
    def _calendar_day(cls, value: object) -> object:
        # Never treat a number from a date filter as Unix seconds.
        if isinstance(value, str) and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            raise ValueError("Expected YYYY-MM-DD")
        return value


@dataclass(frozen=True, slots=True)
class _Snapshot:
    stream_id: str
    stream_display_name: str
    streams: tuple[StreamTab, ...]
    revision: int
    sampled_at: int
    git_head_commit: str | None
    feed_state: FeedState

    @property
    def inventory_published(self) -> bool:
        return self.git_head_commit is not None


@dataclass(frozen=True, slots=True)
class Coverage(_Snapshot):
    total: int
    counts: dict[SecurityState, int]
    missing_records: int
    assessed: int
    kev_matches: int
    kev_unverified: int
    selected: int
    items: list[SecurityRow]


@dataclass(frozen=True, slots=True)
class Event:
    entry: KevEntry
    packages: tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class Bulletin(_Snapshot):
    version: str | None
    inventory_total: int | None
    assessed: int | None
    cve_compared: int | None
    kev_unverified: int | None
    checked_at: int | None
    last_attempt_at: int | None
    stale_at: int | None
    total: int
    selected: int
    items: list[Event]


def _unverified(row: SecurityRow) -> bool:
    return row.review.state == "advisory" and row.kev_ids is None


def _include(row: SecurityRow, selection: Selection | None) -> bool:
    match selection:
        case "missing":
            return not row.recorded
        case "kev":
            return bool(row.kev_ids)
        case "unverified":
            return _unverified(row)
        case _:
            return selection is None or row.review.state == selection


_ORDER = ("advisory", "failed", "stale", "outdated", "unknown", "needs_spec",
          "not_configured", "not_checked", "no_match", "disabled")


def _priority(row: SecurityRow) -> tuple[bool, int, int, str]:
    return not row.kev_ids, _ORDER.index(row.review.state), -row.reverse_dep_count, row.name


def _coverage(request: Request, params: SecurityFilter) -> Coverage:
    runtime = request.app.state.lookout
    catalog = runtime.current_catalog()
    stream = resolve_stream(catalog, params.stream)
    sid = stream.stream_id
    with runtime.reader() as conn, read_tx(conn):
        meta = read_meta_state(conn)
        head = read_published_head(conn, catalog, sid)
        if head is None:
            raise HTTPException(503, "No SPEC inventory published for the active catalog")
        ts = runtime.clock()
        feed = read_kev(conn, ts)
        tabs = published_tabs(conn, catalog, sid)
        rows = list(security_rows(conn, catalog, sid, ts, feed))
    counts = Counter(r.review.state for r in rows)
    items = sorted((r for r in rows if _include(r, params.state)), key=_priority)
    return Coverage(
        sid, stream.display_name, tabs, meta.revision, ts, head, feed.state,
        len(rows), {s: counts[s] for s in SECURITY_MESSAGES}, sum(not r.recorded for r in rows),
        counts["advisory"] + counts["no_match"], sum(bool(r.kev_ids) for r in rows),
        sum(map(_unverified, rows)), len(items), items,
    )


def _bulletin(request: Request, params: EventFilter) -> Bulletin:
    runtime = request.app.state.lookout
    catalog = runtime.current_catalog()
    stream = resolve_stream(catalog, params.stream)
    sid = stream.stream_id
    by_cve: dict[str, list[str]] = defaultdict(list)
    with runtime.reader() as conn, read_tx(conn):
        meta = read_meta_state(conn)
        head = read_published_head(conn, catalog, sid)
        ts = runtime.clock()
        feed = read_kev(conn, ts)
        total = assessed = cve_compared = kev_unverified = None
        if head is not None and feed.state == "current":
            total = conn.execute(
                "SELECT count(*) FROM packages WHERE stream_id=?", (sid,)
            ).fetchone()[0]
            assessed = cve_compared = kev_unverified = 0
            for row in security_rows(conn, catalog, sid, ts, feed, assessed_only=True):
                assessed += row.review.state in ("advisory", "no_match")
                # A checked miss or an advisory without a CVE cannot join the CISA feed.
                cve_compared += row.kev_ids is not None
                kev_unverified += _unverified(row)
                for cve in row.kev_ids or ():
                    by_cve[cve].append(row.name)
    # Do not inner-join: entries with no current local lead are why this view exists.
    since = params.since.isoformat() if params.since else ""
    items = [
        Event(e, tuple(sorted(by_cve[e.cve_id])) if cve_compared else None)
        for e in feed.entries if e.date_added >= since
    ]
    return Bulletin(
        sid, stream.display_name, stream_tabs(catalog), meta.revision, ts, head, feed.state,
        feed.version, total, assessed, cve_compared, kev_unverified,
        feed.checked_at, feed.last_attempt_at, feed.stale_at,
        len(feed.entries), len(items), items,
    )


@router.get("/api/v1/security")
def security_api(
    request: Request, response: Response, params: Annotated[SecurityFilter, Query()]
) -> Coverage:
    """One row per package. Filters narrow items, never the stream-wide denominator."""
    response.headers.update(_NO_STORE)
    return _coverage(request, params)


@router.get("/api/v1/kev")
def events_api(
    request: Request, response: Response, params: Annotated[EventFilter, Query()]
) -> Bulletin:
    """CISA additions by inclusive dateAdded. Only advisory packages with CVE IDs are compared."""
    response.headers.update(_NO_STORE)
    return _bulletin(request, params)


class _SecurityPage(SecurityFilter):
    page: int = Field(default=1, ge=1)


class _EventPage(EventFilter):
    page: int = Field(default=1, ge=1)


def _html(
    request: Request, view: Coverage | Bulletin, params: _SecurityPage | _EventPage
) -> HTMLResponse:
    path = "/kev" if isinstance(view, Bulletin) else "/security"
    pages = max(1, (view.selected + _PAGE - 1) // _PAGE)
    page = min(params.page, pages)
    start = (page - 1) * _PAGE
    # Switching streams preserves the question, not the old inventory's page number.
    filters = params.model_dump(exclude_none=True, exclude={"stream", "page"})
    query = "?" + urlencode({"stream": view.stream_id, **filters})
    items = view.items[start:start + _PAGE]
    # Never remove unmatched CISA events. A local lead may be many pages back.
    leads = [
        (i // _PAGE + 1, event.entry.cve_id)
        for i, event in enumerate(view.items) if event.packages
    ] if isinstance(view, Bulletin) else []
    template = request.app.state.lookout.jinja.get_template("security.html")
    html = template.render(
        view=view, page=page, pages=pages, path=path, query=query,
        params=params, filters=urlencode(filters), items=items, first=start + 1,
        last=start + len(items), leads=leads, show_leads=any(p == page for p, _ in leads),
        labels=SECURITY_MESSAGES,
        order=_ORDER, theme=resolve_theme(request),
    )
    return HTMLResponse(html, headers=_NO_STORE)


@router.get("/security", response_class=HTMLResponse, include_in_schema=False)
def security_page(request: Request, params: Annotated[_SecurityPage, Query()]) -> HTMLResponse:
    return _html(request, _coverage(request, params), params)


@router.get("/kev", response_class=HTMLResponse, include_in_schema=False)
def events_page(request: Request, params: Annotated[_EventPage, Query()]) -> HTMLResponse:
    return _html(request, _bulletin(request, params), params)
