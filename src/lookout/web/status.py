# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Stream collection status, distinct from web process liveness and database readiness."""

from dataclasses import dataclass

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse

from lookout.kernel import read_meta_state, read_tx
from lookout.web.detail import DOMAIN_LABELS
from lookout.web.listing import StreamTab, stream_tabs
from lookout.web.packages import resolve_stream, resolve_theme


@dataclass(frozen=True, slots=True)
class DomainStatus:
    """Current checks, not a run history. Degraded checks are both active and in error."""

    domain: str
    label: str
    checks: int
    active: int
    errors: int
    stale: int
    untracked: int
    not_applicable: int
    unknown: int
    last_attempt_at: int | None
    last_ok_at: int | None


@dataclass(frozen=True, slots=True)
class StatusView:
    """Distinct package counts for one stream and its recorded per-domain checks."""

    revision: int
    now: int
    stream_id: str
    stream_display_name: str
    stream_fingerprint: str | None
    git_head_commit: str | None
    streams: tuple[StreamTab, ...]
    total: int
    active_packages: int
    error_packages: int
    stale_packages: int
    domains: tuple[DomainStatus, ...]


def _snapshot(request: Request, stream: str | None) -> StatusView:
    state = request.app.state.lookout
    catalog, _ = state.current_snapshot()
    selected = resolve_stream(catalog, stream)
    now = state.clock()
    params = {"stream": selected.stream_id, "now": now}
    with state.reader() as conn, read_tx(conn):
        meta = read_meta_state(conn)
        # The reader's catalog can be newer than the last published SPEC inventory.
        source = conn.execute(
            "SELECT stream_fingerprint, git_head_commit FROM streams WHERE stream_id = :stream",
            params,
        ).fetchone()
        counts = conn.execute(
            """
            SELECT count(*) AS total,
                   count(*) FILTER (WHERE has_active_observation) AS active_packages,
                   count(*) FILTER (WHERE has_check_error) AS error_packages,
                   count(*) FILTER (WHERE min_stale_at <= :now) AS stale_packages
            FROM package_projection WHERE stream_id = :stream
            """,
            params,
        ).fetchone()
        # Inactive writes also stamp last_attempt_at, but are not collection attempts.
        rows = conn.execute(
            """
            SELECT domain, count(*) AS checks,
                   count(*) FILTER (WHERE check_state IN ('ok', 'degraded')) AS active,
                   count(*) FILTER (WHERE check_state IN ('error', 'degraded')) AS errors,
                   count(*) FILTER (WHERE stale_at <= :now) AS stale,
                   count(*) FILTER (WHERE check_state = 'untracked') AS untracked,
                   count(*) FILTER (WHERE check_state = 'not_applicable') AS not_applicable,
                   count(*) FILTER (WHERE fact_state = 'unknown') AS unknown,
                   max(last_attempt_at) FILTER (
                       WHERE check_state IN ('ok', 'degraded', 'error')
                   ) AS last_attempt_at,
                   max(checked_at) FILTER (WHERE check_state = 'ok') AS last_ok_at
            FROM package_projection JOIN observation_checks USING (pkg_id)
            WHERE stream_id = :stream GROUP BY domain ORDER BY domain
            """,
            params,
        ).fetchall()
    return StatusView(
        revision=meta.revision,
        now=now,
        stream_id=selected.stream_id,
        stream_display_name=selected.display_name,
        stream_fingerprint=source["stream_fingerprint"] if source else None,
        git_head_commit=source["git_head_commit"] if source else None,
        streams=stream_tabs(catalog),
        domains=tuple(
            DomainStatus(label=DOMAIN_LABELS.get(row["domain"], str(row["domain"])), **row)
            for row in rows
        ),
        **counts,
    )


router = APIRouter()


@router.get("/status", response_class=HTMLResponse, include_in_schema=False)
def status_html(request: Request, stream: str | None = None) -> HTMLResponse:
    html = request.app.state.lookout.jinja.get_template("status.html").render(
        view=_snapshot(request, stream), theme=resolve_theme(request)
    )
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@router.get("/api/v1/status")
def status_api(request: Request, response: Response, stream: str | None = None) -> StatusView:
    """Show current checks, not a run history. Times are Unix seconds.

    last_ok_at is the latest verification among checks currently OK, not a business
    verdict. last_attempt_at excludes untracked and not-applicable records.
    """
    response.headers["Cache-Control"] = "no-store"
    return _snapshot(request, stream)
