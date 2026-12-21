# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Stream collection status, distinct from web process liveness and database readiness."""

import re
import sqlite3
from collections import Counter
from dataclasses import dataclass

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse

from lookout.config import ResolvedCatalog
from lookout.domains.requires.repository import lookup_key
from lookout.kernel import read_meta_state, read_published_head, read_tx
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
class ProbeFailures:
    source: str
    reason: str
    keys: int


def _active_repository(catalog: ResolvedCatalog, key: str) -> bool:
    return any(
        key == lookup_key(stream, target)
        for stream in catalog.streams.values()
        for target in stream.targets.values()
    )


def _probe_failures(
    conn: sqlite3.Connection, catalog: ResolvedCatalog, now: int
) -> tuple[ProbeFailures, ...]:
    """Cache keys are shared by streams. Never echo diagnostics, payloads or URLs."""
    counts: Counter[tuple[str, str]] = Counter()
    for domain, key, fp, error in conn.execute(
        "SELECT domain, subject_key, input_fingerprint, last_error FROM upstream_evidence "
        "WHERE check_state IN ('error', 'degraded') "
        "AND last_attempt_at > ? AND last_attempt_at <= ?",
        (now - 86400, now),
    ):
        if domain == "upstream_version":
            track = catalog.tracks.get(key)
            if track is None or track.fingerprint != fp:
                continue
            source = track.source
        elif domain == "upstream_requirements" and key.startswith("pypi:"):
            source = "PyPI releases"
        elif domain == "monitor_http":
            source = key.partition(":")[0]
            reason = (
                error if error in ("Provider unavailable", "Transport failure") else "other"
            )
            counts[source, reason] += 1
            continue
        elif domain == "obs_build":
            source = "OBS checkpoints"
        elif domain == "rpmmd" and _active_repository(catalog, key):
            source = "RPM repositories"
        else:
            continue
        category = re.fullmatch(
            r"(?:nvchecker|PyPI) (HTTP [45][0-9]{2}|rate limited|(?:request )?timeout|"
            r"no matching version|request failed)",
            error or "",
        )
        counts[source, category[1] if category else "other"] += 1
    return tuple(ProbeFailures(s, r, n) for (s, r), n in sorted(counts.items()))


@dataclass(frozen=True, slots=True)
class StatusView:
    """Distinct package counts for one stream and its recorded per-domain checks."""

    revision: int
    now: int
    stream_id: str
    stream_display_name: str
    stream_fingerprint: str | None
    git_head_commit: str | None
    catalog_digest: str
    inventory_published: bool
    shared_probe_failures: tuple[ProbeFailures, ...]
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
        head = read_published_head(conn, catalog, selected.stream_id)
        failures = _probe_failures(conn, catalog, now)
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
        stream_fingerprint=selected.fingerprint if head else None,
        git_head_commit=head,
        inventory_published=head is not None,
        catalog_digest=meta.catalog_digest,
        shared_probe_failures=failures,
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
    shared_probe_failures counts keys whose latest attempt failed in the past 24 hours
    across streams, not current provider outages or affected packages.
    """
    response.headers["Cache-Control"] = "no-store"
    return _snapshot(request, stream)
