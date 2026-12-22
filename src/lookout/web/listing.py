# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Package matrix, shared public projection and navigation derived from the same query."""

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Literal
from urllib.parse import urlencode

from pydantic import BaseModel, ValidationError

from lookout.config import BuildTarget, ResolvedCatalog, StreamConfig
from lookout.config.catalog import TrackingMode
from lookout.domains.monitoring.models import REVIEW_STATES
from lookout.domains.obs_build.models import ObsStatusMeta, describe_obs_status
from lookout.domains.requires.models import describe_requires_state
from lookout.kernel import (
    MAX_QUERY_NODES,
    MAX_TARGET_FACETS,
    ProjectedPackageRow,
    QueryError,
    SortOrder,
    StorageError,
    read_meta_state,
    read_published_head,
)
from lookout.kernel.query import PackageQuery
from lookout.kernel.streams import bound_build_targets
from lookout.web.cache import entity_tag, if_none_match_satisfied, stream_projection_stale_marker

type Action = TrackingMode | Literal[
    "kev", "open_pr", "open_issue", "toolchain", "ecosystem_requires", "tests_disabled",
    "security", "yanked", "eol", "license",
]
TRACKING_VIEWS: dict[Action, str] = {
    "untracked": "No track",
    "watching": "Watch only",
    "comparison": "Comparison set",
    "disabled": "Disabled",
}
# Queue key -> (maintainer-facing label, evidence section).
ACTIONS: dict[Action, tuple[str, str]] = {
    "security": ("Active advisories", "monitor-security"),
    "yanked": ("Withdrawn releases", "monitor-yanked"),
    "eol": ("End of support", "monitor-eol"),
    "license": ("License changes", "monitor-license"),
    "kev": ("Known exploited", "monitor-security"),
    "open_pr": ("Open PRs", "monitor-github"),
    "open_issue": ("Open issues", "monitor-github"),
    "toolchain": ("Toolchain blockers", "monitor-toolchain"),
    "ecosystem_requires": ("Ecosystem blockers", "monitor-ecosystem_requires"),
    "tests_disabled": ("Tests disabled", "spec-heading"),
}

DOMAIN_LABELS: dict[str, str] = {
    "rpm_spec": "RPM SPEC",
    "obs_build": "OBS Build",
    "upstream_version": "Upstream Version",
    "security": "Security",
    "github": "GitHub activity",
    "toolchain": "Toolchain",
    "ecosystem_requires": "Ecosystem dependencies",
    "eol": "End of Life",
    "license": "License",
    "yanked": "Yanked",
    "requires": "Dependencies",
    "upstream_requirements": "Upstream Requirements",
}


@dataclass(frozen=True, slots=True)
class CollectionIssue:
    """Stream-level domain collection staleness or error summary."""

    domain: str
    label: str
    stale: int
    errors: int


@dataclass(frozen=True, slots=True)
class StreamTab:
    """Active catalog stream navigation entry."""

    stream_id: str
    display_name: str


@dataclass(frozen=True, slots=True)
class PackageListItem:
    """Public read-plane package item free of internal SQLite rowids and raw JSON strings."""

    stream_id: str
    name: str
    packaged_version: str | None
    packaged_release: str | None
    upstream_version: str | None
    spec_commit: str | None
    buildsystem: str
    has_bundled_vendor: bool
    source_state: str
    build_state: str
    version_state: str
    tracking_mode: TrackingMode
    security_state: str
    eol_state: str
    license_state: str
    yanked_state: str
    requires_state: str
    upstream_requirements_state: str
    reverse_dep_count: int
    has_active_observation: bool
    has_check_error: bool
    is_stale: bool
    min_stale_at: int | None
    updated_at: int
    target_builds: dict[str, str]
    stale_domains: tuple[str, ...] = ()
    error_domains: tuple[str, ...] = ()
    fresh_signals: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FacetOptionView:
    """Single facet value bucket with precomputed toggle link for zero-logic templates."""

    value: str
    count: int
    selected: bool
    toggle_href: str | None


@dataclass(frozen=True, slots=True)
class ActiveFilterChip:
    """Currently selected facet=value chip with removal link."""

    facet: str
    value: str
    remove_href: str


@dataclass(frozen=True, slots=True)
class PackageListView:
    """Unified package listing query outcome consumed by both JSON API and Jinja2 SSR."""

    revision: int
    stream_id: str
    stream_display_name: str
    streams: tuple[StreamTab, ...]
    targets: tuple[BuildTarget, ...]
    q: str
    selections: dict[str, tuple[str, ...]]
    select_params: tuple[str, ...]
    sort: SortOrder
    page: int
    per_page: int
    pages: int
    total: int
    items: tuple[PackageListItem, ...]
    facet_counts: dict[str, dict[str, int]]
    exact_match: bool = False
    inventory_published: bool = False
    action: Action | None = None
    collection_issues: tuple[CollectionIssue, ...] = ()


class _DomainSummary(BaseModel):
    check_state: str
    stale_at: int | None


class _Summary(BaseModel):
    packaged_version: str | None
    packaged_release: str | None
    upstream_version: str | None
    has_bundled_vendor: bool
    spec_commit: str | None
    targets: dict[str, str]
    domains: dict[str, _DomainSummary] = {}


_BUILD_ERRORS = ("broken", "failed", "unresolvable")
_MONITOR_QUEUES = {
    "security": (REVIEW_STATES["security"], "Advisory"),
    "yanked": (REVIEW_STATES["yanked"], "Withdrawn"),
    "eol": (REVIEW_STATES["eol"], "End of life"),
    "license": (REVIEW_STATES["license"], "License change"),
}


def stream_tabs(catalog: ResolvedCatalog) -> tuple[StreamTab, ...]:
    return tuple(StreamTab(s.stream_id, s.display_name) for s in catalog.streams.values())


def published_tabs(
    conn: sqlite3.Connection, catalog: ResolvedCatalog, current: str
) -> tuple[StreamTab, ...]:
    """Inventory-only views can switch only to another published stream."""
    return tuple(
        tab for tab in stream_tabs(catalog)
        if tab.stream_id == current or read_published_head(conn, catalog, tab.stream_id)
    )


def public_item(
    row: ProjectedPackageRow, catalog: ResolvedCatalog, bound: set[str], ts: int
) -> PackageListItem:
    stream = catalog.streams[row.stream_id]
    try:
        summary = _Summary.model_validate_json(row.summary_json, strict=True)
    except ValidationError as exc:
        raise StorageError(f"invalid package summary for {row.name!r}") from exc
    return PackageListItem(
        stream_id=row.stream_id,
        name=row.name,
        packaged_version=summary.packaged_version,
        packaged_release=summary.packaged_release,
        upstream_version=summary.upstream_version,
        spec_commit=summary.spec_commit,
        buildsystem=row.buildsystem,
        has_bundled_vendor=summary.has_bundled_vendor,
        source_state=row.source_state,
        build_state=row.build_state,
        version_state=row.version_state,
        tracking_mode=catalog.tracking_mode(row.name, row.stream_id),
        security_state=row.security_state,
        eol_state=row.eol_state,
        license_state=row.license_state,
        yanked_state=row.yanked_state,
        requires_state=row.requires_state,
        upstream_requirements_state=row.upstream_requirements_state,
        reverse_dep_count=row.reverse_dep_count,
        has_active_observation=row.has_active_observation,
        has_check_error=row.has_check_error,
        is_stale=row.is_stale,
        min_stale_at=row.min_stale_at,
        stale_domains=tuple(
            domain for domain, check in summary.domains.items()
            if check.stale_at is not None and check.stale_at <= ts
        ) if row.is_stale else (),
        error_domains=tuple(
            domain for domain, check in summary.domains.items()
            if check.check_state in ("error", "degraded")
        ) if row.has_check_error else (),
        updated_at=row.updated_at,
        target_builds={
            tid: summary.targets.get(tid, "unknown") if tid in bound else "unknown"
            for tid in stream.targets
        },
    )


def listing_targets(
    conn: sqlite3.Connection, stream: StreamConfig, query: PackageQuery
) -> set[str]:
    bound = bound_build_targets(conn, stream)
    for facet in query.filters.selections:
        if facet.startswith("build:") and facet[6:] not in bound:
            raise QueryError(f"unavailable build target {facet[6:]!r}")
    return bound


def _collection_issues(
    conn: sqlite3.Connection, stream_id: str, ts: int
) -> tuple[CollectionIssue, ...]:
    rows = conn.execute(
        """
        WITH affected(pkg_id) AS (
            SELECT pkg_id FROM package_projection
            WHERE stream_id = :stream AND min_stale_at <= :ts
            UNION
            SELECT pkg_id FROM package_projection
            WHERE stream_id = :stream AND has_check_error = 1
        )
        SELECT c.domain,
               count(*) FILTER (WHERE c.stale_at <= :ts) AS stale,
               count(*) FILTER (WHERE c.check_state IN ('error', 'degraded')) AS errors
        FROM affected JOIN observation_checks c USING (pkg_id)
        WHERE c.stale_at <= :ts OR c.check_state IN ('error', 'degraded')
        GROUP BY c.domain ORDER BY c.domain
        """,
        {"stream": stream_id, "ts": ts},
    ).fetchall()
    return tuple(
        CollectionIssue(
            domain=str(r["domain"]),
            label=DOMAIN_LABELS.get(str(r["domain"]), str(r["domain"])),
            stale=int(r["stale"]),
            errors=int(r["errors"]),
        )
        for r in rows
    )


def _exact_match(
    conn: sqlite3.Connection, query: PackageQuery, ts: int,
    rows: tuple[ProjectedPackageRow, ...], total: int,
) -> bool:
    # Keep the declared sort order. A shortcut must respect filters and action scope
    # even when the exact package is outside the visible page.
    if not query.q or not total or (query.names is not None and query.q not in query.names):
        return False
    if any(row.name == query.q for row in rows):
        return True
    return total > len(rows) and bool(replace(query, q="", names=(query.q,)).worklist(conn, ts))


def listing_snapshot(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    query: PackageQuery,
    *,
    representation: str,
    theme: str,
    if_none_match: str | None,
    ts: int,
    action: Action | None = None,
) -> tuple[str, PackageListView | None]:
    stream = catalog.streams[query.stream_id]
    selections = query.filters.selections
    params = query.filters.to_select_params()
    meta = read_meta_state(conn)
    bound = listing_targets(conn, stream, query)
    marker = stream_projection_stale_marker(conn, meta, query.stream_id, ts)
    etag = entity_tag(
        meta.revision,
        catalog,
        query.stream_id,
        representation,
        theme,
        marker,
        action,
        query.names,
        query.q,
        params,
        query.sort,
        query.page,
        query.per_page,
    )
    if if_none_match_satisfied(if_none_match, etag):
        return etag, None
    head = read_published_head(conn, catalog, query.stream_id)
    result = query.in_snapshot(conn, revision=meta.revision, now=ts)
    issues = _collection_issues(conn, query.stream_id, ts)

    return etag, PackageListView(
        revision=result.revision,
        action=action,
        inventory_published=head is not None,
        collection_issues=issues,
        stream_id=stream.stream_id,
        stream_display_name=stream.display_name,
        streams=published_tabs(conn, catalog, query.stream_id) if action else stream_tabs(catalog),
        targets=tuple(stream.targets.values()),
        q=result.query_text,
        selections=dict(selections),
        select_params=params,
        sort=result.sort,
        page=result.page,
        per_page=result.per_page,
        pages=result.pages,
        total=result.total,
        exact_match=_exact_match(conn, query, ts, result.items, result.total),
        items=tuple(public_item(row, catalog, bound, ts) for row in result.items),
        facet_counts={
            key: dict(counts)
            for key, counts in result.facet_counts.items()
            if not key.startswith("build:") or key[6:] in bound
        },
    )


def build_groups(targets: dict[str, str]) -> list[tuple[ObsStatusMeta, list[str]]]:
    """Group equal outcomes, keeping catalog order within each group and worst first."""
    groups: dict[str, list[str]] = {}
    for target, code in targets.items():
        groups.setdefault(code, []).append(target)
    rows = [(describe_obs_status(code), names) for code, names in groups.items()]
    return sorted(rows, key=lambda row: row[0].rank)


def review_domains(item: PackageListItem) -> tuple[str, ...]:
    return tuple(
        domain for domain, (value, _) in _MONITOR_QUEUES.items()
        if getattr(item, domain + "_state") == value
    )


def review_signals(item: PackageListItem) -> list[tuple[str, str, bool]]:
    """Only expose actionable states; each domain carries its own freshness."""
    return [
        (domain, _MONITOR_QUEUES[domain][1], domain in item.fresh_signals)
        for domain in review_domains(item)
    ]


_SUMMARY_REPORTS = (
    ("Build errors", "build", _BUILD_ERRORS),
    ("Blocked", "build", ("blocked",)),
    ("Upstream changes", "version", ("changed", "outdated")),
)
_REPORTED_VIEWS = (
    *_SUMMARY_REPORTS,
    ("New upgrade gaps", "upstream_requirements", ("blocked",)),
    ("SPEC conflicts", "requires", ("conflict",)),
)


def _work_queues(
    view: PackageListView, priority: SortOrder, href: Callable[..., str]
) -> dict[str, object]:
    action = view.action
    queue = ACTIONS.get(action) if action else None
    mode = TRACKING_VIEWS.get(action) if action else None
    return {
        "work_queues": [
            (title, href((), sort=priority, action=key), view.action == key)
            for key, (title, _) in ACTIONS.items()
        ] if view.inventory_published else [],
        "tracking_views": [
            (label, href((), sort=priority, action=key), action == key)
            for key, label in TRACKING_VIEWS.items()
        ] if view.inventory_published else [],
        "active_tracking": mode,
        "active_queue": queue[0] if queue else mode,
        "action_target": queue if action and action not in _MONITOR_QUEUES else None,
        "last_reported": bool(view.selections.keys() & _MONITOR_QUEUES),
    }


def facet_title(key: str) -> str:
    if key.startswith("build:"):
        return "Target: " + key.removeprefix("build:")
    return {
        "build": "OBS build", "buildsystem": "Build system", "check": "Collection",
        "eol": "End of life", "requires": "SPEC dependencies", "source": "SPEC",
        "upstream_requirements": "Upgrade impact", "version": "Upstream",
        "yanked": "Withdrawal",
    }.get(key, key.capitalize())


def listing_controls(view: PackageListView, *, summary_only: bool = False) -> dict[str, object]:
    priority: SortOrder = "name" if summary_only else "impact"

    def href(
        selections: tuple[str, ...] = view.select_params,
        *,
        page: int = 1,
        stream: str = view.stream_id,
        sort: SortOrder = view.sort,
        action: Action | None = view.action,
    ) -> str:
        if stream != view.stream_id:
            # Target bindings are verified for the current stream only.
            selections = tuple(p for p in selections if not p.startswith("build:"))
        return "/?" + urlencode(
            {
                "stream": stream,
                "q": view.q,
                "sort": sort,
                "page": page,
                "per_page": view.per_page,
                "select": selections,
                **({"action": action} if action else {}),
            },
            doseq=True,
        )

    params = view.select_params
    removal = {p: href(tuple(other for other in params if other != p)) for p in params}
    target_count = sum(key.startswith("build:") for key in view.selections)

    def facet_label(key: str, value: str) -> str:
        if key == "version" and value == "untracked":
            return "No comparison result"
        return describe_requires_state(value).text if key == "requires" else value

    def facet_options(facet: str, buckets: dict[str, int]) -> list[FacetOptionView]:
        new_target = facet.startswith("build:") and facet not in view.selections
        can_add = len(params) < MAX_QUERY_NODES and (
            not new_target or target_count < MAX_TARGET_FACETS
        )
        options: list[FacetOptionView] = []
        for value, count in sorted(buckets.items()):
            token = f"{facet}={value}"
            link = removal.get(token)
            if link is None and can_add:
                link = href((*params, token))
            label = facet_label(facet, value)
            options.append(FacetOptionView(label, count, token in removal, link))
        return options

    all_results = href((), action=None)

    def issue_views() -> list[tuple[str, str, bool, int | None]]:
        filtered = bool(params or view.action)
        presets: list[tuple[str, str, bool, int | None]] = [
            ("All results" if view.q else "All", all_results, not filtered,
             None if filtered else view.total)
        ]
        for title, facet, values in _SUMMARY_REPORTS if summary_only else _REPORTED_VIEWS:
            tokens = tuple(f"{facet}={value}" for value in values)
            # One aggregate state per package. Target counts would double-count mixed failures.
            buckets = view.facet_counts.get(facet, {})
            count = None if filtered else sum(buckets.get(value, 0) for value in values)
            if count != 0:
                link = href(tokens, sort=priority, action=None)
                presets.append((title, link, not view.action and params == tokens, count))
        return presets

    def target_failures() -> dict[str, tuple[int, str]]:
        if params:  # Facets ignore their own predicates, so counts cannot label a reset link.
            return {}
        links: dict[str, tuple[int, str]] = {}
        for target in view.targets:
            key = f"build:{target.target_id}"
            buckets = view.facet_counts.get(key, {})
            count = sum(buckets.get(value, 0) for value in _BUILD_ERRORS)
            if count:
                tokens = tuple(f"{key}={value}" for value in _BUILD_ERRORS)
                links[target.target_id] = count, href(tokens, sort=priority)
        return links

    return {
        "target_failures": target_failures(),
        "presets": issue_views(),
        **_work_queues(view, priority, href),
        "clear_href": href(()),
        "exit_queue": href(action=None),
        "api_href": "/api/v1/packages" + href(page=view.page)[1:],
        "facet_groups": [
            (facet, facet_options(facet, buckets))
            for facet, buckets in sorted(view.facet_counts.items())
            if buckets and (facet in view.selections or buckets.keys() != {"untracked"})
        ],
        "active_chips": [
            ActiveFilterChip(key, facet_label(key, value), removal[f"{key}={value}"])
            for key, values in view.selections.items()
            for value in values
        ],
        "prev_href": href(page=view.page - 1) if view.page > 1 else None,
        "next_href": href(page=view.page + 1) if view.page < view.pages else None,
        "reset_href": "/?" + urlencode({"stream": view.stream_id}),
        "stream_links": [(tab, href(stream=tab.stream_id)) for tab in view.streams],
    }
