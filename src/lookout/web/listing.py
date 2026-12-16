# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Package matrix, shared public projection and navigation derived from the same query."""

import sqlite3
from dataclasses import dataclass
from urllib.parse import urlencode

from pydantic import BaseModel, ValidationError

from lookout.config import BuildTarget, ResolvedCatalog, StreamConfig, VersionPolicy
from lookout.kernel import (
    MAX_QUERY_NODES,
    MAX_TARGET_FACETS,
    ProjectedPackageRow,
    QueryError,
    SortOrder,
    StorageError,
    read_meta_state,
    read_tx,
)
from lookout.kernel.query import PackageQuery
from lookout.kernel.streams import bound_build_targets
from lookout.web.cache import entity_tag, if_none_match_satisfied, stream_projection_stale_marker


@dataclass(frozen=True, slots=True)
class StreamTab:
    """Active catalog stream navigation entry."""

    stream_id: str
    display_name: str
    version_policy: VersionPolicy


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
    security_state: str
    eol_state: str
    license_state: str
    yanked_state: str
    requires_state: str
    reverse_dep_count: int
    has_active_observation: bool
    has_check_error: bool
    is_stale: bool
    min_stale_at: int | None
    updated_at: int
    target_builds: dict[str, str]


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


class _Summary(BaseModel):
    packaged_version: str | None
    packaged_release: str | None
    upstream_version: str | None
    has_bundled_vendor: bool
    spec_commit: str | None
    targets: dict[str, str]


def stream_tabs(catalog: ResolvedCatalog) -> tuple[StreamTab, ...]:
    return tuple(
        StreamTab(s.stream_id, s.display_name, s.version_policy) for s in catalog.streams.values()
    )


def public_item(row: ProjectedPackageRow, stream: StreamConfig, bound: set[str]) -> PackageListItem:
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
        security_state=row.security_state,
        eol_state=row.eol_state,
        license_state=row.license_state,
        yanked_state=row.yanked_state,
        requires_state=row.requires_state,
        reverse_dep_count=row.reverse_dep_count,
        has_active_observation=row.has_active_observation,
        has_check_error=row.has_check_error,
        is_stale=row.is_stale,
        min_stale_at=row.min_stale_at,
        updated_at=row.updated_at,
        target_builds={
            tid: summary.targets.get(tid, "unknown") if tid in bound else "unknown"
            for tid in stream.targets
        },
    )


def listing_snapshot(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    query: PackageQuery,
    *,
    representation: str,
    theme: str,
    if_none_match: str | None,
    ts: int,
) -> tuple[str, PackageListView | None]:
    stream = catalog.streams[query.stream_id]
    selections = query.filters.selections
    params = query.filters.to_select_params()
    with read_tx(conn):
        meta = read_meta_state(conn)
        bound = bound_build_targets(conn, stream)
        for facet in selections:
            if facet.startswith("build:") and facet[6:] not in bound:
                raise QueryError(f"unavailable build target {facet[6:]!r}")
        marker = stream_projection_stale_marker(conn, meta, query.stream_id, ts)
        etag = entity_tag(
            meta.revision,
            catalog,
            query.stream_id,
            representation,
            theme,
            marker,
            query.q,
            params,
            query.sort,
            query.page,
            query.per_page,
        )
        if if_none_match_satisfied(if_none_match, etag):
            return etag, None
        result = query.in_snapshot(conn, revision=meta.revision, now=ts)

    return etag, PackageListView(
        revision=result.revision,
        stream_id=stream.stream_id,
        stream_display_name=stream.display_name,
        streams=stream_tabs(catalog),
        targets=tuple(stream.targets.values()),
        q=result.query_text,
        selections=dict(selections),
        select_params=params,
        sort=result.sort,
        page=result.page,
        per_page=result.per_page,
        pages=result.pages,
        total=result.total,
        items=tuple(public_item(row, stream, bound) for row in result.items),
        facet_counts={
            key: dict(counts)
            for key, counts in result.facet_counts.items()
            if not key.startswith("build:") or key[6:] in bound
        },
    )


def listing_controls(view: PackageListView) -> dict[str, object]:
    def href(
        selections: tuple[str, ...] = view.select_params,
        *,
        page: int = 1,
        stream: str = view.stream_id,
    ) -> str:
        return "/?" + urlencode(
            {
                "stream": stream,
                "q": view.q,
                "sort": view.sort,
                "page": page,
                "per_page": view.per_page,
                "select": selections,
            },
            doseq=True,
        )

    params = view.select_params
    removal = {p: href(tuple(other for other in params if other != p)) for p in params}
    target_count = sum(key.startswith("build:") for key in view.selections)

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
            options.append(FacetOptionView(value, count, token in removal, link))
        return options

    return {
        "facet_groups": [
            (facet, facet_options(facet, buckets))
            for facet, buckets in sorted(view.facet_counts.items())
            if buckets
        ],
        "active_chips": [
            ActiveFilterChip(key, value, removal[f"{key}={value}"])
            for key, values in view.selections.items()
            for value in values
        ],
        "prev_href": href(page=view.page - 1) if view.page > 1 else None,
        "next_href": href(page=view.page + 1) if view.page < view.pages else None,
        "reset_href": "/?" + urlencode({"stream": view.stream_id}),
        "stream_links": [(tab, href((), stream=tab.stream_id)) for tab in view.streams],
    }
