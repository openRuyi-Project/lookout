# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Parameterized SQL package query and disjunctive facet-count compiler."""

import json
import sqlite3
from collections.abc import Collection, Iterable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from itertools import batched
from types import MappingProxyType
from typing import Final, Literal

from lookout.kernel.db import SQL_CHUNK_SIZE, StorageError, now_sec, read_meta_state, read_tx
from lookout.kernel.projection import PROJECTION_DOMAIN_COLUMNS

type SortOrder = Literal["name", "impact"]
type _SqlScope = tuple[str, str, list[object]]

MAX_QUERY_NODES: Final[int] = 128
MAX_TARGET_FACETS: Final[int] = 32
MAX_FACET_NAME_LEN: Final[int] = 100
MAX_FACET_VALUE_LEN: Final[int] = 100
MAX_SEARCH_LEN: Final[int] = 100
MAX_PER_PAGE: Final[int] = 200
MAX_WORKLIST: Final[int] = 10_000

PROJECTION_FACET_COLUMNS: Final[Mapping[str, str]] = MappingProxyType(
    {
        **{col.removesuffix("_state"): col for col in PROJECTION_DOMAIN_COLUMNS.values()},
        "buildsystem": "buildsystem",
    }
)

_FACET_ALIASES: Final[Mapping[str, str]] = MappingProxyType(
    {
        domain: col.removesuffix("_state")
        for domain, col in PROJECTION_DOMAIN_COLUMNS.items()
        if domain != col.removesuffix("_state")
    }
)

_SELECT_SHORTHANDS: Final[Mapping[str, tuple[str, str]]] = MappingProxyType(
    {
        "check:ok": ("check", "ok"),
        "check:stale": ("check", "stale"),
        "check:error": ("check", "error"),
    }
)

_CHECK_VALUES: Final[tuple[str, str, str]] = ("ok", "stale", "error")
_SORT_ORDERS: Final[frozenset[str]] = frozenset({"name", "impact"})

_ITEM_SELECT_COLUMNS: Final[str] = (
    "p.pkg_id, p.stream_id, p.name, p.buildsystem, "
    f"{', '.join(f'p.{col}' for col in PROJECTION_DOMAIN_COLUMNS.values())}, "
    "p.reverse_dep_count, "
    "p.has_active_observation, p.has_check_error, "
    "p.min_stale_at, p.updated_at, p.summary_json"
)


class QueryError(ValueError):
    """Raised when user-supplied search, facet, sort, or pagination parameters are invalid."""


def _reject_control_or_surrogate(text: str, field_name: str) -> None:
    for ch in text:
        code = ord(ch)
        if code < 32 or code == 127 or 0xD800 <= code <= 0xDFFF:
            raise QueryError(f"{field_name} must not contain control or surrogate characters")


def _clean_query_token(
    raw: str,
    field_name: str,
    *,
    max_len: int,
    forbid_equals: bool = False,
    forbid_whitespace: bool = False,
) -> str:
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > max_len:
        raise QueryError(f"{field_name} requires 1..{max_len} non-whitespace characters")
    _reject_control_or_surrogate(cleaned, field_name)
    if forbid_equals and "=" in cleaned:
        raise QueryError(f"{field_name} must not contain '='")
    if forbid_whitespace and any(ch.isspace() for ch in cleaned):
        raise QueryError(f"{field_name} must not contain whitespace")
    return cleaned


def _clean_search_text(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if len(cleaned) > MAX_SEARCH_LEN:
        raise QueryError(f"q exceeds {MAX_SEARCH_LEN} characters")
    _reject_control_or_surrogate(cleaned, "q")
    return cleaned


def normalize_facet_name(raw: str) -> str:
    """Validate and canonicalize a facet dimension name."""
    token = _clean_query_token(
        raw,
        "facet",
        max_len=MAX_FACET_NAME_LEN,
        forbid_equals=True,
        forbid_whitespace=True,
    )
    canonical = _FACET_ALIASES.get(token, token)
    if canonical in PROJECTION_FACET_COLUMNS or canonical == "check":
        return canonical
    if canonical.startswith("build:") and canonical.removeprefix("build:"):
        return canonical
    raise QueryError(f"unknown filter facet {raw!r}")


def _validate_facet_value(facet: str, raw: str) -> str:
    val = _clean_query_token(raw, f"{facet} value", max_len=MAX_FACET_VALUE_LEN)
    if facet == "check" and val not in _CHECK_VALUES:
        raise QueryError(f"check facet requires 'ok', 'stale', or 'error', got {raw!r}")
    return val


@dataclass(frozen=True, slots=True)
class FilterQuery:
    """Disjunctive-within-facet, conjunctive-across-facets AST bounded for SQL execution."""

    selections: Mapping[str, tuple[str, ...]] = MappingProxyType({})

    def __post_init__(self) -> None:
        raw_nodes = 0
        merged: dict[str, set[str]] = {}
        for raw_facet, raw_values in self.selections.items():
            if isinstance(raw_values, (str, bytes)):
                raise QueryError(f"facet {raw_facet!r} values must be a sequence of strings")
            val_list = list(raw_values)
            raw_nodes += max(1, len(val_list))
            if raw_nodes > MAX_QUERY_NODES:
                raise QueryError(f"query exceeds {MAX_QUERY_NODES} selections")
            facet = normalize_facet_name(raw_facet)
            bucket: set[str] | None = merged.get(facet)
            for item in val_list:
                cleaned_val = _validate_facet_value(facet, item)
                if bucket is None:
                    bucket = set()
                    merged[facet] = bucket
                bucket.add(cleaned_val)

        active = {key: tuple(sorted(vals)) for key, vals in sorted(merged.items()) if vals}
        target_count = sum(1 for key in active if key.startswith("build:"))
        if target_count > MAX_TARGET_FACETS:
            raise QueryError(f"query exceeds {MAX_TARGET_FACETS} distinct build:<target_id> facets")
        object.__setattr__(self, "selections", MappingProxyType(active))

    @classmethod
    def from_select_params(cls, select_params: Sequence[str]) -> FilterQuery:
        """Split repeated select=FACET=VALUE strings and delegate validation to __post_init__."""
        if len(select_params) > MAX_QUERY_NODES:
            raise QueryError(f"query exceeds {MAX_QUERY_NODES} selections")
        grouped: dict[str, list[str]] = {}
        for raw_entry in select_params:
            entry = raw_entry.strip()
            if "=" in entry:
                raw_facet, _, raw_val = entry.partition("=")
                if not raw_facet or not raw_val:
                    raise QueryError("use select=FACET=VALUE with a non-empty facet and value")
            elif entry in _SELECT_SHORTHANDS:
                raw_facet, raw_val = _SELECT_SHORTHANDS[entry]
            else:
                raise QueryError("use select=FACET=VALUE with a non-empty facet and value")
            grouped.setdefault(raw_facet, []).append(raw_val)
        return cls({facet: tuple(vals) for facet, vals in grouped.items()})

    def selected(self, facet: str, value: str) -> bool:
        """Return whether (facet, value) is currently active."""
        canon = normalize_facet_name(facet)
        return value.strip() in self.selections.get(canon, ())

    def with_facet(self, facet: str, values: Iterable[str]) -> FilterQuery:
        """Return a new FilterQuery replacing one facet's selected values."""
        canon = normalize_facet_name(facet)
        updated = dict(self.selections)
        updated[canon] = tuple(values)
        return FilterQuery(updated)

    def toggle(self, facet: str, value: str) -> FilterQuery:
        """Return a new FilterQuery toggling a single (facet, value) selection."""
        canon = normalize_facet_name(facet)
        val = _validate_facet_value(canon, value)
        current = set(self.selections.get(canon, ()))
        if val in current:
            current.remove(val)
        else:
            current.add(val)
        return self.with_facet(canon, current)

    def to_select_params(self) -> tuple[str, ...]:
        """Serialize canonical selections back into deterministic FACET=VALUE parameters."""
        return tuple(f"{facet}={val}" for facet, vals in self.selections.items() for val in vals)


EMPTY_FILTERS: Final[FilterQuery] = FilterQuery()


@dataclass(frozen=True, slots=True)
class ProjectedPackageRow:
    """Hydrated read-plane row from package_projection evaluated at request timestamp now."""

    pkg_id: int
    stream_id: str
    name: str
    buildsystem: str
    source_state: str
    build_state: str
    version_state: str
    security_state: str
    eol_state: str
    license_state: str
    yanked_state: str
    requires_state: str
    upstream_requirements_state: str
    reverse_dep_count: int
    has_active_observation: bool
    has_check_error: bool
    min_stale_at: int | None
    is_stale: bool
    updated_at: int
    summary_json: str


@dataclass(frozen=True, slots=True)
class PackageQueryResult:
    """Consistent WAL-snapshot listing result with disjunctive facet counts."""

    revision: int
    stream_id: str
    query_text: str
    filters: FilterQuery
    sort: SortOrder
    now: int
    items: tuple[ProjectedPackageRow, ...]
    total: int
    page: int
    per_page: int
    pages: int
    facet_counts: Mapping[str, Mapping[str, int]]


def _escape_fts_phrase(text: str) -> str:
    return '"' + text.replace('"', '""') + '"'


def _prefix_upper_bound(prefix: str) -> str | None:
    last_cp = ord(prefix[-1])
    if last_cp >= 0x10FFFF:
        return None
    next_cp = 0xE000 if last_cp == 0xD7FF else last_cp + 1
    return prefix[:-1] + chr(next_cp)


def _target_ids(facets: Iterable[str]) -> list[str]:
    return sorted(f.removeprefix("build:") for f in facets if f.startswith("build:"))


def _candidate_columns_sql(requested: set[str] | None, filters: FilterQuery) -> str:
    cols = ["p.pkg_id"]
    for facet, col in PROJECTION_FACET_COLUMNS.items():
        if requested is None or facet in requested or facet in filters.selections:
            cols.append(f"p.{col}")
    if requested is None or "check" in requested or "check" in filters.selections:
        cols.extend(("p.has_active_observation", "p.has_check_error", "p.min_stale_at"))
    return ", ".join(cols)


def _compile_candidates(
    query_text: str,
    stream_id: str,
    *,
    names: tuple[str, ...] | None,
    columns_sql: str,
    materialize: bool,
) -> tuple[list[str], list[object], bool]:
    """Intersect the search with an optional, snapshot-local set before counting facets."""
    if not query_text and names is None:
        return [], [], False
    mode = "MATERIALIZED" if materialize else "NOT MATERIALIZED"
    source = "package_projection AS p"
    predicate = "p.stream_id = ?"
    params: list[object] = [stream_id]
    if len(query_text) >= 3:
        # Stream FTS hits into the projection. Only the facet branches reuse candidates.
        source = f"package_fts CROSS JOIN {source} ON p.pkg_id = package_fts.rowid"
        predicate += " AND package_fts MATCH ?"
        params.append(_escape_fts_phrase(query_text))
    elif query_text:
        folded = query_text.casefold()
        predicate += " AND p.name_sort >= ?"
        params.append(folded)
        if (upper := _prefix_upper_bound(folded)) is not None:
            predicate += " AND p.name_sort < ?"
            params.append(upper)
    if names is not None:
        # An empty queue is a restriction, not an instruction to show the whole stream.
        predicate += " AND p.name IN (SELECT value FROM json_each(?))"
        params.append(json.dumps(names))
    cte = f"base_cand AS {mode} (SELECT {columns_sql} FROM {source} WHERE {predicate})"
    return [cte], params, True


def _compile_check_predicate(values: tuple[str, ...], ts: int) -> tuple[str, list[object]]:
    parts: list[str] = []
    params: list[object] = []
    for val in values:
        if val == "stale":
            parts.append("(p.min_stale_at <= ?)")
            params.append(ts)
        elif val == "error":
            parts.append("(p.has_check_error = 1)")
        else:
            parts.append(
                "(p.has_active_observation = 1 AND p.has_check_error = 0 "
                "AND (p.min_stale_at IS NULL OR p.min_stale_at > ?))"
            )
            params.append(ts)
    return "(" + " OR ".join(parts) + ")", params


def _multi_target_predicate(
    targets: Mapping[str, tuple[str, ...]], stream_id: str | None
) -> tuple[str, list[object]]:
    # One build per (pkg_id, target_id): counting matched pairs implements OR within
    # a target and AND across targets, without expanding N joins in each of N facets.
    pairs = [(tid, state) for tid, states in targets.items() for state in states]
    marks = ",".join("(?,?)" for _ in pairs)
    args = [value for pair in pairs for value in pair]
    match = f"(b.target_id, b.build_state) IN (VALUES {marks})"
    if stream_id is None:
        # Probe only the search hits, not all builds in the stream.
        return (
            f"(SELECT COUNT(*) FROM package_builds b WHERE b.pkg_id = p.pkg_id AND {match}) = ?",
            [*args, len(targets)],
        )
    return (
        f"p.pkg_id IN (SELECT b.pkg_id FROM package_builds b WHERE b.stream_id = ? AND {match} "
        "GROUP BY b.pkg_id HAVING COUNT(*) = ?)",
        [stream_id, *args, len(targets)],
    )


def _compile_scope_clauses(
    active_selections: Sequence[tuple[str, tuple[str, ...]]],
    *,
    has_base_cand: bool,
    stream_id: str,
    ts: int,
) -> _SqlScope:
    """Build parameterized (from_sql, where_sql, ordered_params) for a facet subset."""
    from_sql = "base_cand AS p" if has_base_cand else "package_projection AS p"
    where_parts = [] if has_base_cand else ["p.stream_id = ?"]
    where_params: list[object] = [] if has_base_cand else [stream_id]
    targets: dict[str, tuple[str, ...]] = {}
    for facet, values in active_selections:
        if facet.startswith("build:"):
            targets[facet.removeprefix("build:")] = values
        elif facet == "check":
            pred_sql, pred_params = _compile_check_predicate(values, ts)
            where_parts.append(pred_sql)
            where_params.extend(pred_params)
        else:
            col = PROJECTION_FACET_COLUMNS[facet]
            marks = ",".join("?" for _ in values)
            where_parts.append(f"p.{col} IN ({marks})")
            where_params.extend(values)

    if len(targets) == 1:
        target_id, states = next(iter(targets.items()))
        marks = ",".join("?" for _ in states)
        join = "CROSS JOIN" if has_base_cand else "JOIN"
        from_sql += f" {join} package_builds pb ON pb.pkg_id = p.pkg_id"
        if not has_base_cand:
            where_parts.append("pb.stream_id = ?")
            where_params.append(stream_id)
        where_parts.append(f"pb.target_id = ? AND pb.build_state IN ({marks})")
        where_params.extend((target_id, *states))
    elif targets:
        pred_sql, pred_params = _multi_target_predicate(
            targets, None if has_base_cand else stream_id
        )
        where_parts.append(pred_sql)
        where_params.extend(pred_params)

    where_sql = (" WHERE " + " AND ".join(where_parts)) if where_parts else ""
    return from_sql, where_sql, where_params


def _target_build_branches(
    scope: _SqlScope,
    facets: set[str],
    *,
    direct_stream_id: str | None,
    wildcard_targets: bool,
    excluded_targets: Sequence[str],
) -> Iterable[tuple[str, list[object]]]:
    source, where, args = scope
    if direct_stream_id is not None:
        base_tail = "FROM package_builds AS b WHERE b.stream_id = ?"
        base_args: list[object] = [direct_stream_id]
        has_where = True
    else:
        base_tail = f"FROM {source} CROSS JOIN package_builds AS b ON b.pkg_id = p.pkg_id{where}"
        base_args = args
        has_where = bool(where)

    if wildcard_targets:
        tail = base_tail
        bound = list(base_args)
        if excluded_targets:
            marks = ",".join("?" for _ in excluded_targets)
            conj = " AND " if has_where else " WHERE "
            tail = f"{base_tail}{conj}b.target_id NOT IN ({marks})"
            bound.extend(excluded_targets)
        yield (
            f"SELECT 'build:' || b.target_id, b.build_state, COUNT(*) {tail} "
            "GROUP BY b.target_id, b.build_state",
            bound,
        )
        return

    conj = " AND " if has_where else " WHERE "
    for chunk in batched(_target_ids(facets), SQL_CHUNK_SIZE, strict=False):
        marks = ",".join("?" * len(chunk))
        yield (
            f"SELECT 'build:' || b.target_id, b.build_state, COUNT(*) "
            f"{base_tail}{conj}b.target_id IN ({marks}) "
            "GROUP BY b.target_id, b.build_state",
            [*base_args, *chunk],
        )


def _facet_branches(
    scope: _SqlScope,
    facets: set[str],
    *,
    direct_stream_id: str | None,
    wildcard_targets: bool,
    excluded_targets: Sequence[str] = (),
    ts: int,
) -> Iterable[tuple[str, list[object]]]:
    """Compile GROUP BY / COUNT branches for dimensions sharing one candidate scope."""
    source, where, args = scope
    tail = f"FROM {source}{where}"
    for facet, col in PROJECTION_FACET_COLUMNS.items():
        if facet in facets:
            yield f"SELECT ?, p.{col}, COUNT(*) {tail} GROUP BY p.{col}", [facet, *args]

    if "check" in facets:
        conj = " AND " if where else " WHERE "
        for value in _CHECK_VALUES:
            predicate, pred_params = _compile_check_predicate((value,), ts)
            yield (
                f"SELECT 'check', ?, COUNT(*) {tail}{conj}{predicate}",
                [value, *args, *pred_params],
            )

    yield from _target_build_branches(
        scope,
        facets,
        direct_stream_id=direct_stream_id,
        wildcard_targets=wildcard_targets,
        excluded_targets=excluded_targets,
    )


def _init_facet_count_buckets(
    requested: set[str] | None,
    filters: FilterQuery,
) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = {}
    base_facets = (*PROJECTION_FACET_COLUMNS, "check") if requested is None else requested
    for facet in base_facets:
        counts[facet] = {"ok": 0, "stale": 0, "error": 0} if facet == "check" else {}

    for sel_facet, sel_vals in filters.selections.items():
        if requested is None or sel_facet in requested:
            bucket = counts.setdefault(sel_facet, {})
            for val in sel_vals:
                bucket.setdefault(val, 0)
    return counts


def _assemble_facet_counts(
    rows: Sequence[sqlite3.Row],
    *,
    requested: set[str] | None,
    filters: FilterQuery,
    partition_facet: str | None,
) -> tuple[int, Mapping[str, Mapping[str, int]]]:
    counts = _init_facet_count_buckets(requested, filters)
    total = 0
    for row in rows:
        key, val, cnt = str(row[0]), str(row[1]), int(row[2])
        if key == "__total__":
            total = cnt
        else:
            counts.setdefault(key, {})[val] = cnt

    if partition_facet is not None:
        total = sum(counts[partition_facet].values())

    frozen = MappingProxyType(
        {k: MappingProxyType(dict(sorted(v.items()))) for k, v in sorted(counts.items())}
    )
    return total, frozen


def _append_selected_branches(
    branches: list[tuple[str, list[object]]],
    *,
    selected: Mapping[str, tuple[str, ...]],
    wanted: set[str],
    has_base: bool,
    stream_id: str,
    ts: int,
) -> None:
    for facet in sorted(wanted.intersection(selected)):
        other_items = [(f, v) for f, v in selected.items() if f != facet]
        other_scope = _compile_scope_clauses(
            other_items, has_base_cand=has_base, stream_id=stream_id, ts=ts
        )
        direct_id = stream_id if (not other_items and not has_base) else None
        branches.extend(
            _facet_branches(
                other_scope,
                {facet},
                direct_stream_id=direct_id,
                wildcard_targets=False,
                ts=ts,
            )
        )


def _execute_total_and_facets(
    conn: sqlite3.Connection,
    *,
    stream_id: str,
    query_text: str,
    names: tuple[str, ...] | None,
    filters: FilterQuery,
    requested: set[str] | None,
    ts: int,
) -> tuple[int, Mapping[str, Mapping[str, int]]]:
    selected = filters.selections
    wanted = {*PROJECTION_FACET_COLUMNS, "check", *selected} if requested is None else requested
    shared = wanted.difference(selected)
    partition = next((f for f in PROJECTION_FACET_COLUMNS if f in shared), None)
    cols = _candidate_columns_sql(requested, filters)
    ctes, params, has_base = _compile_candidates(
        query_text, stream_id, columns_sql=cols, materialize=bool(wanted), names=names
    )

    scope = _compile_scope_clauses(
        list(selected.items()), has_base_cand=has_base, stream_id=stream_id, ts=ts
    )
    if selected and (shared or requested is None):
        src, whr, args = scope
        ctes.append(f"matched AS MATERIALIZED (SELECT {cols} FROM {src}{whr})")
        params.extend(args)
        scope = ("matched AS p", "", list[object]())

    branches: list[tuple[str, list[object]]] = []
    if partition is None:
        src, whr, args = scope
        branches.append((f"SELECT '__total__', '', COUNT(*) FROM {src}{whr}", args))

    branches.extend(
        _facet_branches(
            scope,
            shared,
            direct_stream_id=stream_id if (not selected and not has_base) else None,
            wildcard_targets=(requested is None),
            excluded_targets=_target_ids(selected) if requested is None else (),
            ts=ts,
        )
    )
    _append_selected_branches(
        branches,
        selected=selected,
        wanted=wanted,
        has_base=has_base,
        stream_id=stream_id,
        ts=ts,
    )

    prefix = f"WITH {', '.join(ctes)} " if ctes else ""
    sql = " UNION ALL ".join(stmt for stmt, _ in branches)
    for _, bound in branches:
        params.extend(bound)
    rows = conn.execute(prefix + sql, tuple(params)).fetchall()
    return _assemble_facet_counts(
        rows, requested=requested, filters=filters, partition_facet=partition
    )


def _execute_page_items(
    conn: sqlite3.Connection,
    *,
    stream_id: str,
    query_text: str,
    names: tuple[str, ...] | None,
    filters: FilterQuery,
    sort: SortOrder,
    limit: int,
    offset: int,
    ts: int,
) -> tuple[ProjectedPackageRow, ...]:
    order_sql = (
        "ORDER BY p.name_sort ASC, p.name ASC"
        if sort == "name"
        else "ORDER BY p.reverse_dep_count DESC, p.name_sort ASC, p.name ASC"
    )
    # NOT MATERIALIZED lets SQLite inline single-consumer base_cand so the bounded Top-N heap
    # discards non-winning rows before reading overflow summary_json pages.
    ctes, params, has_base = _compile_candidates(
        query_text,
        stream_id,
        columns_sql=f"{_ITEM_SELECT_COLUMNS}, p.name_sort",
        names=names,
        materialize=False,
    )
    from_sql, where_sql, scope_params = _compile_scope_clauses(
        list(filters.selections.items()), has_base_cand=has_base, stream_id=stream_id, ts=ts
    )
    with_prefix = f"WITH {', '.join(ctes)} " if ctes else ""
    sql = (
        f"{with_prefix}SELECT {_ITEM_SELECT_COLUMNS} "
        f"FROM {from_sql}{where_sql} {order_sql} LIMIT ? OFFSET ?"
    )
    rows = conn.execute(sql, (*params, *scope_params, limit, offset))
    return tuple(_projected_row(row, ts) for row in rows)


def _projected_row(row: sqlite3.Row, ts: int) -> ProjectedPackageRow:
    values = dict(row)
    for column in ("has_active_observation", "has_check_error"):
        values[column] = bool(values[column])
    deadline = values["min_stale_at"]
    return ProjectedPackageRow(**values, is_stale=deadline is not None and deadline <= ts)


def read_projected_package(
    conn: sqlite3.Connection, stream_id: str, name: str, *, now: int
) -> ProjectedPackageRow | None:
    """Resolve the public key using packages' unique index, not a stream projection scan."""
    row = conn.execute(
        f"SELECT {_ITEM_SELECT_COLUMNS} FROM packages AS k "
        "JOIN package_projection AS p USING (pkg_id) WHERE k.stream_id = ? AND k.name = ?",
        (stream_id, name),
    ).fetchone()
    return None if row is None else _projected_row(row, now)


@dataclass(frozen=True, slots=True)
class PackageQuery:
    """Canonical listing inputs, validated before a cache hit can skip SQL execution."""

    stream_id: str
    q: str = ""
    filters: FilterQuery = EMPTY_FILTERS
    sort: SortOrder = "name"
    page: int = 1
    per_page: int = 100
    names: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        stream = _clean_query_token(
            self.stream_id, "stream_id", max_len=MAX_FACET_NAME_LEN, forbid_whitespace=True
        )
        object.__setattr__(self, "stream_id", stream)
        object.__setattr__(self, "q", _clean_search_text(self.q))
        if self.sort not in _SORT_ORDERS:
            raise QueryError(f"sort must be 'name' or 'impact', got {self.sort!r}")
        if isinstance(self.page, bool) or self.page < 1:
            raise QueryError("page must be an integer >= 1")
        if isinstance(self.per_page, bool) or not 1 <= self.per_page <= MAX_PER_PAGE:
            raise QueryError(f"per_page must be an integer in 1..{MAX_PER_PAGE}")

    def search_scope_sql(self) -> tuple[str, list[object]]:
        """Restrict packages AS p by stream and text, never by disjunctive facets or page."""
        if not self.q:
            return "p.stream_id = ?", [self.stream_id]
        ctes, params, _ = _compile_candidates(
            self.q, self.stream_id, names=None, columns_sql="p.pkg_id", materialize=False
        )
        return f"p.pkg_id IN (WITH {', '.join(ctes)} SELECT pkg_id FROM base_cand)", params

    def worklist(self, conn: sqlite3.Connection, now: int) -> tuple[ProjectedPackageRow, ...]:
        """Use the listing predicate once; never hold WAL pages while streaming to a client."""
        if not conn.in_transaction:
            raise StorageError("a worklist requires an active read transaction")
        rows = _execute_page_items(
            conn, stream_id=self.stream_id, query_text=self.q, names=self.names,
            filters=self.filters,
            sort=self.sort, limit=MAX_WORKLIST + 1, offset=0, ts=now,
        )
        if len(rows) > MAX_WORKLIST:
            raise QueryError(f"over {MAX_WORKLIST} work items; narrow the selection")
        return rows

    def in_snapshot(
        self,
        conn: sqlite3.Connection,
        *,
        revision: int,
        now: int,
        facets: Collection[str] | None = None,
    ) -> PackageQueryResult:
        """Reuse the caller's WAL read transaction, revision and clock sample."""
        if not conn.in_transaction:
            raise StorageError("a package listing requires an active read transaction")
        requested = None if facets is None else {normalize_facet_name(f) for f in facets}
        total, counts = _execute_total_and_facets(
            conn,
            stream_id=self.stream_id,
            query_text=self.q,
            names=self.names,
            filters=self.filters,
            requested=requested,
            ts=now,
        )
        pages = max(1, (total + self.per_page - 1) // self.per_page)
        page = min(self.page, pages)
        items = (
            _execute_page_items(
                conn,
                stream_id=self.stream_id,
                query_text=self.q,
                names=self.names,
                filters=self.filters,
                sort=self.sort,
                limit=self.per_page,
                offset=(page - 1) * self.per_page,
                ts=now,
            )
            if total
            else ()
        )
        return PackageQueryResult(
            revision=revision,
            stream_id=self.stream_id,
            query_text=self.q,
            filters=self.filters,
            sort=self.sort,
            now=now,
            items=items,
            total=total,
            page=page,
            per_page=self.per_page,
            pages=pages,
            facet_counts=counts,
        )


def query_packages(
    conn: sqlite3.Connection,
    *,
    stream_id: str,
    q: str = "",
    filters: FilterQuery = EMPTY_FILTERS,
    sort: SortOrder = "name",
    page: int = 1,
    per_page: int = 100,
    facets: Collection[str] | None = None,
    now: int | None = None,
) -> PackageQueryResult:
    """Execute a parameterized listing and disjunctive facet query on one WAL snapshot."""
    query = PackageQuery(stream_id, q, filters, sort, page, per_page)
    try:
        with nullcontext(conn) if conn.in_transaction else read_tx(conn):
            return query.in_snapshot(
                conn, revision=read_meta_state(conn).revision, now=now_sec(now), facets=facets
            )
    except sqlite3.Error as err:
        raise StorageError(f"package query failed: {err}") from err
