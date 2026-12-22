# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""On-demand RPM worklist. Group questions, not the target-specific evidence behind them."""

import sqlite3
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from typing import Annotated, Literal, Self
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

from lookout.config import ResolvedCatalog, StreamConfig, canonical_digest
from lookout.domains.requires.models import (
    RequiresFact,
    RequiresRelation,
    decode_requires_fact,
)
from lookout.domains.requires.repository import (
    MatchState,
    ProviderMatch,
    RepositoryIndex,
    is_buildroot_bound,
    repository_indices,
    repository_states,
)
from lookout.domains.rpm_spec.models import decode_spec_outcomes
from lookout.kernel import QueryError, StorageError, read_meta_state, read_published_head, read_tx
from lookout.kernel.query import MAX_WORKLIST
from lookout.web.detail import SPEC_INPUT_SQL
from lookout.web.listing import StreamTab, published_tabs
from lookout.web.packages import StreamParam, detail_href, resolve_stream, resolve_theme

router = APIRouter()
_NO_STORE = {"Cache-Control": "no-store"}


@dataclass(frozen=True, slots=True)
class Site:
    package: str
    target: str
    spec_version: str | None
    evidence: ProviderMatch


type EvidenceKey = tuple[str, str | None, ProviderMatch]


@dataclass(frozen=True, slots=True)
class Question:
    status: MatchState
    relation: RequiresRelation
    capability: str
    constraint: str | None
    packages: int
    sites: list[Site]

    @property
    def key(self) -> str:
        # A bookmark names the question, never its current position or target count.
        return canonical_digest((self.status, self.relation, self.capability, self.constraint))

    @property
    def lane(self) -> str:
        return _LANES[self.status]

    @property
    def rust(self) -> bool:
        return self.capability.startswith("crate(")

    @property
    def priority(self) -> bool:
        return self.status == "incompatible" or (
            self.status == "not_seen" and self.relation == "requires_build"
        )

    def by_package(self) -> list[tuple[EvidenceKey, list[str]]]:
        rows: dict[EvidenceKey, list[str]] = {}
        for site in self.sites:
            shown = replace(site.evidence, provider_checksums=())
            rows.setdefault((site.package, site.spec_version, shown), []).append(site.target)
        return list(rows.items())


@dataclass(frozen=True, slots=True)
class Work:
    stream_id: str
    streams: tuple[StreamTab, ...]
    revision: int
    sampled_at: int
    git_head_commit: str
    repositories: dict[str, str]
    digests: dict[str, str]
    published_at: dict[str, int]
    checked_at: dict[str, int | None]
    assessed: int
    skipped: int
    matched: int
    unchecked: int
    unknown: int
    omitted: dict[str, int]
    groups: list[Question]
    buildroot: list[Site]

    @property
    def inventory_published(self) -> bool:
        return bool(self.git_head_commit)

    @property
    def partial(self) -> bool:
        return (
            bool(self.skipped or self.unchecked or self.omitted or self.unknown)
            or any(state != "ok" for state in self.repositories.values())
        )


# A missing provider and a missing observation must never enter the same queue.
type Key = tuple[MatchState, RequiresRelation, str, str | None]
_LANES = {
    "incompatible": "conflicts", "not_seen": "missing",
    "name_only": "unverified", "unknown": "unverified",
}
_RANK = {"incompatible": 0, "not_seen": 1, "name_only": 2, "unknown": 3}


def _order(q: Question) -> tuple[bool, int, str, int, str, str]:
    return (
        q.relation != "requires_build" or q.status == "name_only",
        _RANK[q.status],
        q.relation,
        -q.packages,
        q.capability,
        q.constraint or "",
    )


def _inventory(conn: sqlite3.Connection, sid: str, ts: int) -> Iterator[sqlite3.Row]:
    rows = conn.execute(
        f"""
        SELECT p.name, p.spec_commit, p.packaged_version, c.fact_state,
               f.fact_json, s.fact_json AS spec,
               (c.check_state='ok' AND c.next_due_at>:ts AND c.stale_at>:ts
                AND c.input_fingerprint=c.attempt_fingerprint AND {SPEC_INPUT_SQL}) AS usable
          FROM packages p JOIN observation_checks c USING(pkg_id)
          JOIN observation_facts f USING(pkg_id,domain)
          LEFT JOIN observation_facts s ON s.pkg_id=p.pkg_id AND s.domain='rpm_spec'
         WHERE p.stream_id=:sid AND c.domain='requires'
           AND c.fact_state IN ('unmet','conflict','unknown')
         ORDER BY p.name LIMIT :lim
        """,
        dict(sid=sid, ts=ts, lim=MAX_WORKLIST + 1),
    )
    for pos, row in enumerate(rows):
        if pos == MAX_WORKLIST:
            raise QueryError("Too many dependency assessments for a single report")
        yield row


# The package-wide version need not be the one evaluated on this target.
type Requesters = dict[str, tuple[str | None, str | None]]


def _assessment(
    row: sqlite3.Row, stream: StreamConfig
) -> tuple[RequiresFact, Requesters] | None:
    if not row["usable"]:
        return None
    try:
        fact = decode_requires_fact(row["fact_json"], expected_name=row["name"])
        spec = decode_spec_outcomes(row["spec"]) if row["spec"] else None
    except ValueError as exc:
        raise StorageError("invalid dependency input") from exc
    if not fact.applies_to(row["fact_state"], row["spec_commit"], stream.targets):
        return None
    if not spec:
        return fact, {}
    if (spec["name"], spec["spec_commit"], spec.get("version")) != (
        fact.name, fact.spec_commit, row["packaged_version"]
    ):
        return None
    return fact, {
        tid: (t.get("rpm_name"), t.get("version"))
        for tid, t in spec["targets"].items()
        if t["status"] == "ok"
        and tid in fact.targets
        and t["architecture"] == fact.targets[tid].architecture
    }


class _Queue:
    def __init__(self, indices: dict[str, RepositoryIndex]) -> None:
        self.indices = indices
        self.groups: dict[Key, list[Site]] = defaultdict(list)
        self.buildroot: list[Site] = []
        self.omitted: dict[str, int] = {}
        self.assessed = self.skipped = self.matched = self.unchecked = self.unknown = 0
        self.sites = 0

    def add(self, fact: RequiresFact, requesters: Requesters) -> None:
        self.assessed += 1
        for tid, summary in fact.targets.items():
            self.unknown += summary.unknown_count
            if hidden := summary.unmet_count - len(summary.unmet):
                self.omitted[fact.name] = self.omitted.get(fact.name, 0) + hidden
            index = self.indices.get(tid)
            if index is None:
                self.unchecked += len(summary.unmet)
                continue
            rpm, version = requesters.get(tid, (None, None))
            # A published RPM records a past build, not the current buildroot.
            for issue in summary.unknown:
                if is_buildroot_bound(issue):
                    self.buildroot.append(Site(fact.name, tid, version, index.match(issue, rpm)))
            for gap in summary.unmet:
                hit = index.match(gap, rpm)
                if hit.status == "matched":
                    self.matched += 1
                elif hit.status == "not_checked":
                    self.unchecked += 1
                else:
                    self.sites += 1
                    key = hit.status, hit.relation, hit.capability_name, hit.version_constraint
                    self.groups[key].append(Site(fact.name, tid, version, hit))
            if self.sites + len(self.buildroot) > 10 * MAX_WORKLIST:
                raise QueryError("Too many dependency sites for a single report")

    def questions(self) -> list[Question]:
        return sorted(
            (
                Question(*key, len({s.package for s in sites}), sites)
                for key, sites in self.groups.items()
            ),
            key=_order,
        )


def _work(
    conn: sqlite3.Connection, catalog: ResolvedCatalog, stream: StreamConfig, now: int
) -> Work:
    sid = stream.stream_id
    head = read_published_head(conn, catalog, sid)
    if not head:
        raise HTTPException(503, "No SPEC inventory published for the active catalog")
    states = repository_states(conn, stream, now)
    readings = repository_indices(conn, stream, states)
    indices = {tid: idx for tid, (_, idx) in readings.items()}
    for tid in stream.targets:
        states.setdefault(tid, "not_checked")
        if states[tid] == "ok" and tid not in indices:
            states[tid] = "error"
    result = _Queue(indices)
    for row in _inventory(conn, sid, now):
        if (
            "requires" in catalog.policy_for(row["name"], sid).disabled_monitors
            or (pair := _assessment(row, stream)) is None
        ):
            result.skipped += 1
            continue
        result.add(*pair)
    return Work(
        sid,
        published_tabs(conn, catalog, sid),
        read_meta_state(conn).revision,
        now,
        head,
        states,
        {t: i.digest for t, i in indices.items()},
        {t: i.published_at for t, i in indices.items()},
        {tid: checked for tid, (checked, _) in readings.items()},
        result.assessed,
        result.skipped,
        result.matched,
        result.unchecked,
        result.unknown,
        result.omitted,
        result.questions(),
        result.buildroot,
    )


@router.get("/api/v1/dependencies")
def dependency_work(
    request: Request, response: Response, stream: StreamParam | None = None
) -> Work:
    """Cross-check visible SPEC gaps against each published target in one read snapshot."""
    runtime = request.app.state.lookout
    catalog = runtime.current_catalog()
    branch = resolve_stream(catalog, stream)
    response.headers.update(_NO_STORE)
    with runtime.reader() as conn, read_tx(conn):
        return _work(conn, catalog, branch, runtime.clock())


_PAGE = 25


class _Review(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    stream: StreamParam | None = None
    view: Literal["review", "missing", "conflicts", "unverified", "all"] | None = None
    q: str = Field(default="", max_length=256)
    source: str = Field(default="", max_length=512)
    family: Literal["rust", "other"] | None = None
    provider: str = Field(default="", max_length=512)
    group: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    page: int = Field(default=1, ge=1)

    @property
    def lane(self) -> str:
        return self.view or ("all" if self.q or self.source else "review")

    @model_validator(mode="after")
    def check_selection(self) -> Self:
        if self.family and self.lane != "missing":
            raise ValueError("Family filters apply only to missing providers")
        if self.provider and self.lane != "unverified":
            raise ValueError("Provider filters apply only to unverified versions")
        return self

    def link(self, **changes: str | int | None) -> str:
        values = self.model_dump(exclude_defaults=True, exclude={"page"})
        if "view" in changes:
            for key in ("family", "provider", "group"):
                values.pop(key, None)
        values.update(changes)
        return "/dependencies?" + urlencode({k: v for k, v in values.items() if v is not None})


def _sole_provider(site: Site) -> str | None:
    hit = site.evidence
    if hit.status == "name_only" and not hit.truncated and len(hit.providers) == 1:
        return hit.providers[0]
    return None


def _contains(site: Site, term: str) -> bool:
    hit = site.evidence
    return any(
        term in name.casefold()
        for name in (site.package, *hit.owners, *hit.providers, *hit.provider_sources)
        if name
    )


def _filter_sites(
    groups: list[Question], matches: Callable[[Site], bool], capability: str = ""
) -> list[Question]:
    result: list[Question] = []
    for group in groups:
        if capability and capability in group.capability.casefold():
            result.append(group)
        elif sites := [s for s in group.sites if matches(s)]:
            # A hit in one requester must not pull unrelated packages into the result.
            result.append(replace(group, sites=sites, packages=len({s.package for s in sites})))
    return result


def _search(groups: list[Question], params: _Review) -> list[Question]:
    if params.source:
        groups = _filter_sites(groups, lambda s: s.package == params.source)
    if term := params.q.casefold():
        groups = _filter_sites(groups, lambda s: _contains(s, term), term)
    return groups


def _navigation(groups: list[Question]) -> Counter[str]:
    counts = Counter(g.lane for g in groups)
    counts["all"] = len(groups)
    counts["review"] = sum(g.priority for g in groups)
    counts["rust"] = sum(g.lane == "missing" and g.rust for g in groups)
    return counts


def _select(groups: list[Question], params: _Review) -> list[Question]:
    if params.lane == "review":
        return [g for g in groups if g.priority]
    if params.lane == "all":
        return groups
    selected = [g for g in groups if g.lane == params.lane]
    if params.lane == "missing":
        if params.family:
            return [g for g in selected if g.rust == (params.family == "rust")]
        # Preserve build priority without burying non-crate runtime gaps under feature RPMs.
        selected.sort(key=lambda g: (not g.priority, g.rust))
    if params.provider:
        return _filter_sites(selected, lambda s: _sole_provider(s) == params.provider)
    return selected


def _window(size: int, number: int) -> tuple[int, int, slice]:
    pages = max(1, (size + _PAGE - 1) // _PAGE)
    page = min(number, pages)
    return page, pages, slice((page - 1) * _PAGE, page * _PAGE)


@router.get("/dependencies", include_in_schema=False)
def dependency_page(
    request: Request, response: Response, params: Annotated[_Review, Query()]
) -> Response:
    view = dependency_work(request, response, params.stream)
    params = params.model_copy(update={"stream": view.stream_id})
    groups = _search(view.groups, params)
    selected = _select(groups, params)
    providers: list[tuple[str, int]] = []
    if params.lane == "unverified" and not params.provider:
        providers = Counter(
            name for g in selected for site in g.sites if (name := _sole_provider(site))
        ).most_common(3)
    # Page the requester list separately: one common capability can span hundreds of RPMs.
    items: list[tuple[Question, list[tuple[EvidenceKey, list[str]]], int]]
    back = None
    if params.group:
        index = next((i for i, g in enumerate(selected) if g.key == params.group), None)
        if index is None:
            raise HTTPException(404, "Dependency group no longer in this selection")
        back = params.link(group=None, page=index // _PAGE + 1) + "#g-" + params.group
        group = selected[index]
        rows = group.by_package()
        page, pages, window = _window(len(rows), params.page)
        items = [(group, rows[window], len(rows))]
    else:
        page, pages, window = _window(len(selected), params.page)
        items = []
        for group in selected[window]:
            rows = group.by_package()
            items.append((group, rows[:2], len(rows)))
    html = request.app.state.lookout.jinja.get_template("dependencies.html").render(
        view=view, theme=resolve_theme(request), params=params, counts=_navigation(groups),
        sources=len({s.package for g in selected for s in g.sites}),
        providers=providers, total=len(selected), items=items,
        page=page, pages=pages, back=back,
    )
    return HTMLResponse(html, headers=_NO_STORE)


@router.get("/rpm-source", include_in_schema=False)
def resolve_source(
    request: Request, stream: StreamParam, name: str, target: Annotated[list[str], Query()]
) -> Response:
    """Resolve on click only. An RPM name is neither a directory key nor a global alias."""
    runtime = request.app.state.lookout
    catalog = runtime.current_catalog()
    branch = resolve_stream(catalog, stream)
    requested = set(target)
    if not requested or not requested <= branch.targets.keys():
        raise QueryError("Unknown target")
    with runtime.reader() as conn, read_tx(conn):
        if not read_published_head(conn, catalog, branch.stream_id):
            raise HTTPException(503, "No published inventory")
        rows = conn.execute(
            """
            SELECT p.name, t.key, t.value ->> 'architecture'
              FROM packages p JOIN observation_checks c USING(pkg_id)
              JOIN observation_facts f USING(pkg_id,domain), json_each(f.fact_json,'$.targets') t
             WHERE p.stream_id=? AND c.domain='rpm_spec'
               AND c.check_state IN ('ok','degraded') AND c.stale_at>?
               AND c.input_fingerprint=c.attempt_fingerprint
               AND f.fact_json ->> 'name'=p.name AND f.fact_json ->> 'spec_commit'=p.spec_commit
               AND (f.fact_json ->> 'version') IS p.packaged_version
               AND t.value ->> 'status'='ok' AND t.value ->> 'rpm_name'=?
            """,
            (branch.stream_id, runtime.clock(), name),
        )
        owners = {
            (p, tid)
            for p, tid, arch in rows
            if tid in requested and branch.targets[tid].architecture == arch
        }
    keys = {p for p, _ in owners}
    if len(keys) != 1 or len(owners) != len(requested):
        raise HTTPException(409, "No unique, current source package for these targets")
    href = detail_href(keys.pop(), "?stream=" + branch.stream_id)
    return RedirectResponse(href, 303, headers=_NO_STORE)
