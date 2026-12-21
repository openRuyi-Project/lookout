# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
#
# SPDX-License-Identifier: MulanPSL-2.0

"""A published RPM can explain a SPEC gap without proving what OBS installed."""

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Literal

from lookout.config import BuildTarget, StreamConfig, canonical_digest
from lookout.config._common import parse_http_base_url
from lookout.domains.contract import decode_record
from lookout.domains.requires.models import (
    BUILDROOT_BOUND,
    MAX_CANDIDATE_PROVIDERS,
    ProvidedCapability,
    RequiresFact,
    RequiresRelation,
    TargetRequiresSummary,
    UnknownRequirement,
    UnmetRequirement,
    format_candidate,
    parse_constraint_interval,
    rpm_constraints_satisfy,
)

type Issue = UnmetRequirement | UnknownRequirement
type MatchState = Literal[
    "matched", "name_only", "incompatible", "not_seen", "unknown", "not_checked"
]
type OwnerState = Literal["confirmed", "not_seen", "not_checked", "unknown"]
RPMMD_FORMAT = "rpmmd-v2"


def repository_url(base: str) -> str:
    url = parse_http_base_url(base, "RPM repository").rstrip("/")
    if not url.startswith("https://"):
        raise ValueError("RPM repository requires HTTPS")
    return url


def lookup_key(stream: StreamConfig, target: BuildTarget) -> str:
    # rva20 and rva23 have the same architecture, but different publication histories.
    coordinate = canonical_digest(
        [RPMMD_FORMAT, stream.obs_api_url, stream.obs_project,
         target.repository, target.architecture]
    )
    return f"{stream.stream_id}/{target.target_id}/{coordinate}"


@dataclass(frozen=True, slots=True, kw_only=True)
class BinaryProvider(ProvidedCapability):
    source_name: str | None
    checksum: str | None


@dataclass(frozen=True, slots=True)
class PublishedSource:
    filename: str
    version: str
    # Capability, constraint, declaring binary. None denotes the source RPM's BuildRequires.
    requires: tuple[tuple[str, str | None, str | None], ...]


@dataclass(frozen=True, slots=True)
class ProviderMatch:
    relation: RequiresRelation
    capability_name: str
    version_constraint: str | None
    status: MatchState
    providers: tuple[str, ...] = ()
    provider_sources: tuple[str | None, ...] = ()
    provider_checksums: tuple[str | None, ...] = ()
    truncated: bool = False
    owners: tuple[str, ...] = ()
    owner_state: OwnerState = "not_checked"
    owner_version: str | None = None
    owner_constraint: str | None = None


def is_buildroot_bound(issue: Issue | ProviderMatch) -> bool:
    return issue.version_constraint == BUILDROOT_BOUND


def indexable_unknown(issue: UnknownRequirement) -> bool:
    return issue.capability_name.startswith("/") or is_buildroot_bound(issue)


def _published_floor(release: PublishedSource, name: str) -> tuple[tuple[str, ...], str | None]:
    # The SPEC edge has no subpackage identity. Never pick between sibling binaries
    # or different bounds, even if all of them would accept the same provider.
    claims = {(binary, evr) for cap, evr, binary in release.requires if cap == name and binary}
    if len(claims) == 1:
        binary, evr = claims.pop()
        if evr and evr.startswith(">= ") and parse_constraint_interval(evr):
            return (binary,), evr
    return (), None


def _compare(provider: ProvidedCapability, required: str | None) -> MatchState:
    # A generated cmake(Foo) without an EVR proves presence, not ">= X".
    # Conversely, a malformed optional EVR cannot refute an unversioned name.
    if not provider.confirmed:
        return "unknown"
    if required is None:
        return "matched"
    if provider.version_constraint is None:
        return "name_only"
    match rpm_constraints_satisfy(provider.version_constraint, required):
        case True:
            return "matched"
        case False:
            return "incompatible"
        case None:
            return "unknown"


def _verdict(
    issue: Issue, providers: tuple[ProvidedCapability, ...] | None
) -> tuple[MatchState, tuple[ProvidedCapability, ...]]:
    if is_buildroot_bound(issue):
        # A published dependency is not a measurement of the current OBS buildroot.
        return ("unknown", providers) if providers is not None else ("not_checked", ())
    if isinstance(issue, UnknownRequirement) and not issue.capability_name.startswith("/"):
        return "unknown", ()
    if providers is None:
        return "not_checked", ()
    if not providers:
        # Primary contains only a subset of the paths in filelists.
        return ("unknown" if issue.capability_name.startswith("/") else "not_seen"), ()

    matches: list[ProvidedCapability] = []
    states: set[MatchState] = set()
    for provider in providers:
        state = _compare(provider, issue.version_constraint)
        states.add(state)
        if state == "matched":
            matches.append(provider)
            if len(matches) > MAX_CANDIDATE_PROVIDERS:
                break
    if matches:
        return "matched", tuple(matches)
    # A single unversioned candidate makes a blanket conflict claim unsound.
    return (states.pop() if len(states) == 1 else "unknown"), providers


@dataclass(frozen=True, slots=True)
class RepositoryIndex:
    url: str
    published_at: int
    digest: str
    providers: dict[str, tuple[BinaryProvider | ProvidedCapability, ...]]
    primary_fingerprint: str = ""
    sources: dict[str, tuple[PublishedSource, ...]] = field(
        default_factory=dict[str, tuple[PublishedSource, ...]]
    )

    def __post_init__(self) -> None:
        repository_url(self.url)

    def published_versions(self, rpm_name: str) -> tuple[str, ...]:
        return tuple(sorted({r.version for r in self.sources.get(rpm_name, ())}))

    def _owners(
        self, issue: Issue, rpm_name: str | None
    ) -> tuple[OwnerState, tuple[str, ...], str | None, str | None]:
        if not rpm_name or issue.capability_name not in self.providers:
            return "not_checked", (), None, None
        releases = self.sources.get(rpm_name, ())
        if len(releases) != 1:
            return "unknown", (), None, None
        release = releases[0]
        build = issue.relation == "requires_build"
        if is_buildroot_bound(issue):
            names, floor = ((), None) if build else _published_floor(release, issue.capability_name)
            return ("confirmed" if names else "unknown"), names, release.version, floor
        owners = {
            binary or release.filename
            for cap, constraint, binary in release.requires
            if cap == issue.capability_name
            and constraint == issue.version_constraint
            and (binary is None) == build
        }
        return ("confirmed" if owners else "not_seen"), tuple(sorted(owners)), release.version, None

    def match(self, issue: Issue, rpm_name: str | None = None) -> ProviderMatch:
        status, candidates = _verdict(issue, self.providers.get(issue.capability_name))
        selected = candidates[:MAX_CANDIDATE_PROVIDERS]
        state, owners, version, constraint = self._owners(issue, rpm_name)
        return ProviderMatch(
            issue.relation,
            issue.capability_name,
            issue.version_constraint,
            status,
            tuple(map(format_candidate, selected)),
            tuple(p.source_name if isinstance(p, BinaryProvider) else None for p in selected),
            tuple(p.checksum if isinstance(p, BinaryProvider) else None for p in selected),
            len(candidates) > len(selected),
            owners,
            state,
            version,
            constraint,
        )


@lru_cache(maxsize=6)
def cached_index(raw: str) -> RepositoryIndex:
    """Cache by the actual SQLite value, never by a mutable target or process-local clock."""
    return decode_record(RepositoryIndex, raw)


@dataclass(frozen=True, slots=True)
class RepositoryView:
    state: str
    checked_at: int | None
    url: str | None = None
    published_at: int | None = None
    digest: str | None = None
    gaps: tuple[ProviderMatch, ...] = ()
    unknown: tuple[ProviderMatch, ...] = ()
    published_versions: tuple[str, ...] = ()


def repository_states(conn: sqlite3.Connection, stream: StreamConfig, ts: int) -> dict[str, str]:
    """The TTL can cross a boundary without changing the database revision."""
    result: dict[str, str] = {}
    for tid, target in stream.targets.items():
        row = conn.execute(
            """SELECT check_state, stale_at FROM upstream_evidence
               WHERE domain='rpmmd' AND subject_key=?""",
            (lookup_key(stream, target),),
        ).fetchone()
        if row:
            result[tid] = "error" if row[0] != "ok" else "ok" if row[1] and row[1] > ts else "stale"
    return result


def _read(
    conn: sqlite3.Connection, stream: StreamConfig, tid: str, state: str
) -> tuple[int | None, RepositoryIndex | None]:
    row = conn.execute(
        """SELECT checked_at, CASE WHEN ? THEN evidence_json END FROM upstream_evidence
           WHERE domain='rpmmd' AND subject_key=?""",
        (state == "ok", lookup_key(stream, stream.targets[tid])),
    ).fetchone()
    if not row:
        return None, None
    checked, raw = row
    if state == "ok":
        try:
            return checked, cached_index(raw or "")
        except ValueError:
            pass
    return checked, None


def repository_indices(
    conn: sqlite3.Connection, stream: StreamConfig, states: dict[str, str]
) -> dict[str, tuple[int | None, RepositoryIndex]]:
    """The same primary digest can be checked again without being republished."""
    result: dict[str, tuple[int | None, RepositoryIndex]] = {}
    for tid, state in states.items():
        if state == "ok":
            checked, index = _read(conn, stream, tid, state)
            if index is not None:
                result[tid] = checked, index
    return result


def _needs_providers(summary: TargetRequiresSummary | None) -> bool:
    return bool(summary and (
        summary.unmet or any(map(indexable_unknown, summary.unknown))
    ))


def repository_views(
    conn: sqlite3.Connection, stream: StreamConfig, states: dict[str, str],
    fact: RequiresFact | None, rpm_names: Mapping[str, str] | None = None,
) -> dict[str, RepositoryView]:
    """Read in the same transaction as the SPEC evidence. No network on the read path."""
    result: dict[str, RepositoryView] = {}
    for tid, state in states.items():
        rpm_name = rpm_names.get(tid) if rpm_names else None
        summary = fact.targets.get(tid) if fact else None
        if summary and summary.architecture != stream.targets[tid].architecture:
            summary = None
        if not rpm_name and not _needs_providers(summary):
            continue
        checked, index = _read(conn, stream, tid, state)
        if not index:
            result[tid] = RepositoryView("error" if state == "ok" else state, checked)
            continue
        result[tid] = RepositoryView(
            state, checked, index.url, index.published_at, index.digest,
            tuple(index.match(g, rpm_name) for g in summary.unmet) if summary else (),
            tuple(index.match(g, rpm_name) for g in summary.unknown) if summary else (),
            index.published_versions(rpm_name) if rpm_name else (),
        )
    return result
