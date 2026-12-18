# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Read-plane package_projection and selective FTS5 materialization orchestrator."""

import json
import sqlite3
from collections import defaultdict
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from itertools import batched, chain
from types import MappingProxyType
from typing import Any, Final, NamedTuple, cast

from lookout.config import ResolvedCatalog
from lookout.kernel.db import (
    SQL_CHUNK_SIZE,
    StorageError,
    now_sec,
    parse_finite_json_float,
    read_meta_state,
    reconcile_meta_watermarks,
    reject_nonfinite_json,
    require_token,
    write_tx,
)
from lookout.kernel.dependency import (
    FANOUT_INLINE_LIMIT,
    CapabilityEdge,
    collect_package_capabilities,
    enqueue_dirty_capabilities,
    invalidate_downstream_requires,
    probe_downstream_dependents,
    query_reverse_dep_counts,
    refresh_upstream_reverse_dep_counts,
)
from lookout.kernel.evidence import (
    FTS_BEARING_DOMAINS,
    KnownPackageMap,
    ObservationWrite,
    PackageKey,
    UpstreamEvidenceWrite,
    apply_observation_write,
    apply_upstream_write,
    check_upstream_keys,
    load_package_anchors,
    require_unique,
    resolve_target_precondition,
)
from lookout.kernel.inventory import (
    PackageBuildWrite,
    PackageSourceWrite,
    SourceMutationEffects,
    apply_package_source_write,
    prune_removed_packages,
    read_package_builds,
    write_package_build_rows,
)

type _ObsGates = dict[PackageKey, tuple[bool, str | None]]

PROJECTION_DOMAIN_COLUMNS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "rpm_spec": "source_state",
        "obs_build": "build_state",
        "upstream_version": "version_state",
        "security": "security_state",
        "eol": "eol_state",
        "license": "license_state",
        "yanked": "yanked_state",
        "requires": "requires_state",
        "upstream_requirements": "upstream_requirements_state",
    }
)

# Use the same domain order for SQL columns and bound values. A new facet must not
# silently shift its neighbours when a projection is rebuilt or refreshed.
_PROJECTION_COLUMNS: Final = (
    "pkg_id",
    "stream_id",
    "name",
    "name_sort",
    "buildsystem",
    *PROJECTION_DOMAIN_COLUMNS.values(),
    "reverse_dep_count",
    "has_active_observation",
    "has_check_error",
    "min_stale_at",
    "updated_at",
    "summary_json",
)
_UPSERT_PROJECTION_SQL: Final = f"""
INSERT INTO package_projection ({", ".join(_PROJECTION_COLUMNS)})
VALUES ({", ".join("?" for _ in _PROJECTION_COLUMNS)})
ON CONFLICT(pkg_id) DO UPDATE SET
    {", ".join(f"{col} = excluded.{col}" for col in _PROJECTION_COLUMNS if col != "pkg_id")}
"""


class StalePublicationError(StorageError):
    """The snapshot no longer authorizes this batch. Replan against the current stream."""


@dataclass(frozen=True, slots=True)
class SpecInventory:
    """One complete Git inventory. None means the stream has no recorded HEAD yet."""

    stream_id: str
    catalog: ResolvedCatalog
    previous_head: str | None
    head: str
    names: frozenset[str]
    usable: bool = True

    def __post_init__(self) -> None:
        if self.head != require_token(self.head, "Git HEAD"):
            raise StorageError("noncanonical Git HEAD")
        if type(self.names) is not frozenset:
            raise StorageError("SPEC inventory requires a frozen set of names")
        if any(name != require_token(name, "package.name") for name in self.names):
            raise StorageError("noncanonical name in SPEC inventory")

    def check_scope(
        self,
        sources: Sequence[PackageSourceWrite],
        builds: Sequence[PackageBuildWrite],
        observations: Sequence[ObservationWrite],
        upstream: Sequence[UpstreamEvidenceWrite],
    ) -> None:
        if builds or upstream:
            raise StorageError("SPEC inventory only accepts source and rpm_spec writes")
        if any(w.name not in self.names for w in chain(sources, observations)):
            raise StorageError("package outside declared SPEC inventory")
        if any(w.domain != "rpm_spec" for w in observations):
            raise StorageError("publication only accepts rpm_spec evidence")


@dataclass(frozen=True, slots=True)
class ObsPoll:
    """One OBS poll has no authority over inventory or Git checkpoints."""

    stream_id: str
    catalog: ResolvedCatalog

    def check_scope(
        self,
        sources: Sequence[PackageSourceWrite],
        builds: Sequence[PackageBuildWrite],
        observations: Sequence[ObservationWrite],
        upstream: Sequence[UpstreamEvidenceWrite],
    ) -> None:
        if sources:
            raise StorageError("OBS poll cannot change sources")
        if any(w.domain != "obs_build" for w in chain(observations, upstream)):
            raise StorageError("publication only accepts obs_build evidence")
        snapshots = {b.name for b in builds if b.replace_all_targets}
        if len(snapshots) != len(builds):
            raise StorageError("OBS poll requires full target snapshots")
        if any(w.kind == "fresh" and w.name not in snapshots for w in observations):
            raise StorageError("fresh OBS fact without target snapshot")


@dataclass(frozen=True, slots=True)
class VersionPoll:
    """One probe batch shared by packages from the same inventory snapshot."""

    revision: int
    stream_ids: frozenset[str]

    def check_scope(
        self,
        sources: Sequence[PackageSourceWrite],
        builds: Sequence[PackageBuildWrite],
        observations: Sequence[ObservationWrite],
        upstream: Sequence[UpstreamEvidenceWrite],
    ) -> None:
        if sources or builds or any(w.stream_id not in self.stream_ids for w in observations):
            raise StorageError("version poll outside selected inventories")
        if any(w.domain != "upstream_version" for w in chain(observations, upstream)):
            raise StorageError("version poll only accepts upstream_version evidence")


@dataclass(frozen=True, slots=True)
class RequiresEval:
    """Bind both consumers and providers to the same database revision."""

    stream_id: str
    revision: int

    def check_scope(
        self,
        sources: Sequence[PackageSourceWrite],
        builds: Sequence[PackageBuildWrite],
        observations: Sequence[ObservationWrite],
        upstream: Sequence[UpstreamEvidenceWrite],
    ) -> None:
        if sources or builds or upstream:
            raise StorageError("requires evaluation only accepts package observations")
        if any(w.domain != "requires" for w in observations):
            raise StorageError("publication only accepts requires evidence")


@dataclass(frozen=True, slots=True)
class UpstreamRequirementsPoll:
    """One upstream-requirements batch sharing cached release metadata at one revision."""

    revision: int
    stream_ids: frozenset[str]

    def check_scope(
        self,
        sources: Sequence[PackageSourceWrite],
        builds: Sequence[PackageBuildWrite],
        observations: Sequence[ObservationWrite],
        upstream: Sequence[UpstreamEvidenceWrite],
    ) -> None:
        if sources or builds or any(w.stream_id not in self.stream_ids for w in observations):
            raise StorageError("upstream requirements poll outside selected inventories")
        if any(w.domain != "upstream_requirements" for w in chain(observations, upstream)):
            raise StorageError("publication only accepts upstream_requirements evidence")


MONITOR_DOMAINS = frozenset(
    {
        "yanked",
        "license",
        "security",
        "eol",
        "github",
        "toolchain",
        "ecosystem_requires",
    }
)


@dataclass(frozen=True, slots=True)
class MonitorPoll:
    """A read-only inventory consumer cannot publish builds or change SPEC inputs."""

    stream_id: str
    revision: int

    def check_scope(
        self,
        sources: Sequence[PackageSourceWrite],
        builds: Sequence[PackageBuildWrite],
        observations: Sequence[ObservationWrite],
        upstream: Sequence[UpstreamEvidenceWrite],
    ) -> None:
        if sources or builds or any(w.domain != "monitor_http" for w in upstream):
            raise StorageError("monitor poll outside release evidence")
        if any(w.domain not in MONITOR_DOMAINS for w in observations):
            raise StorageError("monitor poll outside release checks")


type _Publication = (
    SpecInventory | ObsPoll | VersionPoll | RequiresEval | UpstreamRequirementsPoll | MonitorPoll
)


@dataclass(frozen=True, slots=True)
class ProjectionCommitResult:
    """Summary of completed projections, invalidated downstream checks, and dropped stale tasks."""

    package_ids: Mapping[tuple[str, str], int]
    inline_projected_count: int
    queued_dirty_count: int
    invalidated_downstream_count: int = 0
    dropped_stale_count: int = 0


def _decode_fact_object(raw_json: str | None, pkg_id: int, domain: str) -> dict[str, Any]:
    if raw_json is None:
        return {}
    try:
        parsed = json.loads(
            raw_json,
            parse_float=parse_finite_json_float,
            parse_constant=reject_nonfinite_json,
        )
    except json.JSONDecodeError as err:
        raise StorageError(
            f"corrupt observations.fact_json for pkg_id={pkg_id}, domain={domain!r}: {err}"
        ) from err
    if not isinstance(parsed, dict):
        raise StorageError(
            f"corrupt observations.fact_json for pkg_id={pkg_id}, domain={domain!r}: expected dict"
        )
    return cast(dict[str, Any], parsed)


def _fts_tokens(obs: sqlite3.Row | None, key: str) -> str:
    if obs is None:
        return ""
    value = _decode_fact_object(obs["fact_json"], obs["pkg_id"], obs["domain"]).get(key)
    if not isinstance(value, list):
        return ""
    items = cast(list[object], value)
    return " ".join(item.strip() for item in items if isinstance(item, str) and item.strip())


def _clean_fact_str(value: object) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            return cleaned
    return None


def _dependency_projection(
    pkg: sqlite3.Row,
    obs: sqlite3.Row,
    observations: Mapping[str, sqlite3.Row],
    candidate: tuple[str, str] | None,
) -> str:
    state = str(obs["fact_state"])
    if state in {"untracked", "not_applicable", "unknown"}:
        return state
    # A failed attempt can keep the previous fact without advancing the package commit.
    spec = observations.get("rpm_spec")
    if obs["anchor"] != pkg["spec_commit"] or (
        spec is not None and (spec["changed_input"] or spec["check_state"] == "error")
    ):
        return "unknown"
    if obs["domain"] == "upstream_requirements" and (
        candidate is None or (obs["project"], obs["candidate"]) != candidate or obs["changed_input"]
    ):
        return "unknown"
    return state


class _VersionProjection(NamedTuple):
    state: str
    latest: str | None
    project: str | None
    candidate: tuple[str, str] | None


def _version_projection(pkg: sqlite3.Row, version: sqlite3.Row | None) -> _VersionProjection:
    """Keep the last observed release searchable even if it no longer authorizes an upgrade."""
    if version is None:
        return _VersionProjection("untracked", None, None, None)
    fact = _decode_fact_object(version["fact_json"], pkg["pkg_id"], "upstream_version")
    state = str(version["fact_state"])
    if state in {"current", "changed", "outdated", "ahead"} and any(
        key in fact and fact[key] != pkg[key] for key in ("spec_commit", "packaged_version")
    ):
        state = "unknown"
    latest = _clean_fact_str(fact.get("latest_version"))
    project = _clean_fact_str(fact.get("upstream_id"))
    # Between polls, unrelated projects may advertise the same version.
    candidate = None
    if state == "outdated" and not version["changed_input"] and project and latest:
        candidate = (project, latest)
    return _VersionProjection(state, latest, project, candidate)


def _project_state(
    pkg: sqlite3.Row,
    obs: sqlite3.Row,
    checks: Mapping[str, sqlite3.Row],
    version: _VersionProjection,
) -> str:
    domain = obs["domain"]
    if domain in {"requires", "upstream_requirements"}:
        return _dependency_projection(pkg, obs, checks, version.candidate)
    if domain == "upstream_version":
        return version.state
    if domain in MONITOR_DOMAINS and obs["anchor"] is not None:
        if obs["anchor"] != pkg["spec_commit"] or obs["rpm_version"] != pkg["packaged_version"]:
            return "unknown"
        if obs["candidate"] and version.candidate != (obs["project"], obs["candidate"]):
            return "unknown"
    return str(obs["fact_state"])


def _build_projection_row(
    pkg_row: sqlite3.Row,
    pkg_obs: Mapping[str, sqlite3.Row],
    pkg_builds: Mapping[str, str],
    rev_count: int,
    ts: int,
    *,
    need_fts: bool,
) -> tuple[tuple[Any, ...], tuple[Any, ...] | None]:
    pkg_id = int(pkg_row["pkg_id"])
    name = str(pkg_row["name"])
    buildsystem = str(pkg_row["buildsystem"]) if pkg_row["buildsystem"] is not None else "unknown"

    col_states = dict.fromkeys(PROJECTION_DOMAIN_COLUMNS.values(), "untracked")
    has_active_obs = 0
    has_check_error = 0
    stale_candidates: list[int] = []
    domain_summaries: dict[str, dict[str, Any]] = {}

    version = _version_projection(pkg_row, pkg_obs.get("upstream_version"))
    for domain, obs in pkg_obs.items():
        fact_state = _project_state(pkg_row, obs, pkg_obs, version)
        check_state = str(obs["check_state"])
        stale_at = None if obs["stale_at"] is None else int(obs["stale_at"])

        if domain in PROJECTION_DOMAIN_COLUMNS:
            col_states[PROJECTION_DOMAIN_COLUMNS[domain]] = fact_state
        if check_state in ("ok", "degraded"):
            has_active_obs = 1
        if check_state in ("error", "degraded"):
            has_check_error = 1
        if stale_at is not None:
            stale_candidates.append(stale_at)

        domain_summaries[domain] = {
            "fact_state": fact_state,
            "check_state": check_state,
            "stale_at": stale_at,
        }

    summary_json = json.dumps(
        {
            "packaged_version": pkg_row["packaged_version"],
            "packaged_release": pkg_row["packaged_release"],
            "upstream_version": version.latest,
            "has_bundled_vendor": bool(pkg_row["has_bundled_vendor"]),
            "spec_commit": pkg_row["spec_commit"],
            "targets": dict(pkg_builds),
            "domains": domain_summaries,
        },
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )
    proj_tuple = (
        pkg_id,
        str(pkg_row["stream_id"]),
        name,
        name.casefold(),
        buildsystem,
        *col_states.values(),
        rev_count,
        has_active_obs,
        has_check_error,
        min(stale_candidates, default=None),
        ts,
        summary_json,
    )
    if not need_fts:
        return proj_tuple, None
    return proj_tuple, (
        pkg_id,
        name,
        _fts_tokens(pkg_obs.get("rpm_spec"), "subpackages"),
        version.project or "",
        _fts_tokens(pkg_obs.get("security"), "advisory_ids"),
    )


def _materialize_chunk(
    conn: sqlite3.Connection,
    chunk_ids: Sequence[int],
    ts: int,
    *,
    dirty_fts_pkgs: set[int] | frozenset[int],
    rev_dep_dirty_pkgs: set[int] | frozenset[int],
    rev_count_computed_pkgs: set[int],
) -> int:
    placeholders = ",".join("?" for _ in chunk_ids)
    params = tuple(chunk_ids)

    pkg_rows = conn.execute(
        f"""
        SELECT p.pkg_id, p.stream_id, p.name, p.has_bundled_vendor, p.buildsystem,
               p.spec_commit, p.packaged_version, p.packaged_release, v.reverse_dep_count
        FROM packages p LEFT JOIN package_projection v USING (pkg_id)
        WHERE p.pkg_id IN ({placeholders})
        """,
        params,
    ).fetchall()
    if not pkg_rows:
        return 0

    # A missing projection has neither a reusable degree nor a reliable search index.
    missing = {int(r["pkg_id"]) for r in pkg_rows if r["reverse_dep_count"] is None}
    rebuild_fts = missing | dirty_fts_pkgs.intersection(chunk_ids)
    recount = missing | rev_dep_dirty_pkgs.intersection(chunk_ids)
    rev_counts = query_reverse_dep_counts(conn, sorted(recount)) if recount else {}
    rev_count_computed_pkgs.update(recount)

    # Read only dependency anchors, not the (possibly long) issue lists.
    payloads = tuple(FTS_BEARING_DOMAINS) if rebuild_fts else ("upstream_version",)
    obs_by_pkg: dict[int, dict[str, sqlite3.Row]] = defaultdict(dict)
    for row in conn.execute(
        f"SELECT pkg_id, domain, fact_state, check_state, stale_at, "
        "CASE WHEN domain NOT IN ('rpm_spec', 'obs_build', 'upstream_version') "
        "THEN json_extract(fact_json, '$.spec_commit') END anchor, "
        "CASE WHEN domain = 'upstream_requirements' "
        "THEN json_extract(fact_json, '$.upgrade.version') "
        "WHEN domain IN ('license', 'toolchain', 'ecosystem_requires') "
        "THEN json_extract(fact_json, '$.candidate') END candidate, "
        "CASE WHEN domain = 'upstream_requirements' "
        "THEN json_extract(fact_json, '$.ecosystem') || ':' || "
        "json_extract(fact_json, '$.upstream_name') "
        "WHEN domain IN ('license','toolchain','ecosystem_requires') THEN "
        "json_extract(fact_json,'$.ecosystem') || ':' || json_extract(fact_json,'$.project') "
        "END project, "
        "CASE WHEN domain NOT IN ('rpm_spec','obs_build','upstream_version','requires',"
        "'upstream_requirements') THEN json_extract(fact_json,'$.packaged_version') "
        "END rpm_version, "
        "attempt_fingerprint != input_fingerprint AS changed_input, "
        f"CASE WHEN domain IN ({','.join('?' * len(payloads))}) THEN fact_json END AS fact_json "
        f"FROM observations WHERE pkg_id IN ({placeholders}) ORDER BY pkg_id, domain",
        (*payloads, *params),
    ):
        obs_by_pkg[int(row["pkg_id"])][str(row["domain"])] = row

    builds_by_pkg = read_package_builds(conn, chunk_ids)
    proj_rows: list[tuple[Any, ...]] = []
    fts_rows: list[tuple[Any, ...]] = []
    for pkg_row in pkg_rows:
        pid = int(pkg_row["pkg_id"])
        p_tuple, f_tuple = _build_projection_row(
            pkg_row,
            obs_by_pkg.get(pid, {}),
            builds_by_pkg.get(pid, {}),
            rev_counts.get(pid, 0) if pid in recount else pkg_row["reverse_dep_count"],
            ts,
            need_fts=pid in rebuild_fts,
        )
        proj_rows.append(p_tuple)
        if f_tuple is not None:
            fts_rows.append(f_tuple)

    conn.executemany(_UPSERT_PROJECTION_SQL, proj_rows)
    if fts_rows:
        conn.executemany(
            "INSERT OR REPLACE INTO package_fts ("
            "rowid, name, subpackages, upstream_id, advisory_ids) VALUES (?, ?, ?, ?, ?)",
            fts_rows,
        )
    return len(proj_rows)


def _renew_projection_clocks(
    conn: sqlite3.Connection,
    pkg_ids: set[int],
    observations: Sequence[ObservationWrite],
    ts: int,
) -> set[int]:
    """A healthy single-domain heartbeat changes time, not facts, targets or search terms."""
    domain = observations[0].domain
    if domain not in PROJECTION_DOMAIN_COLUMNS or any(
        o.kind != "revalidated" or o.domain != domain for o in observations
    ):
        return set()

    # Take both clocks from the actual writes, including different TTLs within the batch.
    path = f"$.domains.{domain}"
    renewed: set[int] = set()
    for group in batched(pkg_ids, SQL_CHUNK_SIZE, strict=False):
        rows = conn.execute(
            f"""
            UPDATE package_projection
            SET updated_at = ?, (min_stale_at, summary_json) = (
                SELECT min(stale_at),
                       json_set(summary_json, ?, max(stale_at) FILTER (WHERE domain = ?))
                FROM observation_checks WHERE pkg_id = package_projection.pkg_id
            )
            WHERE pkg_id IN ({",".join("?" * len(group))})
              AND json_extract(summary_json, ?) = 'ok'
            RETURNING pkg_id
            """,
            (ts, path + ".stale_at", domain, *group, path + ".check_state"),
        )
        renewed.update(row[0] for row in rows)
    return renewed


def materialize_packages(
    conn: sqlite3.Connection,
    pkg_ids: set[int],
    ts: int,
    *,
    renewals: Sequence[ObservationWrite] = (),
    dirty_fts_pkgs: set[int] | frozenset[int] = frozenset(),
    rev_dep_dirty_pkgs: set[int] | frozenset[int] = frozenset(),
) -> tuple[int, set[int]]:
    """Materialize package_projection rows and return (count, exact_rev_dep_computed_ids)."""
    # Missing projections take the normal rebuild path, including FTS and reverse counts.
    renewed: set[int] = _renew_projection_clocks(conn, pkg_ids, renewals, ts) if renewals else set()
    ordered = sorted(pkg_ids - renewed)
    total = len(renewed)
    rev_count_computed: set[int] = set()
    for chunk in batched(ordered, SQL_CHUNK_SIZE, strict=False):
        total += _materialize_chunk(
            conn,
            chunk,
            ts,
            dirty_fts_pkgs=dirty_fts_pkgs,
            rev_dep_dirty_pkgs=rev_dep_dirty_pkgs,
            rev_count_computed_pkgs=rev_count_computed,
        )
    return total, rev_count_computed


def _collect_obs_preconditions(
    builds: Sequence[PackageBuildWrite], observations: Sequence[ObservationWrite]
) -> _ObsGates:
    """Builds and their OBS fact must pass or fail one shared package check."""
    gates: _ObsGates = {}
    for write in chain(builds, (o for o in observations if o.domain == "obs_build")):
        key = (write.stream_id, write.name)
        in_flight, commit = gates.get(key, (False, None))
        expected = write.expected_spec_commit
        if commit is not None and expected is not None and commit != expected:
            raise StorageError(f"conflicting OBS expected_spec_commit values for {key!r}")
        gates[key] = (in_flight or write.in_flight, commit or expected)
    return gates


def _probe_all_stale_drop_count(
    conn: sqlite3.Connection, observations: Sequence[ObservationWrite], obs_gates: _ObsGates
) -> int | None:
    # A wholly stale batch needs no writer lock. Never reuse this read for publication.
    others = (
        ((o.stream_id, o.name), (o.in_flight, o.expected_spec_commit))
        for o in observations
        if o.domain != "obs_build"
    )
    dropped = 0
    for key, (in_flight, expected) in chain(obs_gates.items(), others):
        if not in_flight:
            return None
        row = conn.execute(
            "SELECT spec_commit FROM packages WHERE stream_id = ? AND name = ?", key
        ).fetchone()
        if row is not None and (expected is None or row[0] == expected):
            return None
        dropped += 1
    return dropped


def _resolve_batch_targets(
    conn: sqlite3.Connection,
    observations: Sequence[ObservationWrite],
    obs_gates: _ObsGates,
    known: KnownPackageMap,
) -> tuple[dict[PackageKey, int], list[tuple[int, ObservationWrite]], int]:
    other_keys = ((o.stream_id, o.name) for o in observations if o.domain != "obs_build")
    load_package_anchors(conn, chain(obs_gates, other_keys), known)
    obs_ids: dict[PackageKey, int] = {}
    for key, gate in obs_gates.items():
        if (pkg_id := resolve_target_precondition(known, key, *gate)) is not None:
            obs_ids[key] = pkg_id

    dropped = len(obs_gates) - len(obs_ids)
    live: list[tuple[int, ObservationWrite]] = []
    for obs in observations:
        key = (obs.stream_id, obs.name)
        if obs.domain == "obs_build":
            target = obs_ids.get(key)
        else:
            target = resolve_target_precondition(
                known, key, obs.in_flight, obs.expected_spec_commit
            )
            if target is None:
                dropped += 1
        if target is not None:
            live.append((target, obs))
    return obs_ids, live, dropped


def _propagate_dependency_invalidation(
    conn: sqlite3.Connection,
    changed_provides: set[CapabilityEdge],
    self_requires_dirty_pkgs: set[int],
    fanout_limit: int,
    ts: int,
) -> tuple[int, int]:
    """Schedule consumer 'requires' checks inline or queue dirty_capabilities."""
    if not changed_provides and not self_requires_dirty_pkgs:
        return 0, 0
    # Unassessed packages are already returned by query_due_dependency_checks via LEFT JOIN,
    # and already-due observations cannot be pulled any earlier than ts.
    has_future_requires = conn.execute(
        "SELECT 1 FROM observation_checks WHERE domain = 'requires' AND next_due_at > ? LIMIT 1",
        (ts,),
    ).fetchone()
    if has_future_requires is None:
        return 0, 0
    if not changed_provides:
        return invalidate_downstream_requires(conn, self_requires_dirty_pkgs, ts), 0

    downstream = probe_downstream_dependents(conn, changed_provides, fanout_limit)
    if len(downstream) <= fanout_limit:
        combined = downstream | self_requires_dirty_pkgs
        if not combined:
            return 0, 0
        return invalidate_downstream_requires(conn, combined, ts), 0

    self_count = (
        invalidate_downstream_requires(conn, self_requires_dirty_pkgs, ts)
        if self_requires_dirty_pkgs
        else 0
    )
    return self_count, enqueue_dirty_capabilities(conn, changed_provides, ts)


def _read_prior_cascade_states(
    conn: sqlite3.Connection,
    live_obs: Sequence[tuple[int, ObservationWrite]],
    paired_pkgs: AbstractSet[int],
) -> dict[int, tuple[str, str]]:
    probe_ids = sorted(
        {
            pid
            for pid, obs in live_obs
            if obs.domain == "rpm_spec"
            and (obs.kind == "revalidated" or (obs.kind == "fresh" and pid in paired_pkgs))
        }
    )
    # Healthy renewals cannot change dependency inputs. Paired facts also need the old value.
    prior: dict[int, tuple[str, str]] = {}
    for chunk in batched(probe_ids, SQL_CHUNK_SIZE, strict=False):
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"SELECT pkg_id, check_state, fact_state FROM observation_checks "
            f"WHERE domain = 'rpm_spec' AND pkg_id IN ({placeholders}) "
            "AND (? OR check_state != 'ok')",
            (*chunk, bool(paired_pkgs)),
        )
        for pid, check, fact in rows:
            prior[pid] = check, fact
    return prior


def _needs_full_package_cascade(
    pkg_id: int,
    obs: ObservationWrite,
    *,
    paired_spec_pkgs: AbstractSet[int],
    prior_states: Mapping[int, tuple[str, str]],
) -> bool:
    if obs.domain != "rpm_spec":
        return False
    prior = prior_states.get(pkg_id)
    if obs.kind == "revalidated":
        return prior is not None and prior[0] != "ok"
    if obs.kind != "fresh":
        return True
    if prior is None or prior[0] != obs.fresh_check_state:
        return True
    return pkg_id not in paired_spec_pkgs or prior[1] != obs.fact_state


def _apply_live_writes(
    conn: sqlite3.Connection,
    *,
    sources: Sequence[PackageSourceWrite],
    builds: Sequence[PackageBuildWrite],
    observations: Sequence[ObservationWrite],
    upstream_evidence: Sequence[UpstreamEvidenceWrite],
    publication: _Publication | None,
    obs_gates: _ObsGates,
    ts: int,
) -> tuple[dict[tuple[str, str], int], set[int], set[int], SourceMutationEffects, int]:
    known_packages: KnownPackageMap = {}
    source_ids: dict[tuple[str, str], int] = {}
    dirty_projection_pkgs: set[int] = set()
    dirty_fts_pkgs: set[int] = set()
    paired_spec_pkgs: set[int] = set()
    effects = SourceMutationEffects(set(), set(), set(), set(), set())

    for ev_write in upstream_evidence:
        apply_upstream_write(conn, ev_write, ts)
    if isinstance(publication, SpecInventory):
        prune_removed_packages(conn, publication.stream_id, publication.names, effects)

    for src_write in sources:
        pkg_id = apply_package_source_write(conn, src_write, effects, known_packages)
        source_ids[(src_write.stream_id, src_write.name)] = pkg_id
        dirty_projection_pkgs.add(pkg_id)
        if src_write.capabilities is not None:
            paired_spec_pkgs.add(pkg_id)

    obs_pkg_ids, live_obs, dropped = _resolve_batch_targets(
        conn, observations, obs_gates, known_packages
    )
    active_builds = {
        pid: b for b in builds if (pid := obs_pkg_ids.get((b.stream_id, b.name))) is not None
    }
    snapshots = read_package_builds(conn, active_builds)
    for pid, build in active_builds.items():
        # Static requires observes SPEC declarations, not OBS availability.
        if write_package_build_rows(conn, pid, build, snapshots.get(pid, {})):
            dirty_projection_pkgs.add(pid)

    prior_cascade = _read_prior_cascade_states(conn, live_obs, paired_spec_pkgs)
    for obs_pkg_id, obs_write in live_obs:
        if _needs_full_package_cascade(
            obs_pkg_id,
            obs_write,
            paired_spec_pkgs=paired_spec_pkgs,
            prior_states=prior_cascade,
        ):
            effects.changed_providers.add(obs_pkg_id)
        if apply_observation_write(conn, obs_pkg_id, obs_write, ts):
            dirty_fts_pkgs.add(obs_pkg_id)
        dirty_projection_pkgs.add(obs_pkg_id)

    if effects.changed_providers:
        collect_package_capabilities(
            conn, sorted(effects.changed_providers), effects.changed_provides
        )
    return source_ids, dirty_projection_pkgs, dirty_fts_pkgs, effects, dropped


def _check_batch(
    publication: _Publication | None,
    sources: Sequence[PackageSourceWrite],
    builds: Sequence[PackageBuildWrite],
    observations: Sequence[ObservationWrite],
    upstream: Sequence[UpstreamEvidenceWrite],
) -> None:
    require_unique(((w.stream_id, w.name) for w in sources), "source")
    require_unique(((w.stream_id, w.name) for w in builds), "build")
    require_unique(((w.stream_id, w.name, w.domain) for w in observations), "observation")
    check_upstream_keys(upstream)
    if publication is None:
        return
    if not isinstance(publication, (VersionPoll, UpstreamRequirementsPoll)) and any(
        w.stream_id != publication.stream_id for w in chain(sources, builds, observations)
    ):
        raise StorageError("cross-stream publication")
    publication.check_scope(sources, builds, observations, upstream)


def read_synced_head(
    conn: sqlite3.Connection, catalog: ResolvedCatalog, stream_id: str
) -> str | None:
    """Check membership and generation in the caller's snapshot, including an unset HEAD."""
    # Retiring a stream leaves its historical row and fingerprint intact.
    stream = catalog.streams.get(stream_id)
    if stream is None:
        raise StalePublicationError(f"stream {stream_id!r} is not active")
    row = conn.execute(
        "SELECT git_head_commit FROM streams JOIN meta_state ON meta_state.id = 1 "
        "WHERE stream_id = ? AND stream_fingerprint = ? AND catalog_digest = ?",
        (stream_id, stream.fingerprint, catalog.catalog_digest),
    ).fetchone()
    if row is None:
        raise StalePublicationError(
            f"stream {stream_id!r} is not synced with this catalog; call sync_catalog_streams first"
        )
    return row[0]


def read_published_head(
    conn: sqlite3.Connection, catalog: ResolvedCatalog, stream_id: str
) -> str | None:
    """Return only a SPEC inventory published under the currently synced rules."""
    stream = catalog.streams.get(stream_id)
    if stream is None:
        return None
    row = conn.execute(
        """SELECT git_head_commit FROM streams JOIN meta_state ON meta_state.id = 1
           WHERE stream_id = ? AND stream_fingerprint = ? AND catalog_digest = ?
             AND spec_catalog_digest = catalog_digest""",
        (stream_id, stream.fingerprint, catalog.catalog_digest),
    ).fetchone()
    return row[0] if row else None


def _begin_publication(conn: sqlite3.Connection, publication: _Publication, ts: int) -> None:
    if isinstance(publication, (VersionPoll, RequiresEval, UpstreamRequirementsPoll, MonitorPoll)):
        if read_meta_state(conn).revision != publication.revision:
            raise StalePublicationError("database changed during collection; rerun the pass")
        return
    head = read_synced_head(conn, publication.catalog, publication.stream_id)
    if isinstance(publication, SpecInventory):
        if head != publication.previous_head:
            raise StalePublicationError(f"Git HEAD changed for stream {publication.stream_id!r}")
        # HEAD anchors the next incremental pass even when every evaluation failed.
        digest = publication.catalog.catalog_digest if publication.usable else None
        conn.execute(
            "UPDATE streams SET git_head_commit = ?, spec_catalog_digest = ?, updated_at = ? "
            "WHERE stream_id = ? AND (git_head_commit IS NOT ? OR spec_catalog_digest IS NOT ?)",
            (publication.head, digest, ts, publication.stream_id, publication.head, digest),
        )


def commit_package_batch(
    conn: sqlite3.Connection,
    *,
    sources: Sequence[PackageSourceWrite] = (),
    builds: Sequence[PackageBuildWrite] = (),
    observations: Sequence[ObservationWrite] = (),
    upstream_evidence: Sequence[UpstreamEvidenceWrite] = (),
    publication: _Publication | None = None,
    fanout_limit: int = FANOUT_INLINE_LIMIT,
    now: int | None = None,
) -> ProjectionCommitResult:
    """Publish one collector snapshot or apply local writes without inventory authority."""
    if fanout_limit < 0:
        raise StorageError("fanout_limit must be non-negative")
    _check_batch(publication, sources, builds, observations, upstream_evidence)
    has_non_obs = bool(
        sources
        or upstream_evidence
        or isinstance(
            publication,
            (SpecInventory, VersionPoll, RequiresEval, UpstreamRequirementsPoll, MonitorPoll),
        )
    )
    if not (has_non_obs or builds or observations):
        return ProjectionCommitResult(MappingProxyType({}), 0, 0, 0, 0)

    obs_gates = _collect_obs_preconditions(builds, observations)
    if not has_non_obs:
        stale_dropped = _probe_all_stale_drop_count(conn, observations, obs_gates)
        if stale_dropped is not None:
            return ProjectionCommitResult(MappingProxyType({}), 0, 0, 0, stale_dropped)

    ts = now_sec(now)
    with write_tx(conn, now=ts):
        if publication is not None:
            _begin_publication(conn, publication, ts)
        source_ids, dirty_proj, dirty_fts, effects, dropped = _apply_live_writes(
            conn,
            sources=sources,
            builds=builds,
            observations=observations,
            upstream_evidence=upstream_evidence,
            publication=publication,
            obs_gates=obs_gates,
            ts=ts,
        )
        inline_count, rev_computed = materialize_packages(
            conn,
            dirty_proj,
            ts,
            renewals=() if sources or builds else observations,
            dirty_fts_pkgs=dirty_fts,
            rev_dep_dirty_pkgs=effects.rev_dep_dirty_pkgs,
        )

        invalidated_downstream, queued_dirty = _propagate_dependency_invalidation(
            conn,
            effects.changed_provides,
            effects.self_requires_dirty_pkgs,
            fanout_limit,
            ts,
        )
        refresh_upstream_reverse_dep_counts(conn, effects.changed_requires_topo, rev_computed)
        reconcile_meta_watermarks(conn)

    return ProjectionCommitResult(
        package_ids=MappingProxyType(source_ids),
        inline_projected_count=inline_count,
        queued_dirty_count=queued_dirty,
        invalidated_downstream_count=invalidated_downstream,
        dropped_stale_count=dropped,
    )
