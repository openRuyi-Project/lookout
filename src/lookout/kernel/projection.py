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
from types import MappingProxyType
from typing import Any, Final, cast

from lookout.kernel.db import (
    SQL_CHUNK_SIZE,
    StorageError,
    now_sec,
    parse_finite_json_float,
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
    KnownPackageMap,
    ObservationWrite,
    UpstreamEvidenceWrite,
    apply_observation_write,
    apply_upstream_write,
    resolve_target_precondition,
)
from lookout.kernel.inventory import (
    PackageBuildWrite,
    PackageSourceWrite,
    SourceMutationEffects,
    apply_package_source_write,
    prune_removed_packages,
    write_package_build_rows,
)

_CASCADE_DOMAINS: Final[frozenset[str]] = frozenset({"rpm_spec", "obs_build"})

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
    }
)

_UPSERT_PROJECTION_SQL: Final[str] = """
INSERT INTO package_projection (
    pkg_id, stream_id, name, name_sort, buildsystem, source_state, build_state,
    version_state, security_state, eol_state, license_state, yanked_state, requires_state,
    reverse_dep_count, has_active_observation, has_check_error, min_stale_at,
    updated_at, summary_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(pkg_id) DO UPDATE SET
    stream_id = excluded.stream_id, name = excluded.name, name_sort = excluded.name_sort,
    buildsystem = excluded.buildsystem, source_state = excluded.source_state,
    build_state = excluded.build_state, version_state = excluded.version_state,
    security_state = excluded.security_state, eol_state = excluded.eol_state,
    license_state = excluded.license_state, yanked_state = excluded.yanked_state,
    requires_state = excluded.requires_state, reverse_dep_count = excluded.reverse_dep_count,
    has_active_observation = excluded.has_active_observation,
    has_check_error = excluded.has_check_error, min_stale_at = excluded.min_stale_at,
    updated_at = excluded.updated_at, summary_json = excluded.summary_json
"""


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


def _join_string_tokens(value: object) -> str:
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


def _extract_summary_and_fts_fields(
    pkg_id: int,
    domain: str,
    raw_json: str | None,
    *,
    need_fts: bool,
    fields: dict[str, str | None],
) -> None:
    if domain == "upstream_version":
        fact = _decode_fact_object(raw_json, pkg_id, domain)
        fields["upstream_version"] = _clean_fact_str(fact.get("latest_version"))
        if need_fts:
            fields["upstream_id"] = _clean_fact_str(fact.get("upstream_id")) or ""
    elif need_fts and domain == "rpm_spec":
        fact = _decode_fact_object(raw_json, pkg_id, domain)
        fields["subpackages"] = _join_string_tokens(fact.get("subpackages"))
    elif need_fts and domain == "security":
        fact = _decode_fact_object(raw_json, pkg_id, domain)
        fields["advisory_ids"] = _join_string_tokens(fact.get("advisory_ids"))


def _build_projection_row(
    pkg_row: sqlite3.Row,
    pkg_obs: Sequence[sqlite3.Row],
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
    extracted: dict[str, str | None] = {
        "subpackages": "",
        "upstream_id": "",
        "advisory_ids": "",
        "upstream_version": None,
    }
    domain_summaries: dict[str, dict[str, Any]] = {}

    for obs in pkg_obs:
        domain = str(obs["domain"])
        fact_state = str(obs["fact_state"])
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

        _extract_summary_and_fts_fields(
            pkg_id, domain, obs["fact_json"], need_fts=need_fts, fields=extracted
        )
        domain_summaries[domain] = {
            "fact_state": fact_state,
            "check_state": check_state,
            "stale_at": stale_at,
        }

    summary_json = json.dumps(
        {
            "packaged_version": pkg_row["packaged_version"],
            "packaged_release": pkg_row["packaged_release"],
            "upstream_version": extracted["upstream_version"],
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
        col_states["source_state"],
        col_states["build_state"],
        col_states["version_state"],
        col_states["security_state"],
        col_states["eol_state"],
        col_states["license_state"],
        col_states["yanked_state"],
        col_states["requires_state"],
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
        extracted["subpackages"] or "",
        extracted["upstream_id"] or "",
        extracted["advisory_ids"] or "",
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
        f"SELECT pkg_id, stream_id, name, has_bundled_vendor, buildsystem, "
        f"spec_commit, packaged_version, packaged_release "
        f"FROM packages WHERE pkg_id IN ({placeholders})",
        params,
    ).fetchall()
    if not pkg_rows:
        return 0

    existing_rev_counts = {
        int(row[0]): int(row[1])
        for row in conn.execute(
            f"SELECT pkg_id, reverse_dep_count FROM package_projection "
            f"WHERE pkg_id IN ({placeholders})",
            params,
        )
    }
    rev_counts = dict(existing_rev_counts)
    need_rev_query = [
        int(r["pkg_id"])
        for r in pkg_rows
        if int(r["pkg_id"]) in rev_dep_dirty_pkgs or int(r["pkg_id"]) not in rev_counts
    ]
    if need_rev_query:
        fresh = query_reverse_dep_counts(conn, need_rev_query)
        rev_counts.update((pid, fresh.get(pid, 0)) for pid in need_rev_query)
        rev_count_computed_pkgs.update(need_rev_query)

    obs_by_pkg: dict[int, list[sqlite3.Row]] = defaultdict(list)
    for row in conn.execute(
        f"SELECT pkg_id, domain, fact_state, check_state, stale_at, fact_json "
        f"FROM observations WHERE pkg_id IN ({placeholders}) ORDER BY pkg_id, domain",
        params,
    ):
        obs_by_pkg[int(row["pkg_id"])].append(row)

    builds_by_pkg: dict[int, dict[str, str]] = defaultdict(dict)
    for row in conn.execute(
        f"SELECT pkg_id, target_id, build_state "
        f"FROM package_builds WHERE pkg_id IN ({placeholders}) ORDER BY pkg_id, target_id",
        params,
    ):
        builds_by_pkg[int(row["pkg_id"])][str(row["target_id"])] = str(row["build_state"])

    proj_rows: list[tuple[Any, ...]] = []
    fts_rows: list[tuple[Any, ...]] = []
    for pkg_row in pkg_rows:
        pid = int(pkg_row["pkg_id"])
        need_fts = pid in dirty_fts_pkgs or pid not in existing_rev_counts
        p_tuple, f_tuple = _build_projection_row(
            pkg_row,
            obs_by_pkg.get(pid, ()),
            builds_by_pkg.get(pid, {}),
            rev_counts.get(pid, 0),
            ts,
            need_fts=need_fts,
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


def materialize_packages(
    conn: sqlite3.Connection,
    pkg_ids: set[int] | Sequence[int],
    ts: int,
    *,
    dirty_fts_pkgs: set[int] | frozenset[int] = frozenset(),
    rev_dep_dirty_pkgs: set[int] | frozenset[int] = frozenset(),
) -> tuple[int, set[int]]:
    """Materialize package_projection rows and return (count, exact_rev_dep_computed_ids)."""
    ordered = sorted(pkg_ids)
    total = 0
    rev_count_computed: set[int] = set()
    for start in range(0, len(ordered), SQL_CHUNK_SIZE):
        total += _materialize_chunk(
            conn,
            ordered[start : start + SQL_CHUNK_SIZE],
            ts,
            dirty_fts_pkgs=dirty_fts_pkgs,
            rev_dep_dirty_pkgs=rev_dep_dirty_pkgs,
            rev_count_computed_pkgs=rev_count_computed,
        )
    return total, rev_count_computed


def _check_unique_batch_build_targets(builds: Sequence[PackageBuildWrite]) -> None:
    seen_targets: dict[tuple[str, str], set[str]] = defaultdict(set)
    full_snapshots: set[tuple[str, str]] = set()
    for b_write in builds:
        key = (b_write.stream_id, b_write.name)
        prior = seen_targets[key]
        if key in full_snapshots or (b_write.replace_all_targets and prior):
            raise StorageError(f"conflicting PackageBuildWrite snapshot scope for {key!r}")
        if not prior.isdisjoint(b_write.target_builds):
            raise StorageError(f"duplicate target_id in PackageBuildWrite batch for {key!r}")
        prior.update(b_write.target_builds)
        if b_write.replace_all_targets:
            full_snapshots.add(key)


def _collect_obs_preconditions(
    builds: Sequence[PackageBuildWrite],
    observations: Sequence[ObservationWrite],
) -> dict[tuple[str, str], tuple[bool, str | None]]:
    """Compute one unified validity condition per package for OBS builds + obs_build facts."""
    _check_unique_batch_build_targets(builds)
    in_flight_by_key: dict[tuple[str, str], bool] = {}
    commits_by_key: dict[tuple[str, str], set[str]] = defaultdict(set)

    for b_write in builds:
        key = (b_write.stream_id, b_write.name)
        in_flight_by_key[key] = in_flight_by_key.get(key, False) or b_write.in_flight
        if b_write.expected_spec_commit is not None:
            commits_by_key[key].add(b_write.expected_spec_commit)

    for obs_write in observations:
        if obs_write.domain == "obs_build":
            key = (obs_write.stream_id, obs_write.name)
            in_flight_by_key[key] = in_flight_by_key.get(key, False) or obs_write.in_flight
            if obs_write.expected_spec_commit is not None:
                commits_by_key[key].add(obs_write.expected_spec_commit)

    gates: dict[tuple[str, str], tuple[bool, str | None]] = {}
    for key, is_flight in in_flight_by_key.items():
        commits = commits_by_key[key]
        if len(commits) > 1:
            raise StorageError(f"conflicting OBS expected_spec_commit values for {key!r}")
        commit = next(iter(commits), None)
        gates[key] = (is_flight or (commit is not None), commit)
    return gates


def _probe_all_stale_drop_count(
    conn: sqlite3.Connection,
    observations: Sequence[ObservationWrite],
    obs_gates: Mapping[tuple[str, str], tuple[bool, str | None]],
) -> int | None:
    """Return dropped count when every target is stale; stop immediately on first live target."""
    if any(not is_flight for is_flight, _ in obs_gates.values()):
        return None
    if any(obs.domain != "obs_build" and not obs.in_flight for obs in observations):
        return None

    preview_known: KnownPackageMap = {}
    dropped = 0
    for (stream_id, name), (in_flight, expected_commit) in obs_gates.items():
        if (
            resolve_target_precondition(
                conn,
                stream_id,
                name,
                in_flight=in_flight,
                expected_spec_commit=expected_commit,
                known_packages=preview_known,
            )
            is not None
        ):
            return None
        dropped += 1

    for obs_write in observations:
        if obs_write.domain == "obs_build":
            continue
        if (
            resolve_target_precondition(
                conn,
                obs_write.stream_id,
                obs_write.name,
                in_flight=obs_write.in_flight,
                expected_spec_commit=obs_write.expected_spec_commit,
                known_packages=preview_known,
            )
            is not None
        ):
            return None
        dropped += 1
    return dropped


def _resolve_batch_targets(
    conn: sqlite3.Connection,
    observations: Sequence[ObservationWrite],
    obs_gates: Mapping[tuple[str, str], tuple[bool, str | None]],
    known_packages: KnownPackageMap,
) -> tuple[dict[tuple[str, str], int], list[tuple[int, ObservationWrite]], int]:
    """Resolve live OBS package targets and non-OBS observation targets uniformly."""
    obs_pkg_ids: dict[tuple[str, str], int] = {}
    dropped = 0
    for (stream_id, name), (in_flight, expected_commit) in obs_gates.items():
        target = resolve_target_precondition(
            conn,
            stream_id,
            name,
            in_flight=in_flight,
            expected_spec_commit=expected_commit,
            known_packages=known_packages,
        )
        if target is None:
            dropped += 1
        else:
            obs_pkg_ids[(stream_id, name)] = target

    live_observations: list[tuple[int, ObservationWrite]] = []
    for obs_write in observations:
        key = (obs_write.stream_id, obs_write.name)
        if obs_write.domain == "obs_build":
            obs_target = obs_pkg_ids.get(key)
            if obs_target is not None:
                live_observations.append((obs_target, obs_write))
            continue
        target = resolve_target_precondition(
            conn,
            obs_write.stream_id,
            obs_write.name,
            in_flight=obs_write.in_flight,
            expected_spec_commit=obs_write.expected_spec_commit,
            known_packages=known_packages,
        )
        if target is None:
            dropped += 1
        else:
            live_observations.append((target, obs_write))
    return obs_pkg_ids, live_observations, dropped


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
        "SELECT 1 FROM observations WHERE domain = 'requires' AND next_due_at > ? LIMIT 1",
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
) -> dict[tuple[int, str], tuple[str, str]]:
    probe_ids = sorted(
        {
            pid
            for pid, obs in live_obs
            if obs.domain in _CASCADE_DOMAINS
            and (obs.kind == "revalidated" or (obs.kind == "fresh" and pid in paired_pkgs))
        }
    )
    if not probe_ids:
        return {}
    prior: dict[tuple[int, str], tuple[str, str]] = {}
    for start in range(0, len(probe_ids), SQL_CHUNK_SIZE):
        chunk = probe_ids[start : start + SQL_CHUNK_SIZE]
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"SELECT pkg_id, domain, check_state, fact_state FROM observations "
            f"WHERE domain IN ('rpm_spec', 'obs_build') AND pkg_id IN ({placeholders})",
            tuple(chunk),
        ).fetchall()
        for row in rows:
            prior[(int(row[0]), str(row[1]))] = (str(row[2]), str(row[3]))
    return prior


def _needs_full_package_cascade(
    pkg_id: int,
    obs: ObservationWrite,
    *,
    paired_spec_pkgs: AbstractSet[int],
    paired_build_pkgs: AbstractSet[int],
    provider_scope: Mapping[int, AbstractSet[str] | None],
    prior_states: Mapping[tuple[int, str], tuple[str, str]],
) -> bool:
    if obs.domain not in _CASCADE_DOMAINS:
        return False
    prior = prior_states.get((pkg_id, obs.domain))
    if obs.kind == "revalidated":
        return prior is not None and prior[0] != "ok"
    if obs.kind != "fresh":
        return True
    if prior is None or prior[0] != obs.fresh_check_state:
        return True
    if obs.domain == "obs_build":
        return pkg_id not in paired_build_pkgs or (
            pkg_id not in provider_scope and prior[1] != obs.fact_state
        )
    return pkg_id not in paired_spec_pkgs or prior[1] != obs.fact_state


def _apply_live_writes(
    conn: sqlite3.Connection,
    *,
    sources: Sequence[PackageSourceWrite],
    builds: Sequence[PackageBuildWrite],
    observations: Sequence[ObservationWrite],
    upstream_evidence: Sequence[UpstreamEvidenceWrite],
    prune_stream_packages: Mapping[str, frozenset[str]] | None,
    obs_gates: Mapping[tuple[str, str], tuple[bool, str | None]],
    ts: int,
) -> tuple[dict[tuple[str, str], int], set[int], set[int], SourceMutationEffects, int]:
    known_packages: KnownPackageMap = {}
    source_ids: dict[tuple[str, str], int] = {}
    dirty_projection_pkgs: set[int] = set()
    dirty_fts_pkgs: set[int] = set()
    paired_spec_pkgs: set[int] = set()
    paired_build_pkgs: set[int] = set()
    effects = SourceMutationEffects(set(), set(), set(), set(), {})

    for ev_write in upstream_evidence:
        apply_upstream_write(conn, ev_write, ts)
    if prune_stream_packages:
        prune_removed_packages(conn, prune_stream_packages, effects, known_packages)

    for src_write in sources:
        pkg_id = apply_package_source_write(conn, src_write, effects, known_packages)
        source_ids[(src_write.stream_id, src_write.name)] = pkg_id
        dirty_projection_pkgs.add(pkg_id)
        if src_write.capabilities is not None:
            paired_spec_pkgs.add(pkg_id)

    obs_pkg_ids, live_obs, dropped = _resolve_batch_targets(
        conn, observations, obs_gates, known_packages
    )
    for b_write in builds:
        b_pkg_id = obs_pkg_ids.get((b_write.stream_id, b_write.name))
        if b_pkg_id is not None:
            paired_build_pkgs.add(b_pkg_id)
            changed_targets = write_package_build_rows(conn, b_pkg_id, b_write)
            if changed_targets:
                dirty_projection_pkgs.add(b_pkg_id)
                effects.mark_provider_scope(b_pkg_id, changed_targets)

    prior_cascade = _read_prior_cascade_states(conn, live_obs, paired_spec_pkgs | paired_build_pkgs)
    for obs_pkg_id, obs_write in live_obs:
        if _needs_full_package_cascade(
            obs_pkg_id,
            obs_write,
            paired_spec_pkgs=paired_spec_pkgs,
            paired_build_pkgs=paired_build_pkgs,
            provider_scope=effects.provider_scope,
            prior_states=prior_cascade,
        ):
            effects.mark_provider_scope(obs_pkg_id)
        if apply_observation_write(conn, obs_pkg_id, obs_write, ts):
            dirty_fts_pkgs.add(obs_pkg_id)
        dirty_projection_pkgs.add(obs_pkg_id)

    if effects.provider_scope:
        collect_package_capabilities(
            conn,
            sorted(effects.provider_scope),
            effects.changed_provides,
            target_scope=effects.provider_scope,
        )
    return source_ids, dirty_projection_pkgs, dirty_fts_pkgs, effects, dropped


def _clean_stream_git_heads(
    stream_git_heads: Mapping[str, str] | None,
) -> dict[str, str]:
    if not stream_git_heads:
        return {}
    cleaned = {
        require_token(sid, "stream_git_heads.stream_id"): require_token(
            commit, "stream_git_heads.git_head_commit"
        )
        for sid, commit in stream_git_heads.items()
    }
    if len(cleaned) != len(stream_git_heads):
        raise StorageError("duplicate stream_id after normalization in stream_git_heads")
    return cleaned


def _apply_stream_git_heads(
    conn: sqlite3.Connection,
    cleaned_heads: Mapping[str, str],
    ts: int,
) -> None:
    for sid, commit in cleaned_heads.items():
        cur = conn.execute(
            "UPDATE streams SET git_head_commit = ?, updated_at = ? WHERE stream_id = ?",
            (commit, ts, sid),
        )
        if cur.rowcount != 1:
            raise StorageError(f"unknown stream_id {sid!r} in stream_git_heads")


def commit_package_batch(
    conn: sqlite3.Connection,
    *,
    sources: Sequence[PackageSourceWrite] = (),
    builds: Sequence[PackageBuildWrite] = (),
    observations: Sequence[ObservationWrite] = (),
    upstream_evidence: Sequence[UpstreamEvidenceWrite] = (),
    prune_stream_packages: Mapping[str, frozenset[str]] | None = None,
    stream_git_heads: Mapping[str, str] | None = None,
    fanout_limit: int = FANOUT_INLINE_LIMIT,
    now: int | None = None,
) -> ProjectionCommitResult:
    """Commit isolated source/build/observation writes and propagate exact invalidations."""
    if fanout_limit < 0:
        raise StorageError("fanout_limit must be non-negative")
    cleaned_heads = _clean_stream_git_heads(stream_git_heads)
    has_non_obs = bool(sources or upstream_evidence or prune_stream_packages or cleaned_heads)
    if not has_non_obs and not builds and not observations:
        return ProjectionCommitResult(MappingProxyType({}), 0, 0, 0, 0)

    obs_gates = _collect_obs_preconditions(builds, observations)
    if not has_non_obs:
        stale_dropped = _probe_all_stale_drop_count(conn, observations, obs_gates)
        if stale_dropped is not None:
            return ProjectionCommitResult(MappingProxyType({}), 0, 0, 0, stale_dropped)

    ts = now_sec(now)
    with write_tx(conn, now=ts):
        if cleaned_heads:
            _apply_stream_git_heads(conn, cleaned_heads, ts)
        source_ids, dirty_proj, dirty_fts, effects, dropped = _apply_live_writes(
            conn,
            sources=sources,
            builds=builds,
            observations=observations,
            upstream_evidence=upstream_evidence,
            prune_stream_packages=prune_stream_packages,
            obs_gates=obs_gates,
            ts=ts,
        )
        inline_count = 0
        rev_computed: set[int] = set()
        if dirty_proj:
            inline_count, rev_computed = materialize_packages(
                conn,
                dirty_proj,
                ts,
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
