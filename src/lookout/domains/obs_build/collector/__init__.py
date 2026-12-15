# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Schedule-driven OBS build status, multibuild flavor, and job-history collector."""

import sqlite3
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import quote

from lookout.config import ResolvedCatalog, StreamConfig
from lookout.domains.obs_build.collector._assembly import (
    OBS_COLLECTOR_VERSION,
    ProjectMetadataSnapshot,
    assemble_obs_package_fact,
    compute_package_status_fp_and_builds,
    compute_stream_status_env_digest,
    encode_fact_and_fingerprint,
    resolve_missing_header_versions,
    resolve_obs_success_version,
)
from lookout.domains.obs_build.collector._checkpoints import (
    ObsScheduleConfig,
    StoredUpstreamCheckpoint,
    backoff_sec,
    compute_meta_fingerprint,
    history_subject_key,
    meta_subject_key,
    poll_target_histories,
    resolve_project_metadata,
)
from lookout.domains.obs_build.collector._client import (
    OBS_USER_AGENT,
    ObsTransport,
    ObsTransportError,
    UrllibObsClient,
)
from lookout.domains.obs_build.collector._xml import (
    MAX_OBS_DETAILS_CHARS,
    MAX_OBS_XML_BYTES,
    MAX_OBS_XML_DEPTH,
    ObsBuildResultList,
    ObsJobHistoryOutcome,
    ObsParseError,
    ObsRawStatus,
    ObsSourceEntry,
    parse_obs_binary_success_version,
    parse_obs_build_results,
    parse_obs_inventory,
    parse_obs_last_successes,
    parse_obs_source_index,
    parse_obs_xml,
    select_obs_success_binary,
    validate_obs_project_targets,
)
from lookout.domains.obs_build.models import (
    OBS_DOMAIN_ID,
    ObsBuildFact,
    decode_obs_build_fact,
)
from lookout.kernel import (
    ObservationWrite,
    PackageBuildWrite,
    ProjectionCommitResult,
    UpstreamEvidenceWrite,
    commit_package_batch,
    read_tx,
)
from lookout.kernel.db import SQL_CHUNK_SIZE, now_sec


class ObsCollectError(RuntimeError):
    """Raised when OBS collection preconditions or concurrent stream scope invariants fail."""


@dataclass(frozen=True, slots=True)
class ObsCollectionSummary:
    """Outcome summary of one stream OBS collection pass."""

    stream_id: str
    total_packages: int
    updated_packages: int
    revalidated_packages: int
    skipped_fresh_packages: int
    degraded_packages: int
    failed_packages: int
    resolved_header_versions: int
    awaiting_metadata: bool = False
    commit_result: ProjectionCommitResult | None = None


@dataclass(frozen=True, slots=True)
class _StoredObsPkg:
    pkg_id: int
    name: str
    spec_commit: str | None
    check_state: str | None
    fact_state: str | None
    input_fingerprint: str | None
    attempt_fingerprint: str | None
    observed_at: int | None
    failure_count: int
    next_due_at: int | None
    builds: Mapping[str, str]


def _opt_row_str(row: sqlite3.Row, col: str) -> str | None:
    val = row[col]
    return None if val is None else str(val)


def _opt_row_int(row: sqlite3.Row, col: str) -> int | None:
    val = row[col]
    return None if val is None else int(val)


def _row_to_stored_obs_pkg(
    row: sqlite3.Row,
    builds_by_pkg: Mapping[int, Mapping[str, str]],
) -> _StoredObsPkg:
    pkg_id = int(row["pkg_id"])
    return _StoredObsPkg(
        pkg_id=pkg_id,
        name=str(row["name"]),
        spec_commit=_opt_row_str(row, "spec_commit"),
        check_state=_opt_row_str(row, "check_state"),
        fact_state=_opt_row_str(row, "fact_state"),
        input_fingerprint=_opt_row_str(row, "input_fingerprint"),
        attempt_fingerprint=_opt_row_str(row, "attempt_fingerprint"),
        observed_at=_opt_row_int(row, "observed_at"),
        failure_count=_opt_row_int(row, "failure_count") or 0,
        next_due_at=_opt_row_int(row, "next_due_at"),
        builds=builds_by_pkg.get(pkg_id, {}),
    )


def _verify_stream_synced(conn: sqlite3.Connection, stream: StreamConfig, *, phase: str) -> None:
    row = conn.execute(
        "SELECT stream_fingerprint FROM streams WHERE stream_id = ?",
        (stream.stream_id,),
    ).fetchone()
    if row is None or str(row["stream_fingerprint"]) != stream.fingerprint:
        raise ObsCollectError(f"OBS stream {stream.stream_id!r} {phase}")


def _read_stream_obs_state(
    conn: sqlite3.Connection,
    stream: StreamConfig,
) -> tuple[list[_StoredObsPkg], dict[str, StoredUpstreamCheckpoint]]:
    """Read lightweight OBS scheduling state and checkpoints without loading fact_json."""
    subject_keys = [
        meta_subject_key(stream),
        *(history_subject_key(stream, t) for t in stream.targets.values()),
    ]
    placeholders = ",".join("?" for _ in subject_keys)

    with read_tx(conn):
        _verify_stream_synced(
            conn, stream, phase="is not synced in SQLite; call sync_catalog_streams first"
        )
        pkg_rows = conn.execute(
            """
            SELECT p.pkg_id, p.name, p.spec_commit,
                   o.check_state, o.fact_state, o.input_fingerprint, o.attempt_fingerprint,
                   o.observed_at, o.failure_count, o.next_due_at
            FROM packages AS p
            LEFT JOIN observations AS o
              ON o.pkg_id = p.pkg_id AND o.domain = 'obs_build'
            WHERE p.stream_id = ?
            ORDER BY p.pkg_id
            """,
            (stream.stream_id,),
        ).fetchall()
        if not pkg_rows:
            return [], {}

        builds_by_pkg: dict[int, dict[str, str]] = defaultdict(dict)
        for b_row in conn.execute(
            "SELECT pkg_id, target_id, build_state FROM package_builds WHERE stream_id = ?",
            (stream.stream_id,),
        ):
            builds_by_pkg[int(b_row["pkg_id"])][str(b_row["target_id"])] = str(b_row["build_state"])

        checkpoints = {
            str(u_row["subject_key"]): StoredUpstreamCheckpoint(
                check_state=str(u_row["check_state"]),
                input_fingerprint=str(u_row["input_fingerprint"]),
                checked_at=_opt_row_int(u_row, "checked_at"),
                failure_count=int(u_row["failure_count"]),
                next_due_at=int(u_row["next_due_at"]),
                last_error=_opt_row_str(u_row, "last_error"),
                evidence_json=_opt_row_str(u_row, "evidence_json"),
            )
            for u_row in conn.execute(
                f"SELECT subject_key, check_state, input_fingerprint, checked_at, "
                f"failure_count, next_due_at, last_error, evidence_json "
                f"FROM upstream_evidence WHERE domain = 'obs_build' "
                f"AND subject_key IN ({placeholders})",
                tuple(subject_keys),
            )
        }

    return [_row_to_stored_obs_pkg(r, builds_by_pkg) for r in pkg_rows], checkpoints


def _make_revalidated_obs(
    stream: StreamConfig,
    pkg: _StoredObsPkg,
    fp: str,
    schedule: ObsScheduleConfig,
    ts: int,
) -> ObservationWrite:
    return ObservationWrite.revalidated(
        stream_id=stream.stream_id,
        name=pkg.name,
        domain=OBS_DOMAIN_ID,
        input_fingerprint=fp,
        stale_after_sec=schedule.stale_after_sec,
        next_due_at=ts + schedule.status_interval_sec,
        in_flight=True,
        expected_spec_commit=pkg.spec_commit,
    )


def _read_prior_facts_by_pkg_id(
    conn: sqlite3.Connection,
    pkg_ids: Sequence[int],
) -> dict[int, ObsBuildFact]:
    if not pkg_ids:
        return {}
    loaded: dict[int, ObsBuildFact] = {}
    with read_tx(conn):
        for start in range(0, len(pkg_ids), SQL_CHUNK_SIZE):
            chunk = pkg_ids[start : start + SQL_CHUNK_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT pkg_id, fact_json FROM observations "
                f"WHERE domain = 'obs_build' AND fact_json IS NOT NULL "
                f"AND pkg_id IN ({placeholders})",
                tuple(chunk),
            ).fetchall()
            for row in rows:
                try:
                    loaded[int(row["pkg_id"])] = decode_obs_build_fact(str(row["fact_json"]))
                except ValueError:
                    continue
    return loaded


def _retained_builds_for_failure(
    stream: StreamConfig,
    pkg: _StoredObsPkg,
    prior_fact: ObsBuildFact | None,
) -> dict[str, str]:
    if prior_fact is None or not pkg.builds:
        return {}
    retained: dict[str, str] = {}
    for tid, target in stream.targets.items():
        if tid in pkg.builds and (
            prior_fact.reusable_target(
                obs_api_url=stream.obs_api_url,
                obs_project=stream.obs_project,
                target=target,
            )
            is not None
        ):
            retained[tid] = pkg.builds[tid]
    return retained


def _is_backed_off_meta_failure(
    pkg: _StoredObsPkg,
    attempt_fp: str,
    ts: int,
    *,
    attempted_network: bool,
) -> bool:
    # A prior _fail_all_stream_packages commit with this attempt_fp already reconciled
    # package_builds against (obs_api_url, obs_project, targets) in the same transaction.
    return (
        not attempted_network
        and pkg.check_state in ("degraded", "error")
        and pkg.attempt_fingerprint == attempt_fp
        and pkg.next_due_at is not None
        and ts < pkg.next_due_at
    )


def _fail_all_stream_packages(
    conn: sqlite3.Connection,
    stream: StreamConfig,
    packages: Sequence[_StoredObsPkg],
    schedule: ObsScheduleConfig,
    reason: str,
    upstream_writes: Sequence[UpstreamEvidenceWrite],
    *,
    attempted_network: bool,
    ts: int,
) -> ObsCollectionSummary:
    attempt_fp = compute_meta_fingerprint(stream)
    pending_pkgs = [
        pkg
        for pkg in packages
        if not _is_backed_off_meta_failure(pkg, attempt_fp, ts, attempted_network=attempted_network)
    ]
    need_prior_ids = [
        pkg.pkg_id for pkg in pending_pkgs if pkg.observed_at is not None or pkg.builds
    ]
    prior_facts = _read_prior_facts_by_pkg_id(conn, need_prior_ids)
    build_writes: list[PackageBuildWrite] = []
    obs_writes: list[ObservationWrite] = []

    for pkg in pending_pkgs:
        prior_fact = prior_facts.get(pkg.pkg_id)
        keep_fact = prior_fact is not None and prior_fact.same_service(
            obs_api_url=stream.obs_api_url,
            obs_project=stream.obs_project,
        )
        retained_builds = _retained_builds_for_failure(stream, pkg, prior_fact)
        if dict(pkg.builds) != retained_builds:
            build_writes.append(
                PackageBuildWrite(
                    stream_id=stream.stream_id,
                    name=pkg.name,
                    target_builds=retained_builds,
                    replace_all_targets=True,
                    in_flight=True,
                    expected_spec_commit=pkg.spec_commit,
                )
            )
        prior_failures = pkg.failure_count if pkg.attempt_fingerprint == attempt_fp else 0
        obs_writes.append(
            ObservationWrite.failed(
                stream_id=stream.stream_id,
                name=pkg.name,
                domain=OBS_DOMAIN_ID,
                input_fingerprint=attempt_fp,
                stale_after_sec=schedule.stale_after_sec,
                next_due_at=ts + backoff_sec(schedule, prior_failures),
                error=reason,
                fallback_state="unknown",
                in_flight=True,
                expected_spec_commit=pkg.spec_commit,
                retain_prior_fact=keep_fact,
            )
        )

    commit_res: ProjectionCommitResult | None = None
    if build_writes or obs_writes or upstream_writes:
        _verify_stream_synced(
            conn, stream, phase="configuration changed while requests were in flight"
        )
        commit_res = commit_package_batch(
            conn,
            builds=build_writes,
            observations=obs_writes,
            upstream_evidence=upstream_writes,
            now=ts,
        )
    return ObsCollectionSummary(
        stream_id=stream.stream_id,
        total_packages=len(packages),
        updated_packages=0,
        revalidated_packages=0,
        skipped_fresh_packages=0,
        degraded_packages=0,
        failed_packages=len(packages),
        resolved_header_versions=0,
        commit_result=commit_res,
    )


def _is_unchanged_assembled_pkg(
    pkg: _StoredObsPkg,
    full_fp: str,
    desired_builds: Mapping[str, str],
) -> bool:
    return (
        pkg.check_state in ("ok", "degraded")
        and pkg.observed_at is not None
        and pkg.input_fingerprint == full_fp
        and dict(pkg.builds) == desired_builds
    )


def _build_writes_from_assembled(
    stream: StreamConfig,
    schedule: ObsScheduleConfig,
    need_assembly: Sequence[tuple[_StoredObsPkg, str]],
    facts_by_pkg_id: Mapping[int, ObsBuildFact],
    *,
    ts: int,
) -> tuple[list[PackageBuildWrite], list[ObservationWrite], int, int, int, int]:
    build_writes: list[PackageBuildWrite] = []
    obs_writes: list[ObservationWrite] = []
    updated = 0
    revalidated = 0
    skipped = 0
    degraded = 0

    for pkg, status_fp15 in need_assembly:
        fact = facts_by_pkg_id[pkg.pkg_id]
        fact_json, full_fp = encode_fact_and_fingerprint(status_fp15, fact)
        deg_err = fact.degraded_error
        desired_builds = dict(fact.target_builds)

        if _is_unchanged_assembled_pkg(pkg, full_fp, desired_builds):
            if deg_err is None:
                if pkg.check_state == "ok" and pkg.next_due_at is not None and ts < pkg.next_due_at:
                    skipped += 1
                    continue
                obs_writes.append(_make_revalidated_obs(stream, pkg, full_fp, schedule, ts))
                revalidated += 1
                continue
            if (
                pkg.attempt_fingerprint == full_fp
                and pkg.next_due_at is not None
                and ts < pkg.next_due_at
            ):
                skipped += 1
                continue

        next_due = (
            ts + schedule.status_interval_sec
            if deg_err is None
            else ts + min(schedule.status_interval_sec, schedule.retry_base_sec)
        )
        build_writes.append(
            PackageBuildWrite(
                stream_id=stream.stream_id,
                name=pkg.name,
                target_builds=desired_builds,
                replace_all_targets=True,
                in_flight=True,
                expected_spec_commit=pkg.spec_commit,
            )
        )
        obs_writes.append(
            ObservationWrite.fresh(
                stream_id=stream.stream_id,
                name=pkg.name,
                domain=OBS_DOMAIN_ID,
                fact_state=fact.fact_state,
                fact_json=fact_json,
                input_fingerprint=full_fp,
                stale_after_sec=schedule.stale_after_sec,
                next_due_at=next_due,
                in_flight=True,
                expected_spec_commit=pkg.spec_commit,
                error=deg_err,
            )
        )
        updated += 1
        if deg_err is not None:
            degraded += 1

    return build_writes, obs_writes, updated, revalidated, skipped, degraded


def _can_fast_skip_pkg(
    pkg: _StoredObsPkg,
    status_fp15: str,
    expected_builds: Mapping[str, str],
    *,
    status_only: bool,
) -> bool:
    fp = pkg.input_fingerprint
    if pkg.check_state != "ok" or pkg.observed_at is None or fp is None or len(fp) != 32:
        return False
    if not status_only and fp.startswith("1"):
        return False
    return fp[1:16] == status_fp15 and dict(pkg.builds) == expected_builds


def _triage_packages_before_fact_read(
    stream: StreamConfig,
    schedule: ObsScheduleConfig,
    packages: Sequence[_StoredObsPkg],
    meta: ProjectMetadataSnapshot,
    live_results: ObsBuildResultList,
    *,
    allow_fast_skip: bool,
    status_only: bool,
    ts: int,
) -> tuple[list[ObservationWrite], int, list[tuple[_StoredObsPkg, str]]]:
    stream_env_digest = compute_stream_status_env_digest(stream)
    target_ids = tuple(stream.targets)
    fast_revalidated: list[ObservationWrite] = []
    fast_skipped = 0
    need_assembly: list[tuple[_StoredObsPkg, str]] = []

    for pkg in packages:
        status_fp15, expected_builds, has_gap = compute_package_status_fp_and_builds(
            stream_env_digest,
            target_ids,
            pkg.name,
            meta.inventory.get(pkg.name),
            live_results,
        )
        if (
            allow_fast_skip
            and not has_gap
            and _can_fast_skip_pkg(pkg, status_fp15, expected_builds, status_only=status_only)
        ):
            if pkg.next_due_at is not None and ts < pkg.next_due_at:
                fast_skipped += 1
            else:
                assert pkg.input_fingerprint is not None
                fast_revalidated.append(
                    _make_revalidated_obs(stream, pkg, pkg.input_fingerprint, schedule, ts)
                )
            continue
        need_assembly.append((pkg, status_fp15))
    return fast_revalidated, fast_skipped, need_assembly


def _assemble_and_commit_live_obs(
    conn: sqlite3.Connection,
    stream: StreamConfig,
    client: ObsTransport,
    schedule: ObsScheduleConfig,
    packages: Sequence[_StoredObsPkg],
    meta: ProjectMetadataSnapshot,
    live_results: ObsBuildResultList,
    histories: Mapping[str, Mapping[str, ObsJobHistoryOutcome]],
    hist_checked: Mapping[str, int | None],
    hist_errors: Mapping[str, str | None],
    upstream_writes: Sequence[UpstreamEvidenceWrite],
    *,
    status_only: bool,
    ts: int,
) -> ObsCollectionSummary:
    allow_fast_skip = (
        not meta.refreshed
        and meta.source_index_error is None
        and not live_results.target_errors
        and not histories
        and not any(hist_errors.values())
    )
    fast_revalidated, fast_skipped, need_assembly = _triage_packages_before_fact_read(
        stream,
        schedule,
        packages,
        meta,
        live_results,
        allow_fast_skip=allow_fast_skip,
        status_only=status_only,
        ts=ts,
    )
    prior_facts = _read_prior_facts_by_pkg_id(conn, [pkg.pkg_id for pkg, _ in need_assembly])
    facts_by_pkg_id = {
        pkg.pkg_id: assemble_obs_package_fact(
            stream,
            pkg.name,
            meta,
            live_results,
            histories,
            hist_checked,
            hist_errors,
            prior_facts.get(pkg.pkg_id),
        )
        for pkg, _ in need_assembly
    }

    resolved_headers = 0
    if not status_only and meta.targets_verified and facts_by_pkg_id:
        resolved_headers = resolve_missing_header_versions(
            stream,
            client,
            facts_by_pkg_id,
            batch_size=schedule.history_version_batch_size,
            cooldown_sec=schedule.history_interval_sec,
            ts=ts,
        )

    build_writes, assembled_obs, updated, asm_reval, asm_skip, degraded = (
        _build_writes_from_assembled(stream, schedule, need_assembly, facts_by_pkg_id, ts=ts)
    )
    all_obs = [*fast_revalidated, *assembled_obs]
    commit_res: ProjectionCommitResult | None = None
    if build_writes or all_obs or upstream_writes:
        _verify_stream_synced(
            conn, stream, phase="configuration changed while requests were in flight"
        )
        commit_res = commit_package_batch(
            conn,
            builds=build_writes,
            observations=all_obs,
            upstream_evidence=upstream_writes,
            now=ts,
        )

    return ObsCollectionSummary(
        stream_id=stream.stream_id,
        total_packages=len(packages),
        updated_packages=updated,
        revalidated_packages=len(fast_revalidated) + asm_reval,
        skipped_fresh_packages=fast_skipped + asm_skip,
        degraded_packages=degraded,
        failed_packages=0,
        resolved_header_versions=resolved_headers,
        commit_result=commit_res,
    )


_DEFAULT_OBS_SCHEDULE = ObsScheduleConfig()


def collect_stream_obs(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream_id: str,
    client: ObsTransport,
    *,
    schedule: ObsScheduleConfig = _DEFAULT_OBS_SCHEDULE,
    status_only: bool = False,
    now: int | None = None,
) -> ObsCollectionSummary:
    """Collect OBS build statuses, multibuild flavors, and bounded job history for one stream."""
    stream = catalog.streams.get(stream_id)
    if stream is None:
        raise ObsCollectError(f"unknown stream_id {stream_id!r} in catalog")

    ts = now_sec(now)
    packages, checkpoints = _read_stream_obs_state(conn, stream)
    if not packages:
        return ObsCollectionSummary(stream_id, 0, 0, 0, 0, 0, 0, 0)

    upstream_writes: list[UpstreamEvidenceWrite] = []
    meta, fatal_meta_err, meta_attempted = resolve_project_metadata(
        stream,
        client,
        schedule,
        checkpoints.get(meta_subject_key(stream)),
        status_only=status_only,
        ts=ts,
        upstream_writes=upstream_writes,
    )
    if fatal_meta_err is not None:
        return _fail_all_stream_packages(
            conn,
            stream,
            packages,
            schedule,
            fatal_meta_err,
            upstream_writes,
            attempted_network=meta_attempted,
            ts=ts,
        )
    if meta is None:
        return ObsCollectionSummary(
            stream_id, len(packages), 0, 0, 0, 0, 0, 0, awaiting_metadata=True
        )

    encoded_proj = quote(stream.obs_project, safe="")
    try:
        live_results = parse_obs_build_results(
            client.get_bytes(f"/build/{encoded_proj}/_result"),
            stream.obs_project,
            stream.targets,
        )
    except (ObsTransportError, ObsParseError) as err:
        return _fail_all_stream_packages(
            conn,
            stream,
            packages,
            schedule,
            f"OBS build results unavailable: {err}",
            upstream_writes,
            attempted_network=True,
            ts=ts,
        )

    histories, hist_checked, hist_errors = poll_target_histories(
        stream,
        client,
        schedule,
        checkpoints,
        enabled=(not status_only and meta.targets_verified),
        ts=ts,
        upstream_writes=upstream_writes,
    )
    return _assemble_and_commit_live_obs(
        conn,
        stream,
        client,
        schedule,
        packages,
        meta,
        live_results,
        histories,
        hist_checked,
        hist_errors,
        upstream_writes,
        status_only=status_only,
        ts=ts,
    )


__all__ = [
    "MAX_OBS_DETAILS_CHARS",
    "MAX_OBS_XML_BYTES",
    "MAX_OBS_XML_DEPTH",
    "OBS_COLLECTOR_VERSION",
    "OBS_USER_AGENT",
    "ObsBuildResultList",
    "ObsCollectError",
    "ObsCollectionSummary",
    "ObsJobHistoryOutcome",
    "ObsParseError",
    "ObsRawStatus",
    "ObsScheduleConfig",
    "ObsSourceEntry",
    "ObsTransport",
    "ObsTransportError",
    "UrllibObsClient",
    "collect_stream_obs",
    "parse_obs_binary_success_version",
    "parse_obs_build_results",
    "parse_obs_inventory",
    "parse_obs_last_successes",
    "parse_obs_source_index",
    "parse_obs_xml",
    "resolve_obs_success_version",
    "select_obs_success_binary",
    "validate_obs_project_targets",
]
