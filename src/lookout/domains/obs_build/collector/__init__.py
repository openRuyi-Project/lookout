# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Schedule-driven OBS build status, multibuild flavor, and job-history collector."""

import sqlite3
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from itertools import batched
from urllib.parse import quote

from lookout.config import ResolvedCatalog, StreamConfig
from lookout.domains.obs_build._evidence import (
    ProjectMetadataSnapshot,
    StoredUpstreamCheckpoint,
    compute_meta_fingerprint,
    meta_subject_key,
    read_checkpoints,
)
from lookout.domains.obs_build.collector._assembly import (
    TargetHistory,
    assemble_obs_package_fact,
    compute_stream_status_env_digest,
    encode_fact_and_fingerprint,
    resolve_missing_header_versions,
    status_fingerprint,
)
from lookout.domains.obs_build.collector._checkpoints import (
    MetadataFailure,
    ObsScheduleConfig,
    backoff_sec,
    poll_target_histories,
    resolve_project_metadata,
)
from lookout.domains.obs_build.collector._client import (
    ObsTransport,
    ObsTransportError,
    UrllibObsClient,
)
from lookout.domains.obs_build.collector._xml import (
    ObsBuildResultList,
    ObsParseError,
    parse_obs_build_results,
)
from lookout.domains.obs_build.models import (
    OBS_DOMAIN_ID,
    ObsBuildFact,
    decode_obs_build_fact,
)
from lookout.kernel import (
    ObservationWrite,
    ObsPoll,
    PackageBuildWrite,
    ProjectionCommitResult,
    StalePublicationError,
    UpstreamEvidenceWrite,
    commit_package_batch,
    read_synced_head,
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
    retry_pending_packages: int = 0
    commit_result: ProjectionCommitResult | None = None


@dataclass(frozen=True, slots=True)
class _StoredObsPkg:
    pkg_id: int
    name: str
    spec_commit: str | None
    check_state: str | None
    input_fingerprint: str | None
    attempt_fingerprint: str | None
    observed_at: int | None
    failure_count: int
    next_due_at: int | None
    builds: Mapping[str, str]

    def not_due(self, ts: int) -> bool:
        return self.next_due_at is not None and ts < self.next_due_at

    def reusable_status_key(self, *, status_only: bool) -> str | None:
        fp = self.input_fingerprint
        # Full polls must still visit builds awaiting RPM header resolution.
        if self.check_state != "ok" or fp is None or len(fp) != 32:
            return None
        return fp[1:16] if status_only or fp.startswith("0") else None


def _read_stream_obs_state(
    conn: sqlite3.Connection,
    stream: StreamConfig,
    catalog: ResolvedCatalog,
) -> tuple[list[_StoredObsPkg], dict[str, StoredUpstreamCheckpoint]]:
    """Read lightweight OBS scheduling state and checkpoints without loading fact_json."""
    with read_tx(conn):
        try:
            read_synced_head(conn, catalog, stream.stream_id)
        except StalePublicationError as err:
            raise ObsCollectError(str(err)) from err
        pkg_rows = conn.execute(
            """
            SELECT p.pkg_id, p.name, p.spec_commit,
                   o.check_state, o.input_fingerprint, o.attempt_fingerprint,
                   o.observed_at, coalesce(o.failure_count, 0) AS failure_count, o.next_due_at
            FROM packages AS p
            LEFT JOIN observation_checks AS o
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

        checkpoints = read_checkpoints(conn, stream)

    packages = [
        _StoredObsPkg(**row, builds=builds_by_pkg.get(row["pkg_id"], {})) for row in pkg_rows
    ]
    return packages, checkpoints


def _read_prior_facts_by_pkg_id(
    conn: sqlite3.Connection,
    stream_id: str,
    packages: Sequence[_StoredObsPkg],
) -> dict[int, ObsBuildFact]:
    expected = {pkg.pkg_id: pkg.name for pkg in packages}
    loaded: dict[int, ObsBuildFact] = {}
    with read_tx(conn):
        for chunk in batched(expected, SQL_CHUNK_SIZE, strict=False):
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"""
                SELECT p.pkg_id, p.name, o.fact_json FROM packages p
                JOIN observations o ON o.pkg_id = p.pkg_id
                WHERE p.stream_id = ? AND o.domain = 'obs_build'
                  AND o.fact_json IS NOT NULL AND p.pkg_id IN ({placeholders})
                """,
                (stream_id, *chunk),
            )
            for row in rows:
                # A recycled row ID is a different task; a mislabelled fact is corrupt.
                if expected[row["pkg_id"]] == row["name"]:
                    loaded[row["pkg_id"]] = decode_obs_build_fact(
                        row["fact_json"], expected_name=row["name"]
                    )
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
    # A prior failure commit with this attempt_fp already reconciled
    # package_builds against (obs_api_url, obs_project, targets) in the same transaction.
    return (
        not attempted_network
        and pkg.check_state in ("degraded", "error")
        and pkg.attempt_fingerprint == attempt_fp
        and pkg.not_due(ts)
    )


@dataclass(slots=True)
class _Batch:
    """One stream poll. Nothing is published until the stream scope is checked again."""

    stream: StreamConfig
    catalog: ResolvedCatalog
    schedule: ObsScheduleConfig
    ts: int
    upstream: list[UpstreamEvidenceWrite] = field(default_factory=list[UpstreamEvidenceWrite])
    builds: list[PackageBuildWrite] = field(default_factory=list[PackageBuildWrite])
    observations: list[ObservationWrite] = field(default_factory=list[ObservationWrite])

    def pair_builds(self, pkg: _StoredObsPkg, states: Mapping[str, str]) -> None:
        self.builds.append(
            PackageBuildWrite(
                stream_id=self.stream.stream_id,
                name=pkg.name,
                target_builds=states,
                replace_all_targets=True,
                in_flight=True,
                expected_spec_commit=pkg.spec_commit,
            )
        )

    def confirm(self, pkg: _StoredObsPkg) -> None:
        if pkg.check_state == "ok" and pkg.not_due(self.ts):
            return
        assert pkg.input_fingerprint is not None
        self.observations.append(
            ObservationWrite.revalidated(
                stream_id=self.stream.stream_id,
                name=pkg.name,
                domain=OBS_DOMAIN_ID,
                input_fingerprint=pkg.input_fingerprint,
                stale_after_sec=self.schedule.status_stale_after_sec,
                next_due_at=self.ts + self.schedule.status_interval_sec,
                in_flight=True,
                expected_spec_commit=pkg.spec_commit,
            )
        )

    def observe(
        self, pkg: _StoredObsPkg, status_fp: str, fact: ObsBuildFact, states: Mapping[str, str]
    ) -> None:
        payload, fingerprint = encode_fact_and_fingerprint(status_fp, fact)
        error = fact.degraded_error
        if (
            pkg.observed_at is not None
            and pkg.input_fingerprint == fingerprint
            and pkg.builds == states
        ):
            if error is None:
                self.confirm(pkg)
                return
            if pkg.attempt_fingerprint == fingerprint and pkg.not_due(self.ts):
                return

        # Even unchanged targets distinguish a checked snapshot from an unscoped observation.
        self.pair_builds(pkg, states)
        interval = self.schedule.status_interval_sec
        if error is not None:
            interval = min(interval, self.schedule.retry_base_sec)
        self.observations.append(
            ObservationWrite.fresh(
                stream_id=self.stream.stream_id,
                name=pkg.name,
                domain=OBS_DOMAIN_ID,
                fact_state=fact.fact_state,
                fact_json=payload,
                input_fingerprint=fingerprint,
                stale_after_sec=self.schedule.status_stale_after_sec,
                next_due_at=self.ts + interval,
                in_flight=True,
                expected_spec_commit=pkg.spec_commit,
                error=error,
            )
        )

    def fail(
        self,
        conn: sqlite3.Connection,
        packages: Sequence[_StoredObsPkg],
        reason: str,
        *,
        attempted_network: bool,
    ) -> ObsCollectionSummary:
        fp = compute_meta_fingerprint(self.stream)
        pending = [
            pkg
            for pkg in packages
            if not _is_backed_off_meta_failure(
                pkg, fp, self.ts, attempted_network=attempted_network
            )
        ]
        prior = _read_prior_facts_by_pkg_id(
            conn,
            self.stream.stream_id,
            [pkg for pkg in pending if pkg.observed_at is not None or pkg.builds],
        )
        for pkg in pending:
            fact = prior.get(pkg.pkg_id)
            keep = fact is not None and fact.same_service(
                obs_api_url=self.stream.obs_api_url, obs_project=self.stream.obs_project
            )
            retained = _retained_builds_for_failure(self.stream, pkg, fact)
            if retained != pkg.builds:
                self.pair_builds(pkg, retained)
            failures = pkg.failure_count if pkg.attempt_fingerprint == fp else 0
            self.observations.append(
                ObservationWrite.failed(
                    stream_id=self.stream.stream_id,
                    name=pkg.name,
                    domain=OBS_DOMAIN_ID,
                    input_fingerprint=fp,
                    stale_after_sec=self.schedule.status_stale_after_sec,
                    next_due_at=self.ts + backoff_sec(self.schedule, failures),
                    error=reason,
                    fallback_state="unknown",
                    in_flight=True,
                    expected_spec_commit=pkg.spec_commit,
                    retain_prior_fact=keep,
                )
            )
        return self.publish(
            conn, len(packages), failed=len(pending), retry_pending=len(packages) - len(pending)
        )

    def publish(
        self,
        conn: sqlite3.Connection,
        total: int,
        *,
        failed: int = 0,
        retry_pending: int = 0,
        resolved: int = 0,
    ) -> ObsCollectionSummary:
        result = None
        if self.builds or self.observations or self.upstream:
            try:
                result = commit_package_batch(
                    conn,
                    builds=self.builds,
                    observations=self.observations,
                    upstream_evidence=self.upstream,
                    publication=ObsPoll(self.stream.stream_id, self.catalog),
                    now=self.ts,
                )
            except StalePublicationError as err:
                raise ObsCollectError(
                    f"OBS stream {self.stream.stream_id!r} configuration changed "
                    "while requests were in flight"
                ) from err
        updated = sum(w.kind == "fresh" for w in self.observations)
        revalidated = sum(w.kind == "revalidated" for w in self.observations)
        return ObsCollectionSummary(
            stream_id=self.stream.stream_id,
            total_packages=total,
            updated_packages=updated,
            revalidated_packages=revalidated,
            skipped_fresh_packages=total - updated - revalidated - failed - retry_pending,
            retry_pending_packages=retry_pending,
            degraded_packages=sum(
                w.kind == "fresh" and w.error is not None for w in self.observations
            ),
            failed_packages=failed,
            resolved_header_versions=resolved,
            commit_result=result,
        )


def _assemble_live_obs(
    conn: sqlite3.Connection,
    batch: _Batch,
    client: ObsTransport,
    packages: Sequence[_StoredObsPkg],
    meta: ProjectMetadataSnapshot,
    live_results: ObsBuildResultList,
    histories: Mapping[str, TargetHistory],
    *,
    status_only: bool,
) -> ObsCollectionSummary:
    stream = batch.stream
    status_poll = not batch.upstream and not histories and meta.source_index_error is None
    env = compute_stream_status_env_digest(stream)

    def fingerprint(pkg: _StoredObsPkg, states: Mapping[str, str]) -> str:
        return status_fingerprint(env, meta.inventory.get(pkg.name), live_results, states)

    pending: list[_StoredObsPkg] = []
    for pkg in packages:
        key = pkg.reusable_status_key(status_only=status_only) if status_poll else None
        if key is not None and key == fingerprint(pkg, pkg.builds):
            batch.confirm(pkg)
        else:
            pending.append(pkg)

    facts = _read_prior_facts_by_pkg_id(conn, stream.stream_id, pending)
    for pkg in pending:
        facts[pkg.pkg_id] = assemble_obs_package_fact(
            stream, pkg.name, meta, live_results, histories, facts.get(pkg.pkg_id)
        )

    resolved = 0
    if not status_only and meta.targets_verified and facts:
        resolved = resolve_missing_header_versions(
            stream,
            client,
            facts,
            batch_size=batch.schedule.history_version_batch_size,
            cooldown_sec=batch.schedule.history_interval_sec,
            ts=batch.ts,
        )
    for pkg in pending:
        fact = facts[pkg.pkg_id]
        states = fact.target_builds
        batch.observe(pkg, fingerprint(pkg, states), fact, states)
    return batch.publish(conn, len(packages), resolved=resolved)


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
    packages, checkpoints = _read_stream_obs_state(conn, stream, catalog)
    if not packages:
        return ObsCollectionSummary(stream_id, 0, 0, 0, 0, 0, 0, 0)

    batch = _Batch(stream, catalog, schedule, ts)
    meta = resolve_project_metadata(
        stream,
        client,
        schedule,
        checkpoints.get(meta_subject_key(stream)),
        status_only=status_only,
        ts=ts,
        upstream_writes=batch.upstream,
    )
    if isinstance(meta, MetadataFailure):
        return batch.fail(conn, packages, meta.reason, attempted_network=meta.attempted)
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
        return batch.fail(
            conn,
            packages,
            f"OBS build results unavailable: {err}",
            attempted_network=True,
        )

    histories = poll_target_histories(
        stream,
        client,
        schedule,
        checkpoints,
        enabled=(not status_only and meta.targets_verified),
        ts=ts,
        upstream_writes=batch.upstream,
    )
    return _assemble_live_obs(
        conn, batch, client, packages, meta, live_results, histories, status_only=status_only
    )


__all__ = [
    "ObsCollectError",
    "ObsCollectionSummary",
    "ObsScheduleConfig",
    "ObsTransport",
    "ObsTransportError",
    "UrllibObsClient",
    "collect_stream_obs",
]
