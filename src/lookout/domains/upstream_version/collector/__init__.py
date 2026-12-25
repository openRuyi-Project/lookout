# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Upstream track deduplication, bounded probing, and per-stream package version evaluation."""

import json
import sqlite3
from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, replace
from itertools import batched
from typing import Final

from lookout.config import (
    PackagePolicy,
    ResolvedCatalog,
    SecretToken,
    VersionTrack,
    canonical_digest,
)
from lookout.domains.monitoring.models import resource_key
from lookout.domains.rpm_spec.models import SPEC_DOMAIN_ID, SourceIdentity, current_source_identity
from lookout.domains.upstream_version.collector._nvchecker import (
    NvcheckerRunner,
    TrackProbeOutcome,
    TrackRunner,
    VersionCollectError,
)
from lookout.domains.upstream_version.models import (
    VERSION_DOMAIN_ID,
    TrackProbeEvidence,
    WatchedTrackFact,
    active_crate_releases,
    crate_series_heads,
    decode_track_probe_evidence,
    encode_track_probe_evidence,
    encode_upstream_version_fact,
    evaluate_package_version,
    resolve_plugin_request_url,
)
from lookout.kernel import (
    ObservationWrite,
    ProjectionCommitResult,
    StalePublicationError,
    UpstreamEvidenceWrite,
    VersionPoll,
    commit_package_batch,
    read_meta_state,
    read_synced_head,
)
from lookout.kernel.db import SQL_CHUNK_SIZE, StorageError, now_sec, read_tx
from lookout.kernel.evidence import InactiveCheckState


@dataclass(frozen=True, slots=True)
class VersionScheduleConfig:
    """Freshness and exponential retry backoff parameters for upstream_version checks."""

    stale_after_sec: int = 86400
    poll_interval_sec: int = 21600
    retry_base_sec: int = 300
    retry_max_sec: int = 3600

    def __post_init__(self) -> None:
        for name, val in (
            ("stale_after_sec", self.stale_after_sec),
            ("poll_interval_sec", self.poll_interval_sec),
            ("retry_base_sec", self.retry_base_sec),
            ("retry_max_sec", self.retry_max_sec),
        ):
            if val <= 0:
                raise ValueError(f"VersionScheduleConfig.{name} must be positive")

    def retry_delay(self, prior_failures: int) -> int:
        """Compute deterministic capped exponential backoff in seconds."""
        shift = min(max(0, prior_failures), 16)
        return min(self.retry_max_sec, self.retry_base_sec * (1 << shift))


@dataclass(frozen=True, slots=True)
class VersionCollectionSummary:
    """Per-stream package version evaluation counters from one collection pass."""

    stream_id: str
    total_packages: int
    inactive_packages: int
    updated_packages: int
    revalidated_packages: int
    skipped_fresh_packages: int
    retry_pending_packages: int
    degraded_packages: int
    failed_packages: int
    probed_tracks: int
    commit_result: ProjectionCommitResult | None = None

    @property
    def tracked_packages(self) -> int:
        """Number of packages referencing at least one configured VersionTrack."""
        return self.total_packages - self.inactive_packages


@dataclass(frozen=True, slots=True)
class _Plan:
    """A package consumes its comparison track and optional independent watches."""

    pkg_id: int
    stream_id: str
    name: str
    spec_commit: str | None
    packaged_version: str | None
    spec_fp: str | None
    spec_at: int | None
    spec_expires: int | None
    check_state: str | None
    input_fp: str | None
    attempt_fp: str | None
    next_due: int | None
    expires: int | None
    last_error: str | None
    policy: PackagePolicy
    comparison: VersionTrack | None
    watches: tuple[VersionTrack, ...]

    @property
    def tracks(self) -> tuple[VersionTrack, ...]:
        return (self.comparison, *self.watches) if self.comparison else self.watches

    @property
    def inactive_state(self) -> InactiveCheckState:
        return "not_applicable" if self.policy.comparison_track is None else "untracked"


@dataclass(frozen=True, slots=True)
class _Slot:
    """A cached or newly probed track. A failed retry never moves the success clocks."""

    track: VersionTrack
    evidence: TrackProbeEvidence | None
    observed_at: int | None
    stale_at: int | None
    next_due: int
    error: str | None
    last_attempt_at: int
    failures: int = 0

    def due(self, ts: int) -> bool:
        # Backoff survives expiration of a retained success.
        return self.next_due <= ts or (
            not self.error and (self.stale_at is None or self.stale_at <= ts)
        )

    def as_watch(self) -> WatchedTrackFact:
        ev = self.evidence
        return WatchedTrackFact(
            track_id=self.track.track_id,
            source=self.track.source,
            track_fingerprint=self.track.fingerprint,
            version=ev.version if ev else None,
            revision=ev.revision if ev else None,
            revision_committed_at=ev.revision_committed_at if ev else None,
            observed_at=self.observed_at,
            stale_at=self.stale_at,
            error=self.error,
        )

    def identity(self) -> tuple[object, ...]:
        ev = self.evidence
        return (
            self.track.track_id,
            self.track.fingerprint,
            (ev.version, ev.revision, ev.revision_committed_at) if ev else None,
        )


_DEFAULT_SCHEDULE: Final = VersionScheduleConfig()


def _plans(conn: sqlite3.Connection, catalog: ResolvedCatalog, sid: str, ts: int) -> list[_Plan]:
    if read_synced_head(conn, catalog, sid) is None:
        # Retired package rows do not authorize a new source to issue requests.
        return []
    rows = conn.execute(
        """
        SELECT p.pkg_id, p.name, p.spec_commit, p.packaged_version,
               v.check_state, v.input_fingerprint, v.attempt_fingerprint,
               v.next_due_at, v.stale_at AS expires, v.last_error,
               s.input_fingerprint AS spec_fp, s.observed_at, s.stale_at
        FROM packages AS p
        LEFT JOIN observation_checks AS v ON v.pkg_id = p.pkg_id AND v.domain = ?
        LEFT JOIN observation_checks AS s ON s.pkg_id = p.pkg_id AND s.domain = ?
            AND s.observed_at IS NOT NULL AND s.input_fingerprint = s.attempt_fingerprint
            AND (s.stale_at IS NULL OR s.stale_at > ?)
        WHERE p.stream_id = ? ORDER BY p.pkg_id
        """,
        (VERSION_DOMAIN_ID, SPEC_DOMAIN_ID, ts, sid),
    )
    plans: list[_Plan] = []
    for row in rows:
        policy = catalog.policy_for(row["name"], sid)
        comparison = catalog.tracks.get(policy.comparison_track or "")
        plans.append(
            _Plan(
                pkg_id=row["pkg_id"],
                stream_id=sid,
                name=row["name"],
                spec_commit=row["spec_commit"],
                packaged_version=row["packaged_version"],
                spec_fp=row["spec_fp"],
                spec_at=row["observed_at"],
                spec_expires=row["stale_at"],
                check_state=row["check_state"],
                input_fp=row["input_fingerprint"],
                attempt_fp=row["attempt_fingerprint"],
                next_due=row["next_due_at"],
                expires=row["expires"],
                last_error=row["last_error"],
                policy=policy,
                comparison=comparison,
                watches=catalog.active_watches(policy),
            )
        )
    return plans


def _cached_tracks(
    conn: sqlite3.Connection, tracks: Mapping[str, VersionTrack]
) -> dict[str, _Slot]:
    cached: dict[str, _Slot] = {}
    for chunk in batched(tracks, SQL_CHUNK_SIZE, strict=False):
        rows = conn.execute(
            f"""
            SELECT subject_key, input_fingerprint, observed_at, last_attempt_at, stale_at,
                   failure_count, next_due_at, last_error, evidence_json FROM upstream_evidence
            WHERE domain = ? AND subject_key IN ({",".join("?" * len(chunk))})
            """,
            (VERSION_DOMAIN_ID, *chunk),
        )
        for row in rows:
            tid = row["subject_key"]
            track = tracks[tid]
            if row["input_fingerprint"] != track.fingerprint:
                continue
            evidence = None
            if row["evidence_json"] is not None:
                try:
                    evidence = decode_track_probe_evidence(
                        row["evidence_json"], expected_track_id=tid
                    )
                except ValueError as err:
                    raise StorageError(f"invalid evidence for track {tid!r}") from err
                if not evidence.matches(track):
                    raise StorageError(f"stored evidence mismatches track {tid!r}")
                if not track.accepts_version(evidence.version):
                    continue
            cached[tid] = _Slot(
                track,
                evidence,
                row["observed_at"],
                row["stale_at"],
                row["next_due_at"],
                row["last_error"],
                row["last_attempt_at"],
                row["failure_count"],
            )
    return cached


def _series_heads(payload: str) -> tuple[str, dict[str, str]]:
    document = json.loads(payload)
    if not isinstance(document, str):
        raise ValueError("Expected a Cargo index")
    project, releases = active_crate_releases(document)
    return project, crate_series_heads(releases)


def _due_indexes(
    tracks: Mapping[str, VersionTrack], slots: Mapping[str, _Slot], ts: int
) -> dict[str, list[VersionTrack]]:
    groups: dict[str, list[VersionTrack]] = {}
    for tid, track in tracks.items():
        if not track.series or track.source != "crates_index":
            continue
        if (prior := slots.get(tid)) and not prior.due(ts):
            continue
        url = resolve_plugin_request_url({"source": track.source, **track.options})
        groups.setdefault(resource_key("index.crates.io", url), []).append(track)
    return groups


def _borrow_indexes(
    conn: sqlite3.Connection,
    tracks: Mapping[str, VersionTrack],
    slots: dict[str, _Slot],
    schedule: VersionScheduleConfig,
    ts: int,
) -> None:
    """Borrow a fresh registry observation, never record it as a new network probe."""
    groups = _due_indexes(tracks, slots, ts)
    if not groups:
        return

    rows = conn.execute(
        """
        SELECT subject_key, observed_at, checked_at,
               min(next_due_at, stale_at, checked_at + ?), evidence_json
        FROM upstream_evidence
        WHERE domain='monitor_http' AND subject_key IN (SELECT value FROM json_each(?))
          AND input_fingerprint=subject_key AND check_state='ok' AND evidence_json IS NOT NULL
          AND observed_at <= checked_at AND checked_at <= ?
        """,
        (min(schedule.poll_interval_sec, schedule.stale_after_sec), json.dumps(list(groups)), ts),
    )
    for key, observed, checked, until, payload in rows:
        if not until or until <= ts:
            continue
        group = groups[key]
        try:
            project, heads = _series_heads(payload)
        except (ValueError, RecursionError):
            continue  # An unusable cache is not evidence that a release is absent.
        for track in group:
            if track.options["cratesio"] != project:
                continue
            tid = track.track_id
            prior = slots.get(tid)
            # Backoff is finite. On expiry only a newer document can supersede a failure.
            if prior and prior.last_attempt_at >= checked:
                continue
            if version := heads.get(track.series or ""):
                ev = TrackProbeEvidence(tid, track.source, track.fingerprint, version)
                slots[tid] = _Slot(track, ev, observed, until, until, None, checked)


def _resolve_probe(
    track: VersionTrack,
    prior: _Slot | None,
    result: TrackProbeOutcome | None,
    schedule: VersionScheduleConfig,
    ts: int,
) -> tuple[_Slot, UpstreamEvidenceWrite]:
    ev = result.evidence if result else None
    tid = track.track_id
    if ev is None or not ev.matches(track) or not track.accepts_version(ev.version):
        error = (result.error if result else None) or "missing or mismatched track result"
        due = ts + schedule.retry_delay(prior.failures if prior else 0)
        failed = UpstreamEvidenceWrite.failed(
            domain=VERSION_DOMAIN_ID,
            subject_key=tid,
            input_fingerprint=track.fingerprint,
            stale_after_sec=schedule.stale_after_sec,
            next_due_at=due,
            error=error,
            retain_prior_evidence=prior is not None,
        )
        if prior:
            return replace(prior, next_due=due, error=error, last_attempt_at=ts), failed
        return _Slot(track, None, None, None, due, error, ts), failed

    due = ts + schedule.poll_interval_sec
    if prior is not None and prior.evidence == ev and prior.observed_at is not None:
        write = UpstreamEvidenceWrite.revalidated(
            domain=VERSION_DOMAIN_ID,
            subject_key=tid,
            input_fingerprint=track.fingerprint,
            stale_after_sec=schedule.stale_after_sec,
            next_due_at=due,
        )
        observed_at = prior.observed_at
    else:
        write = UpstreamEvidenceWrite.fresh(
            domain=VERSION_DOMAIN_ID,
            subject_key=tid,
            input_fingerprint=track.fingerprint,
            evidence_json=encode_track_probe_evidence(ev),
            stale_after_sec=schedule.stale_after_sec,
            next_due_at=due,
        )
        observed_at = ts
    return _Slot(track, ev, observed_at, ts + schedule.stale_after_sec, due, None, ts), write


def _probe_due(
    tracks: Mapping[str, VersionTrack],
    slots: dict[str, _Slot],
    runner: TrackRunner | None,
    catalog: ResolvedCatalog,
    token: SecretToken | None,
    schedule: VersionScheduleConfig,
    ts: int,
) -> dict[str, UpstreamEvidenceWrite]:
    due = {k: t for k, t in tracks.items() if k not in slots or slots[k].due(ts)}
    if not due:
        return {}
    ordered = sorted(due, key=lambda k: (slots[k].next_due if k in slots else -1, k))
    active = runner if runner is not None else NvcheckerRunner()
    outcomes = active.probe_tracks(
        {tid: due[tid] for tid in ordered}, track_options=catalog.track_options, github_token=token
    )
    writes: dict[str, UpstreamEvidenceWrite] = {}
    for tid, track in due.items():
        slots[tid], writes[tid] = _resolve_probe(
            track, slots.get(tid), outcomes.get(tid), schedule, ts
        )
    return writes


def _source_identities(
    conn: sqlite3.Connection, plans: Mapping[int, _Plan]
) -> dict[int, SourceIdentity]:
    loaded: dict[int, SourceIdentity] = {}
    if not plans:
        return loaded
    with read_tx(conn):
        for chunk in batched(plans, SQL_CHUNK_SIZE, strict=False):
            rows = conn.execute(
                f"""
                SELECT pkg_id, fact_json FROM observation_facts
                WHERE domain = ? AND pkg_id IN ({",".join("?" * len(chunk))})
                """,
                (SPEC_DOMAIN_ID, *chunk),
            )
            for pid, raw in rows:
                plan = plans[pid]
                source = current_source_identity(
                    raw,
                    name=plan.name,
                    spec_commit=plan.spec_commit,
                    packaged_version=plan.packaged_version,
                )
                if source is not None:
                    loaded[pid] = source
    return loaded


@dataclass(frozen=True, slots=True)
class _Evaluation:
    plan: _Plan
    primary: _Slot | None
    watches: tuple[_Slot, ...]
    fingerprint: str
    expires: int
    due: int
    error: str | None
    unavailable: bool


def _fingerprint(
    plan: _Plan,
    primary: _Slot | None,
    watches: tuple[_Slot, ...],
) -> str:
    # Only materialized inputs participate. A complete outage may retain matching
    # evidence, but cannot renew it. Watch clocks are part of the stored dossier.
    return canonical_digest(
        {
            # An inventory update can precede the matching SPEC fact at the same HEAD.
            "spec": (
                (plan.spec_commit, plan.packaged_version, plan.spec_fp, plan.spec_at)
                if plan.spec_fp
                else None
            ),
            "compare": plan.policy.comparison_track,
            "label": plan.policy.track_label,
            "primary": primary.identity() if primary else None,
            "watches": [(s.identity(), s.observed_at, s.stale_at) for s in watches],
        }
    )


def _inputs(
    plan: _Plan, slots: Mapping[str, _Slot], ts: int, schedule: VersionScheduleConfig
) -> _Evaluation:
    primary = slots[plan.comparison.track_id] if plan.comparison else None
    watches = tuple(slots[t.track_id] for t in plan.watches)
    active = (primary, *watches) if primary else watches
    valid_until = [s.stale_at for s in active if not s.error and s.stale_at is not None]
    unavailable = not valid_until
    if plan.spec_expires is not None and primary and not primary.error:
        valid_until.append(plan.spec_expires)
    expires = min(valid_until, default=ts + schedule.stale_after_sec)
    error = next((f"track {s.track.track_id!r}: {s.error}" for s in active if s.error), None)
    fp = _fingerprint(plan, primary, watches)
    return _Evaluation(
        plan, primary, watches, fp, expires, min(s.next_due for s in active), error, unavailable
    )


@dataclass(slots=True)
class _Counts:
    inactive: int = 0
    revalidated: int = 0
    skipped: int = 0
    pending: int = 0
    degraded: int = 0
    failed: int = 0


def _inactive(plan: _Plan) -> ObservationWrite | None:
    state = plan.inactive_state
    if plan.check_state == state:
        return None
    return ObservationWrite.inactive(
        stream_id=plan.stream_id,
        name=plan.name,
        domain=VERSION_DOMAIN_ID,
        state=state,
        input_fingerprint=state,
        next_due_at=0,
    )


def _failed(item: _Evaluation, schedule: VersionScheduleConfig) -> ObservationWrite:
    plan = item.plan
    assert item.error is not None
    return ObservationWrite.failed(
        stream_id=plan.stream_id,
        name=plan.name,
        domain=VERSION_DOMAIN_ID,
        input_fingerprint=item.fingerprint,
        stale_after_sec=schedule.stale_after_sec,
        next_due_at=item.due,
        error=item.error,
        fallback_state=plan.inactive_state if item.primary is None else "unknown",
        in_flight=True,
        expected_spec_commit=plan.spec_commit,
    )


def _fresh(item: _Evaluation, spec: SourceIdentity | None, ts: int) -> ObservationWrite:
    plan = item.plan
    # A missing comparison must not erase an independently observed watch.
    primary = item.primary
    evidence = primary.evidence if primary and not primary.error else None
    fact = evaluate_package_version(
        plan.name,
        plan.policy,
        plan.comparison,
        spec,
        evidence,
        spec_usable=spec is not None,
        watches=tuple(s.as_watch() for s in item.watches),
    )
    return ObservationWrite.fresh(
        stream_id=plan.stream_id,
        name=plan.name,
        domain=VERSION_DOMAIN_ID,
        fact_state=fact.fact_state,
        fact_json=encode_upstream_version_fact(fact),
        input_fingerprint=item.fingerprint,
        stale_after_sec=item.expires - ts,
        next_due_at=item.due,
        error=item.error,
        in_flight=True,
        expected_spec_commit=plan.spec_commit,
    )


def _schedule_write(
    item: _Evaluation,
    attempted: bool,
    counts: _Counts,
    needed: list[_Evaluation],
    writes: list[ObservationWrite],
    schedule: VersionScheduleConfig,
    ts: int,
) -> None:
    """Defer expensive SPEC decoding until a package needs a new verdict."""
    plan = item.plan
    unchanged = (
        not attempted
        and plan.attempt_fp == item.fingerprint
        and plan.next_due == item.due
        and plan.last_error == item.error
    )
    if item.unavailable:
        if attempted:
            counts.failed += 1
        else:
            counts.pending += 1
        if not unchanged:
            writes.append(_failed(item, schedule))
    elif item.error:
        counts.degraded += 1
        if not unchanged or plan.expires != item.expires:
            needed.append(item)
    elif plan.input_fp != item.fingerprint or plan.check_state != "ok":
        needed.append(item)
    elif unchanged and plan.expires == item.expires:
        counts.skipped += 1
    else:
        counts.revalidated += 1
        writes.append(
            ObservationWrite.revalidated(
                stream_id=plan.stream_id,
                name=plan.name,
                domain=VERSION_DOMAIN_ID,
                input_fingerprint=item.fingerprint,
                stale_after_sec=item.expires - ts,
                next_due_at=item.due,
                in_flight=True,
                expected_spec_commit=plan.spec_commit,
            )
        )


def _evaluate_stream(
    conn: sqlite3.Connection,
    sid: str,
    plans: Sequence[_Plan],
    slots: Mapping[str, _Slot],
    probed: Mapping[str, UpstreamEvidenceWrite],
    schedule: VersionScheduleConfig,
    ts: int,
    writes: list[ObservationWrite],
) -> VersionCollectionSummary:
    counts = _Counts()
    needed: list[_Evaluation] = []
    touched: set[str] = set()
    for plan in plans:
        if not plan.tracks:
            counts.inactive += 1
            if inactive := _inactive(plan):
                writes.append(inactive)
            continue

        attempted = {t.track_id for t in plan.tracks if t.track_id in probed}
        touched.update(attempted)
        item = _inputs(plan, slots, ts, schedule)
        _schedule_write(item, bool(attempted), counts, needed, writes, schedule, ts)

    sources = _source_identities(conn, {i.plan.pkg_id: i.plan for i in needed if i.plan.spec_fp})
    writes.extend(_fresh(i, sources.get(i.plan.pkg_id), ts) for i in needed)
    return VersionCollectionSummary(
        stream_id=sid,
        total_packages=len(plans),
        inactive_packages=counts.inactive,
        updated_packages=len(needed),
        revalidated_packages=counts.revalidated,
        skipped_fresh_packages=counts.skipped,
        retry_pending_packages=counts.pending,
        degraded_packages=counts.degraded,
        failed_packages=counts.failed,
        probed_tracks=len(touched),
    )


def _publish_revision(
    writer: sqlite3.Connection,
    catalog: ResolvedCatalog,
    targets: tuple[str, ...],
    revision: int,
    catalog_digest: str,
    plans: Mapping[str, list[_Plan]],
    tracks: Mapping[str, VersionTrack],
    cached: Mapping[str, _Slot],
    ts: int,
) -> int:
    current = read_meta_state(writer)
    if current.revision == revision:
        return revision
    if (
        current.catalog_digest != catalog_digest
        or {sid: _plans(writer, catalog, sid, ts) for sid in targets} != plans
        or _cached_tracks(writer, tracks) != cached
    ):
        raise StalePublicationError("upstream_version inputs changed during collection; rerun")
    return current.revision


def _commit_versions(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    targets: tuple[str, ...],
    revision: int,
    catalog_digest: str,
    plans: Mapping[str, list[_Plan]],
    tracks: Mapping[str, VersionTrack],
    cached: Mapping[str, _Slot],
    writes: Sequence[ObservationWrite],
    probed: Mapping[str, UpstreamEvidenceWrite],
    ts: int,
    publish: AbstractContextManager[sqlite3.Connection] | None,
) -> ProjectionCommitResult:
    with publish or nullcontext(conn) as writer:
        pub_rev = (
            _publish_revision(
                writer, catalog, targets, revision, catalog_digest, plans, tracks, cached, ts
            )
            if publish is not None
            else revision
        )
        return commit_package_batch(
            writer,
            observations=writes,
            upstream_evidence=tuple(probed.values()),
            publication=VersionPoll(pub_rev, frozenset(sid for sid in targets if plans[sid])),
            now=ts,
        )


def collect_upstream_versions(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    runner: TrackRunner | None = None,
    *,
    stream_ids: Sequence[str] | None = None,
    github_token: SecretToken | None = None,
    schedule: VersionScheduleConfig = _DEFAULT_SCHEDULE,
    now: int | None = None,
    publish: AbstractContextManager[sqlite3.Connection] | None = None,
) -> dict[str, VersionCollectionSummary]:
    """Share each probe across the selected streams, not the package verdicts."""
    targets = tuple(catalog.streams if stream_ids is None else dict.fromkeys(stream_ids))
    ts = now_sec(now)
    try:
        with read_tx(conn):
            meta = read_meta_state(conn)
            plans = {sid: _plans(conn, catalog, sid, ts) for sid in targets}
            tracks = {t.track_id: t for group in plans.values() for p in group for t in p.tracks}
            slots = _cached_tracks(conn, tracks)
            initial_cached = dict(slots) if publish is not None else {}
            _borrow_indexes(conn, tracks, slots, schedule, ts)
        probed = _probe_due(tracks, slots, runner, catalog, github_token, schedule, ts)

        writes: list[ObservationWrite] = []
        reports = {
            sid: _evaluate_stream(conn, sid, plans[sid], slots, probed, schedule, ts, writes)
            for sid in targets
        }
        if writes or probed:
            # A single-writer pass publishes shared evidence and all consumers together.
            result = _commit_versions(
                conn,
                catalog,
                targets,
                meta.revision,
                meta.catalog_digest,
                plans,
                tracks,
                initial_cached,
                writes,
                probed,
                ts,
                publish,
            )
            for sid in {w.stream_id for w in writes}:
                reports[sid] = replace(reports[sid], commit_result=result)
        return reports
    except StalePublicationError as err:
        raise VersionCollectError(str(err)) from err


__all__ = [
    "NvcheckerRunner",
    "TrackProbeOutcome",
    "TrackRunner",
    "VersionCollectError",
    "VersionCollectionSummary",
    "VersionScheduleConfig",
    "collect_upstream_versions",
]
