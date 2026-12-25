# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Cross-stream PyPI release metadata caching and target-scoped upgrade-impact evaluation."""

import hashlib
import sqlite3
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, replace
from itertools import batched
from typing import TYPE_CHECKING, Final

from lookout.config import (
    PackagePolicy,
    ResolvedCatalog,
    StreamConfig,
    VersionTrack,
    canonical_digest,
)
from lookout.domains.rpm_spec.models import (
    SPEC_DOMAIN_ID,
    SourceIdentity,
    current_source_identity,
    is_usable_rpm_version,
)
from lookout.domains.upstream_requirements.collector._pypi import (
    ReleaseFetchOutcome,
    fetch_pypi_release_requirements,
    open_pypi_client,
)
from lookout.domains.upstream_requirements.models import (
    UPSTREAM_REQUIREMENTS_DOMAIN_ID,
    UpstreamReleaseRequirements,
    UpstreamRequirementsFact,
    decode_release_requirements,
    encode_release_requirements,
    encode_upstream_requirements_fact,
    evaluate_upstream_requirements,
    public_pypi_version,
    pypi_subject_key,
)
from lookout.domains.upstream_version.models import (
    VERSION_DOMAIN_ID,
    decode_upstream_version_fact,
    resolve_source_release,
    track_registry_identity,
)
from lookout.kernel import (
    ObservationWrite,
    ProjectionCommitResult,
    StalePublicationError,
    UpstreamEvidenceWrite,
    UpstreamRequirementsPoll,
    commit_package_batch,
    read_meta_state,
    read_synced_head,
)
from lookout.kernel.db import SQL_CHUNK_SIZE, StorageError, now_sec, read_tx

if TYPE_CHECKING:
    import httpx2


class UpstreamRequirementsCollectError(RuntimeError):
    """Raised when an upstream_requirements pass cannot publish against current DB revision."""


@dataclass(frozen=True, slots=True)
class UpstreamRequirementsScheduleConfig:
    """Freshness and exponential backoff settings for upstream release metadata."""

    stale_after_sec: int = 14 * 86400
    poll_interval_sec: int = 7 * 86400
    retry_base_sec: int = 300
    retry_max_sec: int = 3600

    def __post_init__(self) -> None:
        for field_name, val in (
            ("stale_after_sec", self.stale_after_sec),
            ("poll_interval_sec", self.poll_interval_sec),
            ("retry_base_sec", self.retry_base_sec),
            ("retry_max_sec", self.retry_max_sec),
        ):
            if val <= 0:
                raise ValueError(
                    f"UpstreamRequirementsScheduleConfig.{field_name} must be positive"
                )

    def refresh_delay(self, key: str) -> int:
        # Spread a cold batch across later polls without extending the hard expiry.
        offset = int.from_bytes(hashlib.sha256(key.encode()).digest()[:4])
        spread = offset % (self.poll_interval_sec // 2 + 1)
        return min(self.poll_interval_sec + spread, self.stale_after_sec)

    def retry_delay(self, prior_failures: int) -> int:
        shift = min(max(0, prior_failures), 16)
        return min(self.retry_max_sec, self.retry_base_sec * (1 << shift))


@dataclass(frozen=True, slots=True)
class UpstreamRequirementsCollectionSummary:
    """Per-stream upstream_requirements evaluation counters from one collection pass."""

    stream_id: str
    total_packages: int
    tracked_packages: int
    inactive_packages: int
    updated_packages: int
    revalidated_packages: int
    skipped_fresh_packages: int
    fetched_releases: int
    degraded_packages: int = 0
    commit_result: ProjectionCommitResult | None = None


@dataclass(frozen=True, slots=True)
class _ReleaseSlot:
    release: UpstreamReleaseRequirements | None
    observed_at: int | None
    stale_at: int | None
    next_due: int
    error: str | None
    failures: int = 0
    etag: str | None = None


@dataclass(frozen=True, slots=True)
class _PkgPlan:
    stream_id: str
    name: str
    spec_commit: str | None
    input_deadlines: tuple[int, ...]
    disabled: bool
    canonical_pypi: str | None
    current_version: str | None
    target_version: str | None
    prior_check_state: str | None
    prior_fp: str | None
    prior_due: int | None
    prior_stale: int | None


@dataclass(frozen=True, slots=True)
class _StreamContext:
    stream: StreamConfig
    plans: tuple[_PkgPlan, ...]
    stream_packages: Mapping[str, str | None]
    spec_deadlines: Mapping[str, int]
    pypi_owners: Mapping[str, tuple[str, ...]]


@dataclass(slots=True)
class _Counts:
    tracked: int = 0
    inactive: int = 0
    updated: int = 0
    revalidated: int = 0
    skipped: int = 0
    degraded: int = 0


_DEFAULT_SCHEDULE: Final = UpstreamRequirementsScheduleConfig()


def _resolve_pypi_identity(
    spec: SourceIdentity,
    track: VersionTrack | None,
) -> tuple[str, str] | None:
    release, conflict = resolve_source_release(spec, None)
    if conflict:
        return None
    if release is not None:
        return (release.name, release.version) if release.ecosystem == "PyPI" else None
    if track is None or not spec.version or not is_usable_rpm_version(spec.version):
        return None
    identity = track_registry_identity(track.source, track.options)
    return (identity[1], spec.version) if identity and identity[0] == "PyPI" else None


def _resolve_upgrade_target(
    policy: PackagePolicy,
    track: VersionTrack | None,
    row: sqlite3.Row,
    project: str,
) -> str | None:
    raw = row["version_json"]
    if track is None or raw is None:
        return None
    fact = decode_upstream_version_fact(raw, expected_name=row["name"])
    candidate = fact.release_candidate(
        policy, track, spec_commit=row["spec_commit"], packaged_version=row["packaged_version"]
    )
    return candidate[1] if candidate and candidate[0] == f"PyPI:{project}" else None


def _build_stream_plans(
    rows: Iterable[sqlite3.Row],
    catalog: ResolvedCatalog,
    stream: StreamConfig,
) -> _StreamContext:
    stream_packages: dict[str, str | None] = {}
    spec_deadlines: dict[str, int] = {}
    owners_map: dict[str, list[str]] = defaultdict(list)
    plans: list[_PkgPlan] = []
    for row in rows:
        name = str(row["name"])
        spec = current_source_identity(
            row["spec_json"],
            name=name,
            spec_commit=row["spec_commit"],
            packaged_version=row["packaged_version"],
        )
        stream_packages[name] = spec.version if spec else None
        if spec and spec.version and row["s_stale"] is not None:
            spec_deadlines[name] = row["s_stale"]
        policy = catalog.policy_for(name, stream.stream_id)
        track = catalog.tracks.get(policy.comparison_track or "")
        identity = _resolve_pypi_identity(spec, track) if spec else None
        canonical_pypi, current = identity or (None, None)
        tgt_ver = None
        deadlines = [row["s_stale"]]
        if canonical_pypi is not None:
            owners_map[canonical_pypi].append(name)
            tgt_ver = _resolve_upgrade_target(policy, track, row, canonical_pypi)
            if tgt_ver:
                deadlines.append(row["v_stale"])
        plans.append(
            _PkgPlan(
                stream_id=stream.stream_id,
                name=name,
                spec_commit=row["spec_commit"],
                input_deadlines=tuple(t for t in deadlines if t is not None),
                disabled=UPSTREAM_REQUIREMENTS_DOMAIN_ID in policy.disabled_monitors,
                canonical_pypi=canonical_pypi,
                current_version=current,
                target_version=tgt_ver,
                prior_check_state=row["u_check"],
                prior_fp=row["u_fp"],
                prior_due=row["u_due"],
                prior_stale=row["u_stale"],
            )
        )
    pypi_owners = {k: tuple(sorted(v)) for k, v in owners_map.items()}
    return _StreamContext(stream, tuple(plans), stream_packages, spec_deadlines, pypi_owners)


def _load_stream_context(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream: StreamConfig,
    ts: int,
) -> _StreamContext | None:
    if read_synced_head(conn, catalog, stream.stream_id) is None:
        return None
    # Keep the full inventory for dependency lookup, but only read current candidate payloads.
    rows = conn.execute(
        """
        SELECT p.name, p.spec_commit, p.packaged_version,
               u.check_state AS u_check, u.input_fingerprint AS u_fp,
               u.next_due_at AS u_due, u.stale_at AS u_stale,
               s.stale_at AS s_stale, sf.fact_json AS spec_json,
               v.stale_at AS v_stale, vf.fact_json AS version_json
        FROM packages AS p
        LEFT JOIN observation_checks AS u ON u.pkg_id = p.pkg_id AND u.domain = ?
        LEFT JOIN observation_checks AS s ON s.pkg_id = p.pkg_id AND s.domain = ?
            AND s.observed_at IS NOT NULL AND s.input_fingerprint = s.attempt_fingerprint
            AND (s.stale_at IS NULL OR s.stale_at > ?)
        LEFT JOIN observation_facts AS sf ON sf.pkg_id = s.pkg_id AND sf.domain = s.domain
        LEFT JOIN observation_checks AS v ON v.pkg_id = s.pkg_id AND v.domain = ?
            AND v.fact_state = 'outdated' AND v.observed_at IS NOT NULL
            AND v.input_fingerprint = v.attempt_fingerprint
            AND (v.stale_at IS NULL OR v.stale_at > ?)
        LEFT JOIN observation_facts AS vf ON vf.pkg_id = v.pkg_id AND vf.domain = v.domain
        WHERE p.stream_id = ? ORDER BY p.pkg_id
        """,
        (
            UPSTREAM_REQUIREMENTS_DOMAIN_ID, SPEC_DOMAIN_ID, ts, VERSION_DOMAIN_ID, ts,
            stream.stream_id,
        ),
    )
    return _build_stream_plans(rows, catalog, stream)


def _cached_releases(
    conn: sqlite3.Connection,
    needed: Mapping[str, tuple[str, str]],
) -> dict[str, _ReleaseSlot]:
    cached: dict[str, _ReleaseSlot] = {}
    for group in batched(needed, SQL_CHUNK_SIZE, strict=False):
        rows = conn.execute(
            f"""
            SELECT subject_key, observed_at, stale_at, failure_count,
                   next_due_at, last_error, evidence_json, etag
            FROM upstream_evidence
            WHERE domain = ? AND subject_key IN ({",".join("?" * len(group))})
            """,
            (UPSTREAM_REQUIREMENTS_DOMAIN_ID, *group),
        )
        for row in rows:
            key = str(row["subject_key"])
            cname, ver = needed[key]
            release = None
            if row["evidence_json"] is not None:
                try:
                    release = decode_release_requirements(
                        row["evidence_json"], expected_name=cname, expected_version=ver
                    )
                except ValueError as err:
                    raise StorageError(f"invalid release evidence for {key!r}") from err
            cached[key] = _ReleaseSlot(
                release=release,
                observed_at=row["observed_at"],
                stale_at=row["stale_at"],
                next_due=int(row["next_due_at"]),
                error=row["last_error"],
                failures=int(row["failure_count"]),
                etag=row["etag"],
            )
    return cached


def _resolve_fetch(
    key: str,
    prior: _ReleaseSlot | None,
    outcome: ReleaseFetchOutcome,
    schedule: UpstreamRequirementsScheduleConfig,
    ts: int,
) -> tuple[_ReleaseSlot, UpstreamEvidenceWrite]:
    if outcome.release is None:
        err = outcome.error or "PyPI release metadata unavailable"
        due = ts + schedule.retry_delay(prior.failures if prior else 0)
        write = UpstreamEvidenceWrite.failed(
            domain=UPSTREAM_REQUIREMENTS_DOMAIN_ID,
            subject_key=key,
            input_fingerprint=key,
            stale_after_sec=schedule.stale_after_sec,
            next_due_at=due,
            error=err,
            retain_prior_evidence=prior is not None,
        )
        if prior is not None:
            return replace(prior, next_due=due, error=err, failures=prior.failures + 1), write
        return _ReleaseSlot(None, None, None, due, err, 1), write

    due = ts + schedule.refresh_delay(key)
    if prior is not None and prior.release == outcome.release and prior.observed_at is not None:
        write = UpstreamEvidenceWrite.revalidated(
            domain=UPSTREAM_REQUIREMENTS_DOMAIN_ID,
            subject_key=key,
            input_fingerprint=key,
            stale_after_sec=schedule.stale_after_sec,
            next_due_at=due,
            etag=outcome.etag,
        )
        observed_at = prior.observed_at
    else:
        write = UpstreamEvidenceWrite.fresh(
            domain=UPSTREAM_REQUIREMENTS_DOMAIN_ID,
            subject_key=key,
            input_fingerprint=key,
            evidence_json=encode_release_requirements(outcome.release),
            stale_after_sec=schedule.stale_after_sec,
            next_due_at=due,
            etag=outcome.etag,
        )
        observed_at = ts
    expires = ts + schedule.stale_after_sec
    return _ReleaseSlot(outcome.release, observed_at, expires, due, None, etag=outcome.etag), write


def _fetch_due_releases(
    needed: Mapping[str, tuple[str, str]],
    slots: dict[str, _ReleaseSlot],
    client: httpx2.Client | None,
    schedule: UpstreamRequirementsScheduleConfig,
    ts: int,
) -> dict[str, UpstreamEvidenceWrite]:
    due: dict[str, tuple[str, str]] = {}
    for key, pair in needed.items():
        slot = slots.get(key)
        if (
            slot is None
            or slot.next_due <= ts
            or (not slot.error and (slot.stale_at is None or slot.stale_at <= ts))
        ):
            due[key] = pair
    if not due:
        return {}
    writes: dict[str, UpstreamEvidenceWrite] = {}
    with nullcontext(client) if client is not None else open_pypi_client() as transport:
        for key in sorted(due):
            prior = slots.get(key)
            outcome = fetch_pypi_release_requirements(
                transport,
                *due[key],
                previous=prior.release if prior else None,
                etag=prior.etag if prior else None,
            )
            slots[key], writes[key] = _resolve_fetch(key, prior, outcome, schedule, ts)
    return writes


def _inactive_plan_write(plan: _PkgPlan, counts: _Counts) -> ObservationWrite | None:
    counts.inactive += 1
    state = "untracked" if plan.disabled else "not_applicable"
    if plan.prior_check_state == state and (plan.disabled or plan.prior_fp == state):
        counts.skipped += 1
        return None
    counts.updated += 1
    return ObservationWrite.inactive(
        stream_id=plan.stream_id,
        name=plan.name,
        domain=UPSTREAM_REQUIREMENTS_DOMAIN_ID,
        state=state,
        input_fingerprint=state,
        next_due_at=0,
        retain_prior_fact=plan.disabled,
    )


def _needs_python_version(slot: _ReleaseSlot) -> bool:
    # A false marker removes the row, but the Python version that excluded it still matters.
    if slot.error or slot.release is None:
        return False
    return any(
        clause.marker
        and ("python_version" in clause.marker or "python_full_version" in clause.marker)
        for clause in slot.release.clauses
    )


def _release_deadline(
    plan: _PkgPlan,
    slots: Sequence[_ReleaseSlot],
    fact: UpstreamRequirementsFact,
    spec_deadlines: Mapping[str, int],
    python_package: str | None,
) -> int | None:
    # Failed fetches have retry deadlines; local builds expire with their SPEC inputs.
    valid = [slot.stale_at for slot in slots if not slot.error and slot.stale_at is not None]
    if slots and not valid:
        return None
    providers = {
        row.mapped_package
        for scope in (fact.current, fact.upgrade)
        for row in scope.assessments
        if row.mapped_package is not None
    }
    if python_package and any(_needs_python_version(slot) for slot in slots):
        providers.add(python_package)
    valid.extend(spec_deadlines[p] for p in providers if p in spec_deadlines)
    return min((*plan.input_deadlines, *valid), default=None)


def _plan_observation_write(
    plan: _PkgPlan,
    fact: UpstreamRequirementsFact,
    target_scope: tuple[tuple[str, str], ...],
    active_slots: Sequence[_ReleaseSlot],
    expires: int | None,
    ts: int,
    counts: _Counts,
) -> ObservationWrite | None:
    fact_json = encode_upstream_requirements_fact(fact)
    # Check times control scheduling, not the identity of a local decision.
    fp = canonical_digest((target_scope, hashlib.sha256(fact_json.encode()).hexdigest()))
    deadlines = [s.next_due for s in active_slots]
    if expires is not None:
        deadlines.append(expires)
    next_due = min(deadlines, default=0)
    stale_after = expires - ts if expires is not None else 0
    error = (
        " · ".join(
            f"{role}: {scope.note}"
            for role, scope in (("Current", fact.current), ("Candidate", fact.upgrade))
            if scope.status == "error"
        )
        or None
    )
    if error:
        counts.degraded += 1
    unchanged = plan.prior_fp == fp and plan.prior_check_state == ("degraded" if error else "ok")
    if unchanged and plan.prior_due == next_due and plan.prior_stale == expires:
        counts.skipped += 1
        return None
    if unchanged and error is None:
        counts.revalidated += 1
        return ObservationWrite.revalidated(
            stream_id=plan.stream_id,
            name=plan.name,
            domain=UPSTREAM_REQUIREMENTS_DOMAIN_ID,
            input_fingerprint=fp,
            stale_after_sec=stale_after,
            next_due_at=next_due,
        )
    counts.updated += 1
    return ObservationWrite.fresh(
        stream_id=plan.stream_id,
        name=plan.name,
        domain=UPSTREAM_REQUIREMENTS_DOMAIN_ID,
        fact_state=fact.fact_state,
        fact_json=fact_json,
        error=error,
        input_fingerprint=fp,
        stale_after_sec=stale_after,
        next_due_at=next_due,
    )


def _evaluate_active_plan(
    plan: _PkgPlan,
    ctx: _StreamContext,
    catalog: ResolvedCatalog,
    target_scope: tuple[tuple[str, str], ...],
    slots: Mapping[str, _ReleaseSlot],
    fetched: Mapping[str, UpstreamEvidenceWrite],
    ts: int,
    counts: _Counts,
    touched: set[str],
) -> ObservationWrite | None:
    assert plan.canonical_pypi is not None and plan.current_version is not None
    counts.tracked += 1
    cur_key = pypi_subject_key(plan.canonical_pypi, plan.current_version)
    tgt_key = (
        pypi_subject_key(plan.canonical_pypi, plan.target_version)
        if plan.target_version is not None
        else None
    )
    cur_slot = slots.get(cur_key)
    tgt_slot = slots.get(tgt_key) if tgt_key is not None else None
    touched.update(k for k in (cur_key, tgt_key) if k is not None and k in fetched)

    fact = evaluate_upstream_requirements(
        plan.name,
        plan.spec_commit,
        ecosystem="PyPI",
        upstream_name=plan.canonical_pypi,
        current_version=plan.current_version,
        target_version=plan.target_version,
        current_release=cur_slot.release if cur_slot else None,
        target_release=tgt_slot.release if tgt_slot else None,
        stream_targets=ctx.stream.targets,
        dependencies=catalog.dependencies,
        stream_packages=ctx.stream_packages,
        pypi_owners=ctx.pypi_owners,
        current_error=cur_slot.error if cur_slot else None,
        target_error=tgt_slot.error if tgt_slot else None,
    )
    active_slots = tuple(slot for slot in (cur_slot, tgt_slot) if slot is not None)
    expires = _release_deadline(
        plan, active_slots, fact, ctx.spec_deadlines, catalog.dependencies.packages.get("python")
    )
    return _plan_observation_write(
        plan, fact, target_scope, active_slots, expires, ts, counts
    )


def _evaluate_stream(
    ctx: _StreamContext,
    catalog: ResolvedCatalog,
    slots: Mapping[str, _ReleaseSlot],
    fetched: Mapping[str, UpstreamEvidenceWrite],
    ts: int,
    writes: list[ObservationWrite],
) -> UpstreamRequirementsCollectionSummary:
    counts = _Counts()
    touched: set[str] = set()
    target_scope = tuple((tid, t.architecture) for tid, t in ctx.stream.targets.items())

    for plan in ctx.plans:
        if plan.disabled or plan.canonical_pypi is None or plan.current_version is None:
            write = _inactive_plan_write(plan, counts)
        else:
            write = _evaluate_active_plan(
                plan, ctx, catalog, target_scope, slots, fetched, ts, counts, touched
            )
        if write is not None:
            writes.append(write)

    return UpstreamRequirementsCollectionSummary(
        stream_id=ctx.stream.stream_id,
        total_packages=len(ctx.plans),
        tracked_packages=counts.tracked,
        inactive_packages=counts.inactive,
        updated_packages=counts.updated,
        revalidated_packages=counts.revalidated,
        skipped_fresh_packages=counts.skipped,
        fetched_releases=len(touched),
        degraded_packages=counts.degraded,
    )


def _collect_needed_releases(
    contexts: Mapping[str, _StreamContext],
) -> dict[str, tuple[str, str]]:
    needed: dict[str, tuple[str, str]] = {}
    for ctx in contexts.values():
        for plan in ctx.plans:
            if plan.disabled or plan.canonical_pypi is None or plan.current_version is None:
                continue
            for version in (plan.current_version, plan.target_version):
                if version is not None and public_pypi_version(version) is not None:
                    key = pypi_subject_key(plan.canonical_pypi, version)
                    needed[key] = (plan.canonical_pypi, version)
    return needed


def _load_contexts(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    targets: tuple[str, ...],
    ts: int,
) -> dict[str, _StreamContext]:
    contexts: dict[str, _StreamContext] = {}
    for sid in targets:
        stream = catalog.streams.get(sid)
        if stream is None:
            raise UpstreamRequirementsCollectError(f"unknown stream_id {sid!r} in catalog")
        ctx = _load_stream_context(conn, catalog, stream, ts)
        if ctx is not None:
            contexts[sid] = ctx
    return contexts


def _publish_revision(
    writer: sqlite3.Connection,
    catalog: ResolvedCatalog,
    targets: tuple[str, ...],
    revision: int,
    catalog_digest: str,
    contexts: Mapping[str, _StreamContext],
    needed: Mapping[str, tuple[str, str]],
    cached: Mapping[str, _ReleaseSlot],
    ts: int,
) -> int:
    current = read_meta_state(writer)
    if current.revision == revision:
        return revision
    if (
        current.catalog_digest != catalog_digest
        or _load_contexts(writer, catalog, targets, ts) != contexts
        or _cached_releases(writer, needed) != cached
    ):
        raise StalePublicationError("upstream_requirements inputs changed during collection; rerun")
    return current.revision


def collect_upstream_requirements(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    client: httpx2.Client | None = None,
    *,
    stream_ids: Sequence[str] | None = None,
    schedule: UpstreamRequirementsScheduleConfig = _DEFAULT_SCHEDULE,
    now: int | None = None,
    publish: AbstractContextManager[sqlite3.Connection] | None = None,
) -> dict[str, UpstreamRequirementsCollectionSummary]:
    """Share exact-release PyPI fetches across streams and evaluate per-target upgrade impact."""
    targets = tuple(catalog.streams if stream_ids is None else dict.fromkeys(stream_ids))
    ts = now_sec(now)
    try:
        with read_tx(conn):
            meta = read_meta_state(conn)
            contexts = _load_contexts(conn, catalog, targets, ts)
            needed = _collect_needed_releases(contexts)
            slots = _cached_releases(conn, needed)
            initial_cached = dict(slots) if publish is not None else {}

        fetched = _fetch_due_releases(needed, slots, client, schedule, ts)
        writes: list[ObservationWrite] = []
        reports = {
            sid: (
                _evaluate_stream(contexts[sid], catalog, slots, fetched, ts, writes)
                if sid in contexts
                else UpstreamRequirementsCollectionSummary(sid, 0, 0, 0, 0, 0, 0, 0)
            )
            for sid in targets
        }
        if writes or fetched:
            with publish or nullcontext(conn) as writer:
                pub_rev = (
                    _publish_revision(
                        writer,
                        catalog,
                        targets,
                        meta.revision,
                        meta.catalog_digest,
                        contexts,
                        needed,
                        initial_cached,
                        ts,
                    )
                    if publish is not None
                    else meta.revision
                )
                result = commit_package_batch(
                    writer,
                    observations=writes,
                    upstream_evidence=tuple(fetched.values()),
                    publication=UpstreamRequirementsPoll(pub_rev, frozenset(contexts)),
                    now=ts,
                )
            for sid in {w.stream_id for w in writes}:
                reports[sid] = replace(reports[sid], commit_result=result)
        return reports
    except StalePublicationError as err:
        raise UpstreamRequirementsCollectError(str(err)) from err


__all__ = [
    "ReleaseFetchOutcome",
    "UpstreamRequirementsCollectError",
    "UpstreamRequirementsCollectionSummary",
    "UpstreamRequirementsScheduleConfig",
    "collect_upstream_requirements",
]
