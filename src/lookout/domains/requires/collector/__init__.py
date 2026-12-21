# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Local per-target direct RPM dependency evaluation and micro-batched publication."""

import hashlib
import sqlite3
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from itertools import batched
from types import MappingProxyType
from typing import Final, cast

from lookout.config import ResolvedCatalog, StreamConfig, canonical_digest
from lookout.domains.requires.models import (
    REQUIRES_DOMAIN_ID,
    DeclaredRequirement,
    ProvidedCapability,
    RequiresRelation,
    encode_requires_fact,
    evaluate_package_requires,
)
from lookout.domains.rpm_spec.models import (
    SPEC_DOMAIN_ID,
    SpecTargetStatus,
    decode_spec_outcomes,
)
from lookout.kernel import (
    DIRTY_DRAIN_BATCH_SIZE,
    ObservationWrite,
    ProjectionCommitResult,
    RequiresEval,
    StalePublicationError,
    commit_package_batch,
    drain_dirty_capabilities,
    read_meta_state,
    read_synced_head,
)
from lookout.kernel.db import SQL_CHUNK_SIZE, StorageError, now_sec, read_tx


class RequiresCollectError(RuntimeError):
    """Raised when a stream dependency evaluation pass cannot execute against catalog state."""


@dataclass(frozen=True, slots=True)
class RequiresScheduleConfig:
    """Freshness, periodic recheck, and micro-batch parameters for local dependency checks."""

    stale_after_sec: int = 86400
    recheck_interval_sec: int = 21600
    batch_size: int = 64

    def __post_init__(self) -> None:
        for field_name, val in (
            ("stale_after_sec", self.stale_after_sec),
            ("recheck_interval_sec", self.recheck_interval_sec),
            ("batch_size", self.batch_size),
        ):
            if val <= 0:
                raise ValueError(f"RequiresScheduleConfig.{field_name} must be positive")


@dataclass(frozen=True, slots=True)
class RequiresCollectionSummary:
    """Per-stream direct-dependency evaluation counters from one collection pass."""

    stream_id: str
    total_packages: int
    inactive_packages: int
    updated_packages: int
    revalidated_packages: int
    skipped_fresh_packages: int
    satisfied_packages: int
    unmet_packages: int
    unknown_packages: int
    commit_result: ProjectionCommitResult | None = None


type _Outcomes = dict[str, tuple[SpecTargetStatus, str | None]]
type _Unconfirmed = set[tuple[int, str]]


@dataclass(frozen=True, slots=True)
class _EvalPlan:
    pkg_id: int
    name: str
    spec_commit: str | None
    mode: str
    token: str
    previous: str | None
    partial: _Outcomes | None


@dataclass(slots=True)
class _PassCounters:
    inactive: int = 0
    updated: int = 0
    revalidated: int = 0
    skipped: int = 0
    satisfied: int = 0
    unmet: int = 0
    unknown: int = 0

    def record_fact_state(self, state: str | None) -> None:
        if state == "satisfied":
            self.satisfied += 1
        elif state in {"unmet", "conflict"}:
            self.unmet += 1
        elif state in {"not_applicable", "untracked"}:
            self.inactive += 1
        else:
            self.unknown += 1


class _ProviderCache:
    """Target-scoped inputs shared by batches from one inventory revision."""

    def __init__(self) -> None:
        self.loaded: set[str] = set()
        self.by_target: dict[str, dict[str, list[ProvidedCapability]]] = {}
        self.unconfirmed: _Unconfirmed = set()
        self.spec_expiry: dict[int, int] = {}
        self.capability_expiry: dict[tuple[str, str], int] = {}

    def deadline(
        self, pkg_id: int, requirements: Mapping[str, Sequence[DeclaredRequirement]], limit: int,
    ) -> int:
        # A consumer cannot vouch for a provider after its SPEC expires. Raw imports
        # have no SPEC clock; unrelated targets must not shorten this assessment.
        expires = min(limit, self.spec_expiry.get(pkg_id, limit))
        for tid, declarations in requirements.items():
            for req in declarations:
                key = (tid, req.capability_name)
                expires = min(expires, self.capability_expiry.get(key, expires))
        return expires


_DEFAULT_SCHEDULE: Final = RequiresScheduleConfig()


def _spec_mode(row: sqlite3.Row, ts: int) -> str:
    if row["spec_check"] is None:
        return "raw"
    if row["spec_check"] == "not_applicable":
        return "excluded"
    if row["spec_stale"] is None or row["spec_stale"] <= ts or row["spec_fp"] != row["attempt_fp"]:
        return "unknown"
    return str(row["spec_state"])


def _load_outcomes(
    conn: sqlite3.Connection,
    stream: StreamConfig,
    expected: Mapping[int, tuple[str, str | None]],
) -> dict[int, _Outcomes]:
    loaded: dict[int, _Outcomes] = {}
    for group in batched(expected, SQL_CHUNK_SIZE, strict=False):
        for pid, raw in conn.execute(
            f"SELECT pkg_id, fact_json FROM observation_facts WHERE domain = ? "
            f"AND pkg_id IN ({','.join('?' * len(group))})",
            (SPEC_DOMAIN_ID, *group),
        ):
            name, commit = expected[pid]
            try:
                spec = decode_spec_outcomes(raw)
            except ValueError as err:
                raise StorageError(f"invalid SPEC outcomes for {name!r}") from err
            if spec["name"] != name or (commit is not None and spec["spec_commit"] != commit):
                continue
            loaded[pid] = {
                tid: (item["status"], item.get("error"))
                for tid, item in spec["targets"].items()
                if tid in stream.targets
                and item["architecture"] == stream.targets[tid].architecture
            }
    return loaded


def _uncertain_consumers(
    conn: sqlite3.Connection, unconfirmed: _Unconfirmed
) -> dict[int, list[tuple[str, str]]]:
    # A target can fail or recover while all of its old capability rows stay unchanged.
    # Only the consumers of those retained edges need another verdict.
    affected: dict[int, list[tuple[str, str]]] = defaultdict(list)
    for group in batched(sorted({pid for pid, _ in unconfirmed}), SQL_CHUNK_SIZE, strict=False):
        rows = conn.execute(
            f"""
            SELECT DISTINCT r.pkg_id, p.pkg_id, p.target_id, pkg.name
            FROM package_capabilities p JOIN package_capabilities r
              ON r.stream_id = p.stream_id AND r.target_id = p.target_id
             AND r.capability_name = p.capability_name
            JOIN packages pkg ON pkg.pkg_id = p.pkg_id
            WHERE p.pkg_id IN ({",".join("?" * len(group))}) AND p.relation = 'provides'
              AND r.relation IN ('requires_build','requires_run')
            """,
            group,
        )
        for consumer, provider, tid, name in rows:
            if (provider, tid) in unconfirmed:
                affected[consumer].append((name, tid))
    for pairs in affected.values():
        pairs.sort()
    return affected


def _can_reuse(row: sqlite3.Row, token: str, ts: int) -> bool:
    return (
        row["req_check"] == "ok"
        and row["req_fp"].startswith(token + ":")
        and row["req_due"] > ts
        and row["req_stale"] > ts
        # On an unchanged SPEC renewal the old verdict can still be fresh here,
        # yet expire before the next poll. Recheck its provider clocks once.
        and not (
            row["spec_checked"] is not None and row["spec_checked"] > row["req_checked"]
            and row["spec_stale"] is not None and row["spec_stale"] > row["req_stale"]
        )
    )


def _classify(
    row: sqlite3.Row,
    mode: str,
    token: str,
    ts: int,
    counters: _PassCounters,
    partial: _Outcomes | None,
) -> ObservationWrite | _EvalPlan | None:
    state, fp = row["req_check"], row["req_fp"]
    disabled = mode == "disabled"
    if disabled or mode == "excluded" or (mode == "raw" and not row["edges"]):
        inactive = "untracked" if disabled else "not_applicable"
        counters.inactive += 1
        if state == inactive and (disabled or fp == token):
            counters.skipped += 1
            return None
        counters.updated += 1
        return ObservationWrite.inactive(
            stream_id=row["stream_id"],
            name=row["name"],
            domain=REQUIRES_DOMAIN_ID,
            state=inactive,
            input_fingerprint=token,
            next_due_at=0,
            retain_prior_fact=disabled,
        )

    if state == "not_applicable" and not row["edges"] and fp == token:
        counters.inactive += 1
        counters.skipped += 1
        return None
    if _can_reuse(row, token, ts):
        counters.record_fact_state(row["req_state"])
        counters.skipped += 1
        return None
    return _EvalPlan(
        row["pkg_id"],
        row["name"],
        row["spec_commit"],
        mode,
        token,
        fp if state == "ok" else None,
        partial,
    )


def _scan_stream(
    conn: sqlite3.Connection,
    stream: StreamConfig,
    catalog: ResolvedCatalog,
    ts: int,
    counters: _PassCounters,
    cache: _ProviderCache,
) -> list[_EvalPlan | ObservationWrite]:
    rows = conn.execute(
        """
        SELECT p.pkg_id, p.stream_id, p.name, p.spec_commit,
               r.fact_state req_state, r.check_state req_check, r.input_fingerprint req_fp,
               r.next_due_at req_due, r.stale_at req_stale, r.checked_at req_checked,
               s.checked_at spec_checked,
               s.fact_state spec_state, s.check_state spec_check, s.stale_at spec_stale,
               s.input_fingerprint spec_fp, s.attempt_fingerprint attempt_fp,
               CASE WHEN r.check_state = 'not_applicable' OR s.check_state IS NULL
                    THEN EXISTS (
                        SELECT 1 FROM package_capabilities c WHERE c.pkg_id = p.pkg_id
                          AND c.relation IN ('requires_build','requires_run')
                    ) ELSE 1 END edges
          FROM packages p
          LEFT JOIN observation_checks r ON r.pkg_id = p.pkg_id AND r.domain = ?
          LEFT JOIN observation_checks s ON s.pkg_id = p.pkg_id AND s.domain = ?
         WHERE p.stream_id = ? ORDER BY p.pkg_id
        """,
        (REQUIRES_DOMAIN_ID, SPEC_DOMAIN_ID, stream.stream_id),
    ).fetchall()
    modes: dict[int, str] = {}
    partial_specs: dict[int, tuple[str, str | None]] = {}
    for row in rows:
        pid = row["pkg_id"]
        modes[pid] = _spec_mode(row, ts)
        if modes[pid] in {"ok", "partial"}:
            cache.spec_expiry[pid] = row["spec_stale"]
        if modes[pid] == "partial":
            partial_specs[pid] = row["name"], row["spec_commit"]
    partials = _load_outcomes(conn, stream, partial_specs)
    for pid, mode in modes.items():
        if mode in {"unknown", "partial", "excluded"}:
            outcomes = partials.get(pid, {})
            cache.unconfirmed.update(
                (pid, tid)
                for tid in stream.targets
                if tid not in outcomes or outcomes[tid][0] != "ok"
            )
    affected = _uncertain_consumers(conn, cache.unconfirmed)
    disabled = {
        name
        for name, rules in catalog.packages.items()
        if REQUIRES_DOMAIN_ID in rules.resolve(stream.stream_id).disabled_monitors
    }
    # Recompute stored verdicts once when the interpretation of SPEC gaps changes.
    scope = canonical_digest(
        ("spec-conflict-v1", [(tid, t.architecture) for tid, t in stream.targets.items()])
    )
    pending: list[_EvalPlan | ObservationWrite] = []
    for row in rows:
        pid = row["pkg_id"]
        mode = "disabled" if row["name"] in disabled else modes[pid]
        partial = partials.get(pid)
        token = canonical_digest(
            (scope, row["spec_commit"], mode, row["spec_fp"], partial, affected.get(pid))
        )
        item = _classify(row, mode, token, ts, counters, partial)
        if item is not None:
            pending.append(item)
    return pending


def _load_batch_requirements(
    conn: sqlite3.Connection,
    pkg_ids: Sequence[int],
) -> tuple[dict[int, dict[str, list[DeclaredRequirement]]], set[str]]:
    by_pkg: dict[int, dict[str, list[DeclaredRequirement]]] = defaultdict(lambda: defaultdict(list))
    needed_caps: set[str] = set()
    for group in batched(pkg_ids, SQL_CHUNK_SIZE, strict=False):
        rows = conn.execute(
            f"""
            SELECT pkg_id, target_id, relation, capability_name, version_constraint
            FROM package_capabilities
            WHERE pkg_id IN ({",".join("?" * len(group))})
              AND relation IN ('requires_build', 'requires_run')
            ORDER BY pkg_id, target_id, relation, capability_name, version_constraint
            """,
            group,
        )
        for pkg_id, tid, rel, cap_name, vc in rows:
            by_pkg[pkg_id][tid].append(
                DeclaredRequirement(cast(RequiresRelation, rel), cap_name, vc)
            )
            needed_caps.add(cap_name)
    return by_pkg, needed_caps


def _load_providers(
    conn: sqlite3.Connection, stream_id: str, needed: set[str], cache: _ProviderCache
) -> None:
    for group in batched(needed - cache.loaded, SQL_CHUNK_SIZE, strict=False):
        rows = conn.execute(
            f"""
            SELECT c.target_id, c.capability_name, p.name, c.version_constraint, p.pkg_id
            FROM package_capabilities c JOIN packages p USING (pkg_id)
            WHERE c.stream_id = ? AND c.relation = 'provides'
              AND c.capability_name IN ({",".join("?" * len(group))})
            ORDER BY c.target_id, c.capability_name, p.name, c.version_constraint
            """,
            (stream_id, *group),
        )
        for tid, cap, name, constraint, pid in rows:
            confirmed = (pid, tid) not in cache.unconfirmed
            cache.by_target.setdefault(tid, {}).setdefault(cap, []).append(
                ProvidedCapability(name, constraint, confirmed=confirmed)
            )
            if confirmed and (expires := cache.spec_expiry.get(pid)) is not None:
                key = (tid, cap)
                previous = cache.capability_expiry.get(key, expires)
                cache.capability_expiry[key] = min(expires, previous)
        cache.loaded.update(group)


def _evaluate(
    plan: _EvalPlan,
    stream: StreamConfig,
    outcomes: _Outcomes | None,
    requirements: Mapping[str, Sequence[DeclaredRequirement]],
    cache: _ProviderCache,
    counters: _PassCounters,
    schedule: RequiresScheduleConfig,
    ts: int,
) -> ObservationWrite:
    reason = None
    if plan.mode == "raw":
        outcomes = dict.fromkeys(stream.targets, ("ok", None))
    elif plan.mode == "partial":
        outcomes = plan.partial
    if outcomes is None:
        reason = "RPM SPEC evaluation unavailable, expired or pending retry"
        outcomes = dict.fromkeys(stream.targets, ("error", reason))
    fact = evaluate_package_requires(
        plan.name,
        plan.spec_commit,
        stream.targets,
        outcomes,
        requirements,
        cache.by_target,
        package_reason=reason,
    )
    counters.record_fact_state(fact.fact_state)
    if fact.fact_state == "not_applicable":
        counters.updated += 1
        return ObservationWrite.inactive(
            stream_id=stream.stream_id,
            name=plan.name,
            domain=REQUIRES_DOMAIN_ID,
            state="not_applicable",
            input_fingerprint=plan.token,
            next_due_at=0,
        )

    expires = cache.deadline(plan.pkg_id, requirements, ts + schedule.stale_after_sec)
    due = min(expires, ts + schedule.recheck_interval_sec)
    raw = encode_requires_fact(fact)
    fp = plan.token + ":" + hashlib.sha256(raw.encode()).hexdigest()
    if plan.previous == fp:
        counters.revalidated += 1
        return ObservationWrite.revalidated(
            stream_id=stream.stream_id,
            name=plan.name,
            domain=REQUIRES_DOMAIN_ID,
            input_fingerprint=fp,
            stale_after_sec=expires - ts,
            next_due_at=due,
        )
    counters.updated += 1
    return ObservationWrite.fresh(
        stream_id=stream.stream_id,
        name=plan.name,
        domain=REQUIRES_DOMAIN_ID,
        fact_state=fact.fact_state,
        fact_json=raw,
        input_fingerprint=fp,
        stale_after_sec=expires - ts,
        next_due_at=due,
    )


def _evaluate_batch(
    conn: sqlite3.Connection,
    stream: StreamConfig,
    batch: Sequence[_EvalPlan | ObservationWrite],
    cache: _ProviderCache,
    counters: _PassCounters,
    schedule: RequiresScheduleConfig,
    ts: int,
) -> list[ObservationWrite]:
    active = [item for item in batch if isinstance(item, _EvalPlan)]
    with read_tx(conn):
        requirements, needed = _load_batch_requirements(
            conn, [p.pkg_id for p in active if p.mode in {"ok", "partial", "raw"}]
        )
        outcomes = _load_outcomes(
            conn, stream, {p.pkg_id: (p.name, p.spec_commit) for p in active if p.mode == "ok"}
        )
        _load_providers(conn, stream.stream_id, needed, cache)
    writes = [item for item in batch if isinstance(item, ObservationWrite)]
    for plan in active:
        write = _evaluate(
            plan,
            stream,
            outcomes.get(plan.pkg_id),
            requirements.get(plan.pkg_id, {}),
            cache,
            counters,
            schedule,
            ts,
        )
        writes.append(write)
    return writes


def drain_pending_requires(conn: sqlite3.Connection, *, now: int | None = None) -> int:
    """A capability cursor is database-wide, independent of the selected streams."""
    total = 0
    while scanned := drain_dirty_capabilities(conn, batch_size=DIRTY_DRAIN_BATCH_SIZE, now=now):
        total += scanned
    return total


def collect_stream_requires(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream_id: str,
    *,
    schedule: RequiresScheduleConfig = _DEFAULT_SCHEDULE,
    now: int | None = None,
) -> RequiresCollectionSummary:
    """Evaluate the last published inventory without keeping a writer lock during computation."""
    stream = catalog.streams.get(stream_id)
    if stream is None:
        raise RequiresCollectError(f"unknown stream_id {stream_id!r} in catalog")
    ts = now_sec(now)
    counters = _PassCounters()
    cache = _ProviderCache()
    projected = 0
    try:
        if read_meta_state(conn).dirty_count:
            drain_pending_requires(conn, now=ts)
        with read_tx(conn):
            read_synced_head(conn, catalog, stream_id)
            revision = read_meta_state(conn).revision
            pending = _scan_stream(conn, stream, catalog, ts, counters, cache)
        for batch in batched(pending, schedule.batch_size, strict=False):
            writes = _evaluate_batch(conn, stream, batch, cache, counters, schedule, ts)
            result = commit_package_batch(
                conn, observations=writes, publication=RequiresEval(stream_id, revision), now=ts
            )
            # Only our own publication may advance the revision behind this provider cache.
            revision += 1
            projected += result.inline_projected_count
    except StalePublicationError as err:
        raise RequiresCollectError(str(err)) from err

    return RequiresCollectionSummary(
        stream_id=stream_id,
        total_packages=counters.skipped + counters.updated + counters.revalidated,
        inactive_packages=counters.inactive,
        updated_packages=counters.updated,
        revalidated_packages=counters.revalidated,
        skipped_fresh_packages=counters.skipped,
        satisfied_packages=counters.satisfied,
        unmet_packages=counters.unmet,
        unknown_packages=counters.unknown,
        commit_result=ProjectionCommitResult(MappingProxyType({}), projected, 0, 0, 0)
        if pending
        else None,
    )


__all__ = [
    "RequiresCollectError",
    "RequiresCollectionSummary",
    "RequiresScheduleConfig",
    "collect_stream_requires",
    "drain_pending_requires",
]
