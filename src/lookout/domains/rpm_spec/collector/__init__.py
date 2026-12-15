# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Incremental Git SPEC planner, multi-target sandbox evaluator, and SQLite WAL publisher."""

import concurrent.futures
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final

from lookout.config import ResolvedCatalog, StreamConfig
from lookout.config._common import ConfigValue, canonical_digest
from lookout.domains.rpm_spec.collector._git import (
    REGULAR_GIT_MODES,
    PackageTree,
    SpecCollectError,
    TreeEntry,
    batch_read_blobs,
    fetch_stream_repo,
    is_commit_ancestor,
    parse_git_log_stream,
    query_git_changelogs,
    resolve_branch_commit,
    scan_specs_tree,
)
from lookout.domains.rpm_spec.models import (
    SPEC_DOMAIN_ID,
    SpecChangelogEntry,
    SpecFact,
    SpecFactState,
    SpecFileRef,
    TargetSpecSummary,
    detect_bundling_signals,
    encode_spec_fact,
    extract_cve_ids,
    extract_patch_header_cves,
    extract_spec_changelog_cves,
    is_usable_rpm_version,
    location_basename,
)
from lookout.kernel.db import now_sec, read_tx
from lookout.kernel.evidence import ObservationWrite
from lookout.kernel.inventory import CapabilitySpec, PackageSourceWrite
from lookout.kernel.projection import ProjectionCommitResult, commit_package_batch
from lookout.kernel.sandbox import (
    MAX_LOCAL_SOURCES,
    MAX_MACRO_FILES,
    MAX_MACRO_TOTAL_BYTES,
    LocalSourceInput,
    MacroInput,
    SandboxError,
    SandboxInputError,
    SandboxPool,
    SandboxTarget,
    SpecEvalRequest,
    SpecEvalResult,
    TargetSpecEvaluation,
    TargetSpecFailure,
    TargetSpecNotApplicable,
)

SPEC_COLLECTOR_VERSION: Final[int] = 1
_MAX_CHANGELOG_PATHSPECS: Final[int] = 256
_BOOTSTRAP_CHECK_STUB_RE: Final[re.Pattern[bytes]] = re.compile(
    rb"(?m)^(%buildsystem_\w+_check\([^\n)]*\)[ \t]+)%nil[ \t]*$"
)


@dataclass(frozen=True, slots=True)
class SpecScheduleConfig:
    """Freshness TTL, healthy revalidation cadence, exponential backoff, and log depth."""

    stale_after_sec: int = 3600
    recheck_interval_sec: int = 1800
    retry_base_sec: int = 300
    retry_max_sec: int = 3600
    changelog_limit: int = 20

    def __post_init__(self) -> None:
        if self.stale_after_sec <= 0 or self.recheck_interval_sec <= 0:
            raise SpecCollectError("stale_after_sec and recheck_interval_sec must be positive")
        if self.retry_base_sec <= 0 or self.retry_max_sec < self.retry_base_sec:
            raise SpecCollectError("retry_base_sec must be positive and <= retry_max_sec")
        if not 0 <= self.changelog_limit <= 200:
            raise SpecCollectError("changelog_limit must be between 0 and 200")

    def retry_delay(self, prior_failures: int) -> int:
        """Compute bounded exponential retry delay from prior consecutive failure count."""
        exponent = min(max(0, prior_failures), 8)
        return min(self.retry_max_sec, self.retry_base_sec * (1 << exponent))


DEFAULT_SPEC_SCHEDULE: Final[SpecScheduleConfig] = SpecScheduleConfig()


@dataclass(frozen=True, slots=True)
class SpecCollectionSummary:
    """Telemetry and storage commit summary for one stream SPEC collection run."""

    stream_id: str
    head_commit: str
    previous_head_commit: str | None
    authoritative_packages: int
    evaluated_packages: int
    revalidated_packages: int
    skipped_fresh_packages: int
    failed_packages: int
    partial_packages: int
    pruned_packages: int
    commit_result: ProjectionCommitResult | None


@dataclass(frozen=True, slots=True)
class _StoredPkgState:
    spec_commit: str | None
    check_state: str | None
    fact_state: str | None
    attempt_fingerprint: str | None
    failure_count: int
    next_due_at: int | None


@dataclass(frozen=True, slots=True)
class _EvalCandidate:
    name: str
    tree: PackageTree
    input_fingerprint: str
    local_sources: tuple[str, ...]
    config_error: str | None
    existing: _StoredPkgState | None


@dataclass(frozen=True, slots=True)
class _TargetOutcomes:
    succeeded: Mapping[str, TargetSpecEvaluation]
    summaries: Mapping[str, TargetSpecSummary]

    @property
    def resolved_targets(self) -> frozenset[str]:
        """Targets positively evaluated as 'ok' or 'not_applicable'."""
        return frozenset(
            tid for tid, s in self.summaries.items() if s.status in ("ok", "not_applicable")
        )

    @property
    def first_error(self) -> str | None:
        return next(
            (
                s.error or "native SPEC parse failed"
                for s in self.summaries.values()
                if s.status == "error"
            ),
            None,
        )


@dataclass(frozen=True, slots=True)
class _SucceededEval:
    cand: _EvalCandidate
    spec_bytes: bytes
    eval_res: SpecEvalResult
    outcomes: _TargetOutcomes


@dataclass(frozen=True, slots=True)
class _SyncRun:
    repo_dir: Path
    stream: StreamConfig
    head_commit: str
    env_digest: str
    history_rewritten: bool
    sandbox_targets: tuple[SandboxTarget, ...]
    stream_macros: tuple[MacroInput, ...]
    schedule: SpecScheduleConfig
    ts: int
    git_bin: str


def _prepare_macro_bytes(filename: str, raw: bytes) -> bytes:
    if filename.startswith("macros.aaa-"):
        return _BOOTSTRAP_CHECK_STUB_RE.sub(rb"\1: __lookout_unresolved_check__", raw)
    return raw


def load_stream_macros(
    repo_dir: Path,
    macro_packages: Sequence[str],
    all_dir_entries: Mapping[str, tuple[TreeEntry, ...]],
    *,
    git_bin: str = "git",
) -> tuple[MacroInput, ...]:
    """Load and hash-verify every macro file declared by stream.spec_macro_packages."""
    if not macro_packages:
        return ()
    macro_specs: list[tuple[str, str, str]] = []
    for pkg_name in macro_packages:
        dir_entries = all_dir_entries.get(pkg_name)
        if dir_entries is None:
            raise SpecCollectError(f"configured spec_macro_packages {pkg_name!r} is missing")
        for entry in dir_entries:
            if "/" in entry.rel_path or not entry.rel_path.startswith("macros"):
                continue
            if entry.mode not in REGULAR_GIT_MODES or entry.obj_type != "blob":
                raise SpecCollectError("SPEC macro file must be a regular Git blob")
            macro_specs.append((f"SPECS/{pkg_name}/{entry.rel_path}", entry.rel_path, entry.oid))

    if len(macro_specs) > MAX_MACRO_FILES:
        raise SpecCollectError("stream macro files exceed MAX_MACRO_FILES")
    blobs, oversized = batch_read_blobs(
        repo_dir, [oid for _, _, oid in macro_specs], git_bin=git_bin
    )
    if oversized:
        raise SpecCollectError("SPEC macro file exceeds MAX_SPEC_BYTES")

    macros: list[MacroInput] = []
    total_bytes = 0
    for full_path, filename, oid in macro_specs:
        raw = blobs.get(oid)
        if raw is None:
            raise SpecCollectError("SPEC macro blob unavailable")
        prepared = _prepare_macro_bytes(filename, raw)
        total_bytes += len(prepared)
        if total_bytes > MAX_MACRO_TOTAL_BYTES:
            raise SpecCollectError("stream macro files exceed MAX_MACRO_TOTAL_BYTES")
        macros.append(MacroInput(path=full_path, content=prepared))
    return tuple(macros)


def _build_sandbox_targets(
    stream: StreamConfig,
    target_macros: Mapping[str, Mapping[str, str]] | None,
) -> tuple[SandboxTarget, ...]:
    cleaned_overrides: dict[str, Mapping[str, str]] = {}
    if target_macros is not None:
        for raw_tid, macros in target_macros.items():
            tid = raw_tid.strip()
            if tid in cleaned_overrides:
                raise SpecCollectError("duplicate target_id after normalization in target_macros")
            if tid not in stream.targets:
                raise SpecCollectError(f"unknown target_id {raw_tid!r} in target_macros")
            cleaned_overrides[tid] = macros
    try:
        return tuple(
            SandboxTarget(t.target_id, t.architecture, cleaned_overrides.get(t.target_id, {}))
            for t in stream.targets.values()
        )
    except SandboxInputError as err:
        raise SpecCollectError(str(err)) from err


def _is_valid_flat_source_name(name: str) -> bool:
    return (
        bool(name) and name not in (".", "..") and not any(c in name for c in ("/", "\\", "\x00"))
    )


def _extract_configured_local_sources(
    monitor_cfg: Mapping[str, ConfigValue] | None,
) -> tuple[tuple[str, ...] | None, str | None]:
    if monitor_cfg is None or "local_sources" not in monitor_cfg:
        return (), None
    raw_val = monitor_cfg["local_sources"]
    if not isinstance(raw_val, tuple) or len(raw_val) > MAX_LOCAL_SOURCES:
        return None, "configured local_sources must be a list within MAX_LOCAL_SOURCES"
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_val:
        if not isinstance(item, str):
            return None, "configured local_sources entries must be strings"
        name = item.strip()
        if not _is_valid_flat_source_name(name) or name in seen:
            return None, "configured local_sources requires unique flat filenames"
        seen.add(name)
        cleaned.append(name)
    return tuple(cleaned), None


def _compute_env_digest(
    sandbox: SandboxPool,
    sandbox_targets: Sequence[SandboxTarget],
    macros: Sequence[MacroInput],
) -> str:
    return canonical_digest(
        {
            "collector_version": SPEC_COLLECTOR_VERSION,
            "backend": sandbox.config.backend,
            "strict_confinement": sandbox.config.strict_confinement,
            "targets": [
                {"target_id": t.target_id, "architecture": t.architecture, "macros": dict(t.macros)}
                for t in sandbox_targets
            ],
            "macros": [{"path": m.path, "sha256": m.sha256} for m in macros],
        }
    )[:32]


def _compute_pkg_fingerprint(
    env_digest: str,
    tree: PackageTree,
    local_sources: tuple[str, ...] | None,
    config_error: str | None,
) -> str:
    spec_pair = None if tree.spec_entry is None else [tree.spec_entry.rel_path, tree.spec_entry.oid]
    return canonical_digest(
        {
            "env": env_digest,
            "spec": spec_pair,
            "invalid": tree.invalid_spec_reason,
            "entries": [[e.rel_path, e.mode, e.oid] for e in tree.entries],
            "local_sources": list(local_sources) if local_sources is not None else None,
            "config_error": config_error,
        }
    )[:32]


def _read_existing_stream_state(
    conn: sqlite3.Connection,
    stream_id: str,
) -> tuple[str | None, dict[str, _StoredPkgState]]:
    """Read lightweight scheduling state without loading multi-KB fact_json overflow pages."""
    with read_tx(conn):
        stream_row = conn.execute(
            "SELECT git_head_commit FROM streams WHERE stream_id = ?", (stream_id,)
        ).fetchone()
        if stream_row is None:
            raise SpecCollectError(
                f"stream {stream_id!r} is not synced in SQLite; call sync_catalog_streams first"
            )
        prior_head = (
            None if stream_row["git_head_commit"] is None else str(stream_row["git_head_commit"])
        )
        rows = conn.execute(
            """
            SELECT p.name, p.spec_commit,
                   o.check_state, o.fact_state, o.attempt_fingerprint,
                   o.failure_count, o.next_due_at
            FROM packages AS p
            LEFT JOIN observations AS o
              ON o.pkg_id = p.pkg_id AND o.domain = 'rpm_spec'
            WHERE p.stream_id = ?
            """,
            (stream_id,),
        ).fetchall()

    stored = {
        str(r["name"]): _StoredPkgState(
            spec_commit=None if r["spec_commit"] is None else str(r["spec_commit"]),
            check_state=None if r["check_state"] is None else str(r["check_state"]),
            fact_state=None if r["fact_state"] is None else str(r["fact_state"]),
            attempt_fingerprint=(
                None if r["attempt_fingerprint"] is None else str(r["attempt_fingerprint"])
            ),
            failure_count=0 if r["failure_count"] is None else int(r["failure_count"]),
            next_due_at=None if r["next_due_at"] is None else int(r["next_due_at"]),
        )
        for r in rows
    }
    return prior_head, stored


def _decide_candidate_action(
    run: _SyncRun,
    pkg_fp: str,
    existing: _StoredPkgState | None,
) -> str:
    if (
        existing is None
        or existing.check_state is None
        or existing.next_due_at is None
        or existing.attempt_fingerprint != pkg_fp
    ):
        return "evaluate"
    if (
        run.history_rewritten
        and existing.spec_commit is not None
        and not is_commit_ancestor(
            run.repo_dir, existing.spec_commit, run.head_commit, git_bin=run.git_bin
        )
    ):
        return "evaluate"
    if run.ts < existing.next_due_at:
        return "skip"
    if existing.check_state == "not_applicable":
        return "refresh_not_applicable"
    if existing.check_state == "ok" and existing.fact_state == "ok":
        return "revalidate"
    return "evaluate"


def _plan_stream_candidates(
    run: _SyncRun,
    catalog: ResolvedCatalog,
    pkg_trees: Mapping[str, PackageTree],
    stored: Mapping[str, _StoredPkgState],
) -> tuple[list[_EvalCandidate], list[ObservationWrite], int]:
    to_evaluate: list[_EvalCandidate] = []
    refreshed_obs: list[ObservationWrite] = []
    skipped_fresh = 0

    for pkg_name, pkg_tree in pkg_trees.items():
        policy = catalog.policy_for(pkg_name, run.stream.stream_id)
        local_sources, cfg_err = _extract_configured_local_sources(
            policy.monitors.get(SPEC_DOMAIN_ID)
        )
        pkg_fp = _compute_pkg_fingerprint(run.env_digest, pkg_tree, local_sources, cfg_err)
        existing = stored.get(pkg_name)
        action = _decide_candidate_action(run, pkg_fp, existing)
        if action == "evaluate":
            to_evaluate.append(
                _EvalCandidate(pkg_name, pkg_tree, pkg_fp, local_sources or (), cfg_err, existing)
            )
        elif action == "revalidate":
            refreshed_obs.append(
                ObservationWrite.revalidated(
                    stream_id=run.stream.stream_id,
                    name=pkg_name,
                    domain=SPEC_DOMAIN_ID,
                    input_fingerprint=pkg_fp,
                    stale_after_sec=run.schedule.stale_after_sec,
                    next_due_at=run.ts + run.schedule.recheck_interval_sec,
                )
            )
        elif action == "refresh_not_applicable":
            refreshed_obs.append(
                ObservationWrite.inactive(
                    stream_id=run.stream.stream_id,
                    name=pkg_name,
                    domain=SPEC_DOMAIN_ID,
                    state="not_applicable",
                    input_fingerprint=pkg_fp,
                    next_due_at=run.ts + run.schedule.recheck_interval_sec,
                )
            )
        else:
            skipped_fresh += 1
    return to_evaluate, refreshed_obs, skipped_fresh


def _resolve_succeeded_changelogs(
    run: _SyncRun,
    succeeded_items: Sequence[_SucceededEval],
    *,
    authoritative_count: int,
) -> tuple[dict[str, tuple[SpecChangelogEntry, ...]] | None, str | None]:
    """Query authoritative per-package Git history or surface a degraded history error."""
    limit = run.schedule.changelog_limit
    if limit <= 0 or not succeeded_items:
        return {}, None
    use_paths = (
        len(succeeded_items) <= _MAX_CHANGELOG_PATHSPECS
        and len(succeeded_items) * 2 <= authoritative_count
    )
    names = [item.cand.name for item in succeeded_items] if use_paths else None
    try:
        return (
            query_git_changelogs(
                run.repo_dir, run.head_commit, limit, names=names, git_bin=run.git_bin
            ),
            None,
        )
    except SpecCollectError as err:
        return None, str(err)


def _build_eval_request_for_candidate(
    run: _SyncRun,
    cand: _EvalCandidate,
    blobs: Mapping[str, bytes],
    oversized: set[str],
) -> tuple[SpecEvalRequest | None, str | None]:
    if cand.config_error is not None:
        return None, cand.config_error
    if cand.tree.invalid_spec_reason is not None or cand.tree.spec_entry is None:
        return None, cand.tree.invalid_spec_reason or "SPEC not found in clone"
    spec_oid = cand.tree.spec_entry.oid
    if spec_oid in oversized:
        return None, "SPEC file exceeds MAX_SPEC_BYTES"
    spec_bytes = blobs.get(spec_oid)
    if spec_bytes is None:
        return None, "SPEC blob unavailable"

    local_inputs: list[LocalSourceInput] = []
    for filename in cand.local_sources:
        entry = cand.tree.by_rel_path.get(filename)
        if entry is None or entry.mode not in REGULAR_GIT_MODES or entry.obj_type != "blob":
            return None, "configured local SPEC source is not a regular Git file"
        if entry.oid in oversized or entry.oid not in blobs:
            return None, "configured local SPEC source unavailable or exceeds MAX_SPEC_BYTES"
        local_inputs.append(LocalSourceInput(filename=filename, content=blobs[entry.oid]))

    try:
        req = SpecEvalRequest(
            spec_bytes, run.sandbox_targets, run.stream_macros, tuple(local_inputs)
        )
    except SandboxInputError as err:
        return None, str(err)
    return req, None


def _prepare_candidate_requests(
    run: _SyncRun,
    candidates: Sequence[_EvalCandidate],
) -> tuple[list[tuple[_EvalCandidate, SpecEvalRequest]], list[tuple[_EvalCandidate, str]]]:
    needed_oids: list[str] = []
    for cand in candidates:
        if cand.config_error is None and cand.tree.spec_entry is not None:
            needed_oids.append(cand.tree.spec_entry.oid)
            for fname in cand.local_sources:
                loc = cand.tree.by_rel_path.get(fname)
                if loc is not None and loc.obj_type == "blob":
                    needed_oids.append(loc.oid)

    blobs, oversized = batch_read_blobs(run.repo_dir, needed_oids, git_bin=run.git_bin)
    prepared: list[tuple[_EvalCandidate, SpecEvalRequest]] = []
    pre_failed: list[tuple[_EvalCandidate, str]] = []
    for cand in candidates:
        req, err = _build_eval_request_for_candidate(run, cand, blobs, oversized)
        if req is not None:
            prepared.append((cand, req))
        else:
            pre_failed.append((cand, err or "SPEC input validation failed"))
    return prepared, pre_failed


def _evaluate_requests(
    sandbox: SandboxPool,
    prepared: Sequence[tuple[_EvalCandidate, SpecEvalRequest]],
) -> list[tuple[_EvalCandidate, SpecEvalRequest, SpecEvalResult | str]]:
    if not prepared:
        return []

    def _run_one(req: SpecEvalRequest) -> SpecEvalResult | str:
        try:
            return sandbox.evaluate(req)
        except SandboxInputError as err:
            return str(err)
        except SandboxError as err:
            raise SpecCollectError(str(err)) from err

    workers = min(sandbox.config.max_workers, len(prepared))
    if workers <= 1:
        return [(cand, req, _run_one(req)) for cand, req in prepared]
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="rpm-spec-eval"
    ) as pool:
        futs = [(cand, req, pool.submit(_run_one, req)) for cand, req in prepared]
        return [(cand, req, fut.result()) for cand, req, fut in futs]


def _regular_blob_entry(tree: PackageTree, filename: str) -> TreeEntry | None:
    entry = tree.by_rel_path.get(filename)
    if entry is not None and entry.mode in REGULAR_GIT_MODES and entry.obj_type == "blob":
        return entry
    return None


def _collect_succeeded_patch_oids(succeeded_items: Sequence[_SucceededEval]) -> list[str]:
    oids: list[str] = []
    for item in succeeded_items:
        for out in item.outcomes.succeeded.values():
            for patch in out.patches:
                entry = _regular_blob_entry(item.cand.tree, location_basename(patch.location))
                if entry is not None:
                    oids.append(entry.oid)
    return oids


def _count_relations(eval_out: TargetSpecEvaluation) -> tuple[int, int, int]:
    counts = {"provides": 0, "requires_build": 0, "requires_run": 0}
    for cap in eval_out.capabilities:
        counts[cap.relation] += 1
    return counts["provides"], counts["requires_build"], counts["requires_run"]


def _summarize_target_outcomes(
    stream: StreamConfig,
    eval_res: SpecEvalResult,
) -> _TargetOutcomes:
    succeeded: dict[str, TargetSpecEvaluation] = {}
    summaries: dict[str, TargetSpecSummary] = {}

    for tid, target_cfg in stream.targets.items():
        outcome = eval_res.targets.get(tid)
        if isinstance(outcome, TargetSpecNotApplicable):
            summaries[tid] = TargetSpecSummary(
                target_id=tid,
                architecture=outcome.architecture,
                status="not_applicable",
            )
        elif (
            isinstance(outcome, TargetSpecEvaluation)
            and outcome.name
            and is_usable_rpm_version(outcome.version)
        ):
            succeeded[tid] = outcome
            prov_c, req_b_c, req_r_c = _count_relations(outcome)
            summaries[tid] = TargetSpecSummary(
                target_id=tid,
                architecture=outcome.architecture,
                status="ok",
                version=outcome.version,
                release=outcome.release,
                buildsystem=outcome.buildsystem,
                check_state=outcome.check_state,
                check_excerpt=outcome.check_excerpt,
                patches=tuple(SpecFileRef(p.number, p.location) for p in outcome.patches),
                subpackages=outcome.subpackages,
                provides_count=prov_c,
                requires_build_count=req_b_c,
                requires_run_count=req_r_c,
            )
        else:
            err_text = (
                outcome.error
                if isinstance(outcome, TargetSpecFailure)
                else "unresolved RPM Name or Version"
            )
            summaries[tid] = TargetSpecSummary(
                target_id=tid, architecture=target_cfg.architecture, status="error", error=err_text
            )
    return _TargetOutcomes(MappingProxyType(succeeded), MappingProxyType(summaries))


def _extract_active_patch_cves(
    tree: PackageTree,
    succeeded: Mapping[str, TargetSpecEvaluation],
    patch_blobs: Mapping[str, bytes],
) -> set[str]:
    found: set[str] = set()
    for out in succeeded.values():
        for patch in out.patches:
            found.update(extract_cve_ids(patch.location))
            p_entry = _regular_blob_entry(tree, location_basename(patch.location))
            if p_entry is not None and p_entry.oid in patch_blobs:
                found.update(extract_patch_header_cves(patch_blobs[p_entry.oid]))
    return found


def _collect_target_artifacts(
    succeeded: Mapping[str, TargetSpecEvaluation],
) -> tuple[tuple[CapabilitySpec, ...], tuple[str, ...], tuple[SpecFileRef, ...]]:
    all_caps: list[CapabilitySpec] = []
    subpackages_union: set[str] = set()
    sources_union: set[tuple[int, str]] = set()
    for tid, out in succeeded.items():
        subpackages_union.update(out.subpackages)
        for src_file in out.sources:
            sources_union.add((src_file.number, src_file.location))
        all_caps.extend(
            CapabilitySpec(rc.capability_name, rc.relation, tid, rc.version_constraint)
            for rc in out.capabilities
        )
    ordered_sources = tuple(SpecFileRef(num, loc) for num, loc in sorted(sources_union))
    return tuple(all_caps), tuple(sorted(subpackages_union)), ordered_sources


def _consensus_str(
    evals: Iterable[TargetSpecEvaluation],
    getter: Callable[[TargetSpecEvaluation], str | None],
) -> str | None:
    distinct = {getter(out) for out in evals}
    return next(iter(distinct)) if len(distinct) == 1 else None


def _build_spec_fact_and_caps(
    run: _SyncRun,
    item: _SucceededEval,
    patch_blobs: Mapping[str, bytes],
    changelog: tuple[SpecChangelogEntry, ...] | None,
) -> tuple[SpecFact, tuple[CapabilitySpec, ...]]:
    succeeded = item.outcomes.succeeded
    evals = tuple(succeeded.values())
    all_caps, subpackages, sources = _collect_target_artifacts(succeeded)
    patch_cves_set = _extract_active_patch_cves(item.cand.tree, succeeded, patch_blobs)
    regular_paths = [
        e.rel_path
        for e in item.cand.tree.entries
        if e.mode in REGULAR_GIT_MODES and e.obj_type == "blob"
    ]
    lockfiles, vendor_artifacts, bundled_provides = detect_bundling_signals(
        item.cand.name,
        regular_paths,
        (s.location for s in sources),
        ((c.capability_name, c.version_constraint) for c in all_caps if c.relation == "provides"),
    )
    assert item.cand.tree.spec_entry is not None
    fact = SpecFact(
        spec_path=f"SPECS/{item.cand.name}/{item.cand.tree.spec_entry.rel_path}",
        spec_sha256=item.eval_res.spec_sha256,
        spec_commit=run.head_commit,
        name=_consensus_str(evals, lambda o: o.name) or item.cand.name,
        version=_consensus_str(evals, lambda o: o.version),
        release=_consensus_str(evals, lambda o: o.release),
        summary=_consensus_str(evals, lambda o: o.summary),
        license=_consensus_str(evals, lambda o: o.license),
        url=_consensus_str(evals, lambda o: o.url),
        description=_consensus_str(evals, lambda o: o.description),
        buildsystem=_consensus_str(evals, lambda o: o.buildsystem),
        go_module=_consensus_str(evals, lambda o: o.go_module),
        sources=sources,
        subpackages=subpackages,
        patch_cves=tuple(sorted(patch_cves_set)),
        changelog_cves=extract_spec_changelog_cves(item.spec_bytes),
        lockfiles=lockfiles,
        vendor_artifacts=vendor_artifacts,
        bundled_provides=bundled_provides,
        targets=item.outcomes.summaries,
        changelog=changelog,
    )
    return fact, all_caps


def _prior_consecutive_failures(existing: _StoredPkgState | None, current_fp: str) -> int:
    if existing is None or existing.attempt_fingerprint != current_fp:
        return 0
    return existing.failure_count


def _make_failed_writes(
    run: _SyncRun,
    cand: _EvalCandidate,
    error_msg: str,
    excluded_targets: frozenset[str] = frozenset(),
) -> tuple[PackageSourceWrite | None, ObservationWrite]:
    existing = cand.existing
    prior_failures = _prior_consecutive_failures(existing, cand.input_fingerprint)
    if existing is None:
        src_write: PackageSourceWrite | None = PackageSourceWrite(run.stream.stream_id, cand.name)
    elif prior_failures == 0 or excluded_targets:
        # First failure under a new input/target digest prunes retired stream targets and
        # revokes excluded targets; repeated retries of that identical digest skip rescanning
        # unless a newly returned target summary explicitly excludes a target.
        src_write = PackageSourceWrite.revoke_targets(
            stream_id=run.stream.stream_id,
            name=cand.name,
            excluded_targets=excluded_targets,
            active_targets=frozenset(run.stream.targets),
        )
    else:
        src_write = None
    obs_write = ObservationWrite.failed(
        stream_id=run.stream.stream_id,
        name=cand.name,
        domain=SPEC_DOMAIN_ID,
        input_fingerprint=cand.input_fingerprint,
        stale_after_sec=run.schedule.stale_after_sec,
        next_due_at=run.ts + run.schedule.retry_delay(prior_failures),
        error=error_msg,
        retain_prior_fact=True,
    )
    return src_write, obs_write


def _make_not_applicable_writes(
    run: _SyncRun,
    cand: _EvalCandidate,
) -> tuple[PackageSourceWrite, ObservationWrite]:
    active_tids = frozenset(run.stream.targets)
    src_write = PackageSourceWrite(
        stream_id=run.stream.stream_id,
        name=cand.name,
        spec_commit=run.head_commit,
        capabilities=(),
        evaluated_targets=active_tids,
        active_targets=active_tids,
    )
    obs_write = ObservationWrite.inactive(
        stream_id=run.stream.stream_id,
        name=cand.name,
        domain=SPEC_DOMAIN_ID,
        state="not_applicable",
        input_fingerprint=cand.input_fingerprint,
        next_due_at=run.ts + run.schedule.recheck_interval_sec,
    )
    return src_write, obs_write


def _assemble_succeeded_package(
    run: _SyncRun,
    item: _SucceededEval,
    patch_blobs: Mapping[str, bytes],
    changelog: tuple[SpecChangelogEntry, ...] | None,
    history_error: str | None,
) -> tuple[PackageSourceWrite, ObservationWrite, SpecFactState]:
    fact, caps = _build_spec_fact_and_caps(run, item, patch_blobs, changelog)
    is_complete = item.outcomes.first_error is None
    fact_state: SpecFactState = "ok" if is_complete else "partial"
    next_due = (
        run.ts + run.schedule.recheck_interval_sec
        if (is_complete and history_error is None)
        else run.ts + run.schedule.retry_base_sec
    )
    src_write = PackageSourceWrite(
        stream_id=run.stream.stream_id,
        name=item.cand.name,
        has_bundled_vendor=fact.has_bundled_vendor,
        buildsystem=fact.buildsystem,
        spec_commit=run.head_commit,
        packaged_version=fact.version,
        packaged_release=fact.release,
        capabilities=caps,
        evaluated_targets=item.outcomes.resolved_targets,
        active_targets=frozenset(run.stream.targets),
    )
    obs_write = ObservationWrite.fresh(
        stream_id=run.stream.stream_id,
        name=item.cand.name,
        domain=SPEC_DOMAIN_ID,
        fact_state=fact_state,
        fact_json=encode_spec_fact(fact),
        input_fingerprint=item.cand.input_fingerprint,
        stale_after_sec=run.schedule.stale_after_sec,
        next_due_at=next_due,
        error=history_error,
    )
    return src_write, obs_write, fact_state


def _record_failed_candidate(
    run: _SyncRun,
    cand: _EvalCandidate,
    reason: str,
    excluded_targets: frozenset[str],
    sources_out: list[PackageSourceWrite],
    obs_out: list[ObservationWrite],
) -> None:
    src_w, obs_w = _make_failed_writes(run, cand, reason, excluded_targets)
    if src_w is not None:
        sources_out.append(src_w)
    obs_out.append(obs_w)


def _triage_evaluated_batch(
    run: _SyncRun,
    pre_failed: Sequence[tuple[_EvalCandidate, str]],
    evaluated: Sequence[tuple[_EvalCandidate, SpecEvalRequest, SpecEvalResult | str]],
    sources_out: list[PackageSourceWrite],
    obs_out: list[ObservationWrite],
) -> tuple[list[_SucceededEval], int]:
    succeeded_items: list[_SucceededEval] = []
    failed_count = 0
    for cand, reason in pre_failed:
        _record_failed_candidate(run, cand, reason, frozenset(), sources_out, obs_out)
        failed_count += 1

    for cand, req, res_or_err in evaluated:
        if isinstance(res_or_err, str) or res_or_err.worker_error is not None:
            err = res_or_err if isinstance(res_or_err, str) else (res_or_err.worker_error or "")
            _record_failed_candidate(run, cand, err, frozenset(), sources_out, obs_out)
            failed_count += 1
            continue
        outcomes = _summarize_target_outcomes(run.stream, res_or_err)
        if outcomes.succeeded:
            succeeded_items.append(_SucceededEval(cand, req.spec_bytes, res_or_err, outcomes))
        elif outcomes.first_error is None:
            na_src, na_obs = _make_not_applicable_writes(run, cand)
            sources_out.append(na_src)
            obs_out.append(na_obs)
        else:
            _record_failed_candidate(
                run, cand, outcomes.first_error, outcomes.resolved_targets, sources_out, obs_out
            )
            failed_count += 1
    return succeeded_items, failed_count


def _execute_evaluations(
    run: _SyncRun,
    candidates: Sequence[_EvalCandidate],
    sandbox: SandboxPool,
    *,
    authoritative_count: int,
) -> tuple[list[PackageSourceWrite], list[ObservationWrite], int, int]:
    if not candidates:
        return [], [], 0, 0
    prepared, pre_failed = _prepare_candidate_requests(run, candidates)
    evaluated = _evaluate_requests(sandbox, prepared)

    sources_out: list[PackageSourceWrite] = []
    obs_out: list[ObservationWrite] = []
    succeeded_items, failed_count = _triage_evaluated_batch(
        run, pre_failed, evaluated, sources_out, obs_out
    )

    partial_count = 0
    if succeeded_items:
        patch_oids = _collect_succeeded_patch_oids(succeeded_items)
        patch_blobs, _ = batch_read_blobs(run.repo_dir, patch_oids, git_bin=run.git_bin)
        changelogs, history_err = _resolve_succeeded_changelogs(
            run, succeeded_items, authoritative_count=authoritative_count
        )
        for item in succeeded_items:
            pkg_log = None if changelogs is None else changelogs.get(item.cand.name, ())
            src_w, obs_w, state_label = _assemble_succeeded_package(
                run, item, patch_blobs, pkg_log, history_err
            )
            sources_out.append(src_w)
            obs_out.append(obs_w)
            partial_count += int(state_label == "partial")

    return sources_out, obs_out, failed_count, partial_count


def collect_stream_specs(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream_id: str,
    repo_dir: Path,
    sandbox: SandboxPool,
    *,
    fetch_remote: bool = False,
    git_bin: str = "git",
    target_macros: Mapping[str, Mapping[str, str]] | None = None,
    schedule: SpecScheduleConfig = DEFAULT_SPEC_SCHEDULE,
    now: int | None = None,
) -> SpecCollectionSummary:
    """Reconcile one stream's Git SPEC inventory, multi-target sandbox facts, and SQLite state."""
    stream = catalog.streams.get(stream_id)
    if stream is None:
        raise SpecCollectError(f"unknown stream_id {stream_id!r} in ResolvedCatalog")

    sandbox_targets = _build_sandbox_targets(stream, target_macros)
    if fetch_remote:
        fetch_stream_repo(repo_dir, stream, git_bin=git_bin)

    head_commit = resolve_branch_commit(repo_dir, stream.git_branch, git_bin=git_bin)
    prior_head, stored = _read_existing_stream_state(conn, stream_id)
    pkg_trees, all_dir_entries = scan_specs_tree(repo_dir, head_commit, git_bin=git_bin)
    stream_macros = load_stream_macros(
        repo_dir, stream.spec_macro_packages, all_dir_entries, git_bin=git_bin
    )

    history_rewritten = (
        prior_head is not None
        and prior_head != head_commit
        and not is_commit_ancestor(repo_dir, prior_head, head_commit, git_bin=git_bin)
    )
    run = _SyncRun(
        repo_dir=repo_dir,
        stream=stream,
        head_commit=head_commit,
        env_digest=_compute_env_digest(sandbox, sandbox_targets, stream_macros),
        history_rewritten=history_rewritten,
        sandbox_targets=sandbox_targets,
        stream_macros=stream_macros,
        schedule=schedule,
        ts=now_sec(now),
        git_bin=git_bin,
    )
    authoritative_names = frozenset(pkg_trees)
    to_evaluate, revalidated_obs, skipped_fresh = _plan_stream_candidates(
        run, catalog, pkg_trees, stored
    )
    sources_out, eval_obs, failed_count, partial_count = _execute_evaluations(
        run, to_evaluate, sandbox, authoritative_count=len(authoritative_names)
    )

    pruned_count = len(stored.keys() - authoritative_names)
    head_changed = head_commit != prior_head
    all_obs = (*eval_obs, *revalidated_obs)

    commit_res: ProjectionCommitResult | None = None
    if sources_out or all_obs or pruned_count > 0 or head_changed:
        commit_res = commit_package_batch(
            conn,
            sources=sources_out,
            observations=all_obs,
            prune_stream_packages={stream_id: authoritative_names} if pruned_count > 0 else None,
            stream_git_heads={stream_id: head_commit} if head_changed else None,
            now=run.ts,
        )

    return SpecCollectionSummary(
        stream_id=stream_id,
        head_commit=head_commit,
        previous_head_commit=prior_head,
        authoritative_packages=len(authoritative_names),
        evaluated_packages=len(to_evaluate),
        revalidated_packages=len(revalidated_obs),
        skipped_fresh_packages=skipped_fresh,
        failed_packages=failed_count,
        partial_packages=partial_count,
        pruned_packages=pruned_count,
        commit_result=commit_res,
    )


__all__ = [
    "DEFAULT_SPEC_SCHEDULE",
    "PackageTree",
    "SPEC_COLLECTOR_VERSION",
    "SpecCollectError",
    "SpecCollectionSummary",
    "SpecScheduleConfig",
    "TreeEntry",
    "batch_read_blobs",
    "collect_stream_specs",
    "fetch_stream_repo",
    "is_commit_ancestor",
    "load_stream_macros",
    "parse_git_log_stream",
    "query_git_changelogs",
    "resolve_branch_commit",
    "scan_specs_tree",
]
