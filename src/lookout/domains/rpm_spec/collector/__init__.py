# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Incremental Git SPEC planner, multi-target sandbox evaluator, and SQLite WAL publisher."""

import concurrent.futures
import re
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import starmap
from pathlib import Path
from types import MappingProxyType
from typing import Final

from lookout.config import ResolvedCatalog, StreamConfig
from lookout.config._common import ConfigValue, canonical_digest
from lookout.domains.rpm_spec.collector._checks import check_providers, probe_disabled_checks
from lookout.domains.rpm_spec.collector._git import (
    REGULAR_GIT_MODES,
    PackageTree,
    SpecCollectError,
    TreeEntry,
    batch_read_blobs,
    fetch_stream_repo,
    is_commit_ancestor,
    iter_blob_groups,
    query_git_changelogs,
    resolve_branch_commit,
    scan_specs_tree,
)
from lookout.domains.rpm_spec.models import (
    SPEC_DOMAIN_ID,
    DisabledCheck,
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
from lookout.kernel.projection import (
    ProjectionCommitResult,
    SpecInventory,
    StalePublicationError,
    commit_package_batch,
    read_published_head,
    read_synced_head,
)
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

SPEC_COLLECTOR_VERSION: Final[int] = 3
_MAX_CHANGELOG_PATHSPECS: Final[int] = 256
_BOOTSTRAP_CHECK_STUB_RE: Final[re.Pattern[bytes]] = re.compile(
    rb"(?m)^(%buildsystem_\w+_check)\([^\n)]*\)[ \t]+%nil[ \t]*$"
)
_BUILDROOT_GE = re.compile(
    rb"(?m)^%requires_ge\(\) [^\n]*\brpm -q --qf 'Requires: %%\{name\} >= "
    rb"%%\{epoch\}:%%\{version\}[^\n]*$"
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
    retry_pending_packages: int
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
    spec_sha256: str
    changelog_cves: tuple[str, ...]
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
        # A bootstrap stub cannot interpret the real check provider's flags (e.g. -run).
        return _BOOTSTRAP_CHECK_STUB_RE.sub(rb"\1(-) : __lookout_unresolved_check__", raw)
    if filename == "macros":
        # The collector's rpmdb is not the buildroot. Preserve the dependency edge
        # with an unresolved EVR; never replace the lower bound with a local version.
        return _BUILDROOT_GE.sub(
            b"%requires_ge() %{?2:%{error:expected one package}}"
            b"Requires: %1 >= %{lookout_buildroot_evr}",
            raw,
        )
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
            SandboxTarget(
                t.target_id, t.architecture,
                {**stream.spec_macros, **cleaned_overrides.get(t.target_id, {})},
            )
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
    stream: StreamConfig,
    sandbox: SandboxPool,
    sandbox_targets: Sequence[SandboxTarget],
    macros: Sequence[MacroInput],
    changelog_limit: int,
) -> str:
    return canonical_digest(
        {
            "collector_version": SPEC_COLLECTOR_VERSION,
            # Only history depth changes the stored fact; retry and polling intervals do not.
            "changelog_limit": changelog_limit,
            # Identical blobs do not establish the provenance of a Git changelog.
            "source": (stream.git_repo_url, stream.git_branch),
            "runtime_digest": sandbox.runtime_digest,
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
    stream: StreamConfig,
    catalog: ResolvedCatalog,
) -> tuple[str | None, dict[str, _StoredPkgState]]:
    """Capture the publication anchor before resolving the Git branch."""
    with read_tx(conn):
        try:
            prior_head = read_synced_head(conn, catalog, stream.stream_id)
        except StalePublicationError as err:
            raise SpecCollectError(str(err)) from err
        rows = conn.execute(
            """
            SELECT p.name, p.spec_commit,
                   o.check_state, o.fact_state, o.attempt_fingerprint,
                   o.failure_count, o.next_due_at
            FROM packages AS p
            LEFT JOIN observation_checks AS o
              ON o.pkg_id = p.pkg_id AND o.domain = 'rpm_spec'
            WHERE p.stream_id = ?
            """,
            (stream.stream_id,),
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
) -> tuple[list[_EvalCandidate], list[ObservationWrite], int, int]:
    to_evaluate: list[_EvalCandidate] = []
    refreshed_obs: list[ObservationWrite] = []
    skipped_fresh = retry_pending = 0

    for pkg_name, pkg_tree in pkg_trees.items():
        policy = catalog.declared_policy_for(pkg_name, run.stream.stream_id)
        local_sources, cfg_err = _extract_configured_local_sources(
            policy.monitors.get(SPEC_DOMAIN_ID) if policy is not None else None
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
        elif existing is not None and existing.failure_count:
            retry_pending += 1
        else:
            skipped_fresh += 1
    return to_evaluate, refreshed_obs, skipped_fresh, retry_pending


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


def _regular_blob_entry(tree: PackageTree, filename: str) -> TreeEntry | None:
    entry = tree.by_rel_path.get(filename)
    if entry is not None and entry.mode in REGULAR_GIT_MODES and entry.obj_type == "blob":
        return entry
    return None


def _build_eval_request_for_candidate(
    run: _SyncRun,
    cand: _EvalCandidate,
    blobs: Mapping[str, bytes],
    oversized: set[str],
) -> SpecEvalRequest:
    if cand.config_error is not None:
        raise SandboxInputError(cand.config_error)
    if cand.tree.invalid_spec_reason is not None or cand.tree.spec_entry is None:
        raise SandboxInputError(cand.tree.invalid_spec_reason or "SPEC not found in clone")
    spec_oid = cand.tree.spec_entry.oid
    if spec_oid in oversized:
        raise SandboxInputError("SPEC file exceeds MAX_SPEC_BYTES")
    spec_bytes = blobs.get(spec_oid)
    if spec_bytes is None:
        raise SandboxInputError("SPEC blob unavailable")

    local_inputs: list[LocalSourceInput] = []
    for filename in cand.local_sources:
        entry = _regular_blob_entry(cand.tree, filename)
        if entry is None:
            raise SandboxInputError("configured local SPEC source is not a regular Git file")
        if entry.oid in oversized or entry.oid not in blobs:
            raise SandboxInputError(
                "configured local SPEC source unavailable or exceeds MAX_SPEC_BYTES"
            )
        local_inputs.append(LocalSourceInput(filename=filename, content=blobs[entry.oid]))

    return SpecEvalRequest(spec_bytes, run.sandbox_targets, run.stream_macros, tuple(local_inputs))


type _Evaluation = tuple[bytes, str, _TargetOutcomes] | str


def _evaluate_requests(
    run: _SyncRun,
    candidates: Sequence[_EvalCandidate],
    sandbox: SandboxPool,
) -> Iterator[tuple[_EvalCandidate, _Evaluation]]:
    needed_oids: list[str] = []
    for cand in candidates:
        if cand.config_error is None and cand.tree.spec_entry is not None:
            needed_oids.append(cand.tree.spec_entry.oid)
            for fname in cand.local_sources:
                loc = _regular_blob_entry(cand.tree, fname)
                if loc is not None:
                    needed_oids.append(loc.oid)

    blobs, oversized = batch_read_blobs(run.repo_dir, needed_oids, git_bin=run.git_bin)
    providers = check_providers(run.stream_macros)

    def _run_one(cand: _EvalCandidate) -> _Evaluation:
        try:
            req = _build_eval_request_for_candidate(run, cand, blobs, oversized)
            result = sandbox.evaluate(req)
            if result.worker_error is not None:
                return result.worker_error
            disabled = probe_disabled_checks(sandbox, req, result, providers)
            outcomes = _summarize_target_outcomes(run.stream, result, disabled)
            return req.spec_bytes, result.spec_sha256, outcomes
        except SandboxInputError as err:
            return str(err)
        except SandboxError as err:
            raise SpecCollectError(str(err)) from err

    workers = min(sandbox.config.max_workers, len(candidates))
    if workers <= 1:
        for cand in candidates:
            yield cand, _run_one(cand)
        return
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="rpm-spec-eval"
    ) as pool:
        results = pool.map(_run_one, candidates, buffersize=2 * workers)
        yield from zip(candidates, results, strict=True)


def _collect_patch_cves(
    run: _SyncRun, succeeded: Sequence[_SucceededEval]
) -> dict[str, tuple[str, ...]]:
    # Filenames are package-local evidence; identical Git blobs share only their header.
    owners: dict[str, set[str]] = defaultdict(set)
    cves: dict[str, set[str]] = defaultdict(set)
    for item in succeeded:
        locations = {
            patch.location for out in item.outcomes.succeeded.values() for patch in out.patches
        }
        for location in locations:
            cves[item.cand.name].update(extract_cve_ids(location))
            entry = _regular_blob_entry(item.cand.tree, location_basename(location))
            if entry is not None:
                owners[entry.oid].add(item.cand.name)

    for blobs, _ in iter_blob_groups(run.repo_dir, owners, git_bin=run.git_bin):
        for oid, blob in blobs.items():
            header_cves = extract_patch_header_cves(blob)
            for name in owners[oid]:
                cves[name].update(header_cves)
    return {name: tuple(sorted(ids)) for name, ids in cves.items()}


def _summarize_target_outcomes(
    stream: StreamConfig,
    eval_res: SpecEvalResult,
    disabled: Mapping[str, DisabledCheck],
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
            counts = Counter(cap.relation for cap in outcome.capabilities)
            summaries[tid] = TargetSpecSummary(
                target_id=tid,
                architecture=outcome.architecture,
                status="ok",
                rpm_name=outcome.name,
                runtime_owners=tuple(
                    (cap.capability_name, cap.version_constraint, cap.owners)
                    for cap in outcome.capabilities
                    if cap.owners
                ),
                version=outcome.version,
                release=outcome.release,
                buildsystem=outcome.buildsystem,
                check_state=outcome.check_state,
                check_excerpt=outcome.check_excerpt,
                disabled_by=disabled.get(tid),
                patches=tuple(SpecFileRef(p.number, p.location) for p in outcome.patches),
                subpackages=outcome.subpackages,
                provides_count=counts["provides"],
                requires_build_count=counts["requires_build"],
                requires_run_count=counts["requires_run"],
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


def _collect_target_artifacts(
    succeeded: Mapping[str, TargetSpecEvaluation],
) -> tuple[tuple[CapabilitySpec, ...], tuple[str, ...], tuple[SpecFileRef, ...]]:
    # Only the package display is a union. Dependency edges retain the evaluated target.
    all_caps: list[CapabilitySpec] = []
    subpackages_union: set[str] = set()
    sources_union: set[tuple[int, str]] = set()
    for tid, out in succeeded.items():
        subpackages_union.update(out.subpackages)
        sources_union.update((src_file.number, src_file.location) for src_file in out.sources)
        all_caps.extend(
            CapabilitySpec(rc.capability_name, rc.relation, tid, rc.version_constraint)
            for rc in out.capabilities
        )
    ordered_sources = tuple(starmap(SpecFileRef, sorted(sources_union)))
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
    patch_cves: tuple[str, ...],
    changelog: tuple[SpecChangelogEntry, ...] | None,
) -> tuple[SpecFact, tuple[CapabilitySpec, ...]]:
    succeeded = item.outcomes.succeeded
    evals = succeeded.values()
    all_caps, subpackages, sources = _collect_target_artifacts(succeeded)
    regular_paths = (
        e.rel_path
        for e in item.cand.tree.entries
        if e.mode in REGULAR_GIT_MODES and e.obj_type == "blob"
    )
    lockfiles, vendor_artifacts, bundled_provides = detect_bundling_signals(
        item.cand.name,
        regular_paths,
        (s.location for s in sources),
        ((c.capability_name, c.version_constraint) for c in all_caps if c.relation == "provides"),
    )
    assert item.cand.tree.spec_entry is not None
    fact = SpecFact(
        spec_path=f"SPECS/{item.cand.name}/{item.cand.tree.spec_entry.rel_path}",
        spec_sha256=item.spec_sha256,
        spec_commit=run.head_commit,
        # The Git directory owns the observation. RPM Name is target-scoped evidence.
        name=item.cand.name,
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
        patch_cves=patch_cves,
        changelog_cves=item.changelog_cves,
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
        src_write: PackageSourceWrite | None = PackageSourceWrite(
            run.stream.stream_id, cand.name, capabilities=()
        )
    elif prior_failures == 0 or excluded_targets:
        # A failed parse cannot revoke a target; explicit exclusions and removals can.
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
        retain_prior_fact=existing is not None,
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
    patch_cves: tuple[str, ...],
    changelog: tuple[SpecChangelogEntry, ...] | None,
    history_error: str | None,
) -> tuple[PackageSourceWrite, ObservationWrite]:
    fact, caps = _build_spec_fact_and_caps(run, item, patch_cves, changelog)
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
    return src_write, obs_write


def _execute_evaluations(
    run: _SyncRun,
    candidates: Sequence[_EvalCandidate],
    sandbox: SandboxPool,
    *,
    authoritative_count: int,
) -> tuple[list[PackageSourceWrite], list[ObservationWrite], int, int]:
    if not candidates:
        return [], [], 0, 0
    sources_out: list[PackageSourceWrite] = []
    obs_out: list[ObservationWrite] = []
    succeeded: list[_SucceededEval] = []

    def fail(cand: _EvalCandidate, error: str, excluded: frozenset[str] = frozenset()) -> None:
        source, observation = _make_failed_writes(run, cand, error, excluded)
        if source is not None:
            sources_out.append(source)
        obs_out.append(observation)

    for cand, evaluation in _evaluate_requests(run, candidates, sandbox):
        if isinstance(evaluation, str):
            fail(cand, evaluation)
            continue
        spec_bytes, spec_sha256, outcomes = evaluation
        if outcomes.succeeded:
            succeeded.append(
                _SucceededEval(cand, spec_sha256, extract_spec_changelog_cves(spec_bytes), outcomes)
            )
        elif (reason := outcomes.first_error) is not None:
            fail(cand, reason, outcomes.resolved_targets)
        else:
            source, observation = _make_not_applicable_writes(run, cand)
            sources_out.append(source)
            obs_out.append(observation)

    if succeeded:
        patch_cves = _collect_patch_cves(run, succeeded)
        changelogs, history_err = _resolve_succeeded_changelogs(
            run, succeeded, authoritative_count=authoritative_count
        )
        for item in succeeded:
            pkg_log = None if changelogs is None else changelogs.get(item.cand.name, ())
            source, observation = _assemble_succeeded_package(
                run, item, patch_cves.get(item.cand.name, ()), pkg_log, history_err
            )
            sources_out.append(source)
            obs_out.append(observation)

    failed_count = sum(obs.kind == "failed" for obs in obs_out)
    partial_count = sum(obs.fact_state == "partial" for obs in obs_out)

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

    prior_head, stored = _read_existing_stream_state(conn, stream, catalog)
    sandbox_targets = _build_sandbox_targets(stream, target_macros)
    if fetch_remote:
        fetch_stream_repo(repo_dir, stream, git_bin=git_bin)

    head_commit = resolve_branch_commit(repo_dir, stream.git_branch, git_bin=git_bin)
    pkg_trees, all_dir_entries = scan_specs_tree(repo_dir, head_commit, git_bin=git_bin)
    if not pkg_trees:
        raise SpecCollectError("empty SPEC inventory cannot authorize automatic pruning")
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
        env_digest=_compute_env_digest(
            stream, sandbox, sandbox_targets, stream_macros, schedule.changelog_limit
        ),
        history_rewritten=history_rewritten,
        sandbox_targets=sandbox_targets,
        stream_macros=stream_macros,
        schedule=schedule,
        ts=now_sec(now),
        git_bin=git_bin,
    )
    authoritative_names = frozenset(pkg_trees)
    # A cleared HEAD leaves names to prune, not a baseline for the new source.
    to_evaluate, revalidated_obs, skipped_fresh, retry_pending = _plan_stream_candidates(
        run, catalog, pkg_trees, stored if prior_head is not None else {}
    )
    sources_out, eval_obs, failed_count, partial_count = _execute_evaluations(
        run, to_evaluate, sandbox, authoritative_count=len(authoritative_names)
    )

    pruned_count = len(stored.keys() - authoritative_names)
    usable = failed_count + retry_pending < len(authoritative_names)
    all_obs = (*eval_obs, *revalidated_obs)

    commit_res: ProjectionCommitResult | None = None
    if (
        sources_out or all_obs or pruned_count or head_commit != prior_head
        or (usable and read_published_head(conn, catalog, stream_id) is None)
    ):
        try:
            commit_res = commit_package_batch(
                conn,
                sources=sources_out,
                observations=all_obs,
                publication=SpecInventory(
                    stream_id, catalog, prior_head, head_commit, authoritative_names, usable=usable
                ),
                now=run.ts,
            )
        except StalePublicationError as err:
            raise SpecCollectError(f"publication scope changed: {err}") from err

    return SpecCollectionSummary(
        stream_id=stream_id,
        head_commit=head_commit,
        previous_head_commit=prior_head,
        authoritative_packages=len(authoritative_names),
        evaluated_packages=len(to_evaluate),
        revalidated_packages=len(revalidated_obs),
        skipped_fresh_packages=skipped_fresh,
        retry_pending_packages=retry_pending,
        failed_packages=failed_count,
        partial_packages=partial_count,
        pruned_packages=pruned_count,
        commit_result=commit_res,
    )


__all__ = [
    "SpecCollectError",
    "SpecCollectionSummary",
    "SpecScheduleConfig",
    "collect_stream_specs",
]
