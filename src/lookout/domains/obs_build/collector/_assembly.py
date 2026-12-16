# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Multibuild status/history fact assembly and fair bounded RPM header version backfill."""

import hashlib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from heapq import nsmallest
from typing import NamedTuple
from urllib.parse import quote

from lookout.config import StreamConfig, canonical_digest
from lookout.config.streams import BuildTarget
from lookout.domains.obs_build._evidence import OBS_COLLECTOR_VERSION, ProjectMetadataSnapshot
from lookout.domains.obs_build.collector._client import ObsTransport, ObsTransportError
from lookout.domains.obs_build.collector._xml import (
    ObsBuildResultList,
    ObsJobHistoryOutcome,
    ObsParseError,
    ObsRawStatus,
    parse_obs_binary_success_version,
    select_obs_success_binary,
)
from lookout.domains.obs_build.models import (
    ObsBuildFact,
    ObsFlavorBuild,
    ObsLastSuccess,
    ObsTargetBuild,
    encode_obs_build_fact,
    format_obs_log_url,
)


@dataclass(frozen=True, slots=True)
class TargetHistory:
    """None means no response; an empty mapping is a successful, empty history."""

    entries: Mapping[str, ObsJobHistoryOutcome] | None = None
    error: str | None = None

    def covers(self, prior: ObsTargetBuild | None, names: tuple[str, ...]) -> bool:
        # A skipped poll cannot certify a package or flavor that joined since the last poll.
        if self.entries is not None:
            return True
        return (
            prior is not None
            and prior.history_confirmed
            and set(names).issubset(flavor.package for flavor in prior.flavors)
        )

    def failure(self, prior: ObsTargetBuild | None) -> str | None:
        if self.entries is not None or self.error or prior is None:
            return self.error
        return prior.history_error


_UNPOLLED = TargetHistory()


def resolve_obs_success_version(
    client: ObsTransport,
    project: str,
    target: BuildTarget,
    flavor_package: str,
    success: ObsLastSuccess,
) -> ObsLastSuccess:
    """Resolve an unresolved MACRO jobhist version from verified OBS binaryversions/fileinfo."""
    if not success.has_resolvable_identity:
        raise ObsParseError("historical OBS build identity unavailable")
    encoded = "/".join(
        quote(part, safe="")
        for part in (project, target.repository, target.architecture, flavor_package)
    )
    base_path = f"/build/{encoded}"
    filename = select_obs_success_binary(
        client.get_bytes(f"{base_path}?view=binaryversions"),
        target.architecture,
    )
    info_bytes = client.get_bytes(f"{base_path}/{quote(filename, safe='')}?view=fileinfo")
    return parse_obs_binary_success_version(
        info_bytes,
        filename,
        project,
        target,
        flavor_package,
        success,
    )


def compute_stream_status_env_digest(stream: StreamConfig) -> str:
    """Precompute the loop-invariant OBS service, target, and web context digest once per pass."""
    return canonical_digest(
        {
            "v": OBS_COLLECTOR_VERSION,
            "api": stream.obs_api_url.strip().rstrip("/"),
            "project": stream.obs_project,
            "web": stream.obs_web_url,
            "targets": [
                [t.target_id, t.label, t.repository, t.architecture]
                for t in stream.targets.values()
            ],
        }
    )[:16]


def status_fingerprint(
    environment: str,
    flavors: tuple[str, ...] | None,
    live: ObsBuildResultList,
    builds: Mapping[str, str],
) -> str:
    # Bind the raw responses to the saved projection. A missing row forces repair
    # without duplicating the model's worst-flavor selection on every heartbeat.
    statuses = (
        {
            tid: [(s.code, s.details) if (s := result.get(name)) else None for name in flavors]
            for tid, result in live.targets.items()
        }
        if flavors
        else {}
    )
    return canonical_digest((environment, flavors, statuses, builds))[:15]


class _HeaderCandidate(NamedTuple):
    # Epochs are positive, so zero puts untried builds ahead of the oldest retry.
    attempted: int
    package: str
    target_id: str
    flavor: str
    pkg_id: int
    flavor_idx: int


def _pending_headers(fact: ObsBuildFact) -> Iterator[tuple[str, int, ObsLastSuccess]]:
    for tid, target in fact.targets.items():
        if target.history_error is not None:
            continue
        for idx, flavor in enumerate(target.flavors):
            success = flavor.last_success
            if (
                success is not None
                and success.version is None
                and success.has_resolvable_identity
                and not flavor.history_unresolved
            ):
                yield tid, idx, success


def encode_fact_and_fingerprint(status_fp: str, fact: ObsBuildFact) -> tuple[str, str]:
    """The prefix lets a heartbeat skip JSON reads without starving header retries."""
    payload = encode_obs_build_fact(fact)
    pending = "1" if any(_pending_headers(fact)) else "0"
    return payload, pending + status_fp + hashlib.sha256(payload.encode()).hexdigest()[:16]


def _merge_flavor_history(
    name: str,
    entries: Mapping[str, ObsJobHistoryOutcome] | None,
    prior: ObsFlavorBuild | None,
) -> tuple[ObsLastSuccess | None, bool]:
    previous = prior.last_success if prior else None
    if entries is None:
        return previous, prior.history_unresolved if prior else False
    outcome = entries.get(name)
    if outcome is None:
        return previous, False
    fresh = outcome.last_success
    if fresh is None:
        return previous, outcome.history_unresolved
    # Header evidence and its retry deadline belong to a build, not just a source hash.
    if previous and fresh.version is None and previous.identity_key == fresh.identity_key:
        return previous, False
    return fresh, False


def _resolve_flavor_srcmd5(
    fl_name: str,
    meta: ProjectMetadataSnapshot,
    prior_fl: ObsFlavorBuild | None,
) -> str | None:
    src_entry = meta.source_index.get(fl_name)
    if src_entry is not None:
        return src_entry.srcmd5
    if prior_fl is not None and meta.source_index_error is not None:
        return prior_fl.srcmd5
    return None


_UNKNOWN_STATUS = ObsRawStatus("unknown")


def _assemble_target_build(
    stream: StreamConfig,
    target: BuildTarget,
    pkg_name: str,
    meta: ProjectMetadataSnapshot,
    live: ObsBuildResultList,
    history: TargetHistory,
    prior: ObsTargetBuild | None,
) -> ObsTargetBuild:
    flavors = meta.inventory.get(pkg_name)
    names = flavors or (pkg_name,)
    previous = {item.package: item for item in prior.flavors} if prior else {}
    statuses = live.targets.get(target.target_id, {})
    status_error = live.target_errors.get(target.target_id) if flavors else None
    built: list[ObsFlavorBuild] = []
    for name in names:
        old = previous.get(name)
        status = statuses.get(name) if flavors else None
        if flavors and status is None:
            status_error = status_error or "OBS target or package status unavailable"
            if old:
                status = ObsRawStatus(old.raw_status, old.details)
        status = status or _UNKNOWN_STATUS
        success, unresolved = _merge_flavor_history(name, history.entries, old)
        built.append(
            ObsFlavorBuild(
                package=name,
                raw_status=status.code,
                details=status.details,
                srcmd5=_resolve_flavor_srcmd5(name, meta, old),
                last_success=success,
                history_unresolved=unresolved,
                log_url=format_obs_log_url(
                    stream.obs_web_url,
                    stream.obs_project,
                    name,
                    target.repository,
                    target.architecture,
                )
                if flavors
                else None,
            )
        )

    return ObsTargetBuild(
        target_id=target.target_id,
        label=target.label,
        repository=target.repository,
        architecture=target.architecture,
        flavors=tuple(built),
        history_confirmed=history.covers(prior, names),
        history_error=history.failure(prior),
        status_error=status_error,
    )


def assemble_obs_package_fact(
    stream: StreamConfig,
    pkg_name: str,
    meta: ProjectMetadataSnapshot,
    live_results: ObsBuildResultList,
    histories: Mapping[str, TargetHistory],
    prior_fact: ObsBuildFact | None,
) -> ObsBuildFact:
    """Merge live OBS statuses, source index hashes, and target job history into ObsBuildFact."""
    targets = {
        tid: _assemble_target_build(
            stream,
            target,
            pkg_name,
            meta,
            live_results,
            histories.get(tid, _UNPOLLED),
            (
                prior_fact.reusable_target(
                    obs_api_url=stream.obs_api_url,
                    obs_project=stream.obs_project,
                    target=target,
                )
                if prior_fact is not None
                else None
            ),
        )
        for tid, target in stream.targets.items()
    }
    return ObsBuildFact(
        name=pkg_name,
        obs_project=stream.obs_project,
        in_obs_inventory=pkg_name in meta.inventory,
        targets=targets,
        source_index_confirmed=meta.source_index_checked_at is not None,
        source_index_error=meta.source_index_error,
        obs_api_url=stream.obs_api_url,
    )


def resolve_missing_header_versions(
    stream: StreamConfig,
    client: ObsTransport,
    facts_by_pkg_id: dict[int, ObsBuildFact],
    *,
    batch_size: int,
    cooldown_sec: int,
    ts: int,
) -> int:
    """Fill unresolved MACRO build versions fairly within batch_size without starving newcomers."""
    if batch_size <= 0:
        return 0

    candidates = (
        _HeaderCandidate(
            success.version_attempted_at or 0,
            fact.name,
            tid,
            fact.targets[tid].flavors[idx].package,
            pkg_id,
            idx,
        )
        for pkg_id, fact in facts_by_pkg_id.items()
        for tid, idx, success in _pending_headers(fact)
        if success.version_attempted_at is None or ts - success.version_attempted_at > cooldown_sec
    )
    resolved_count = 0
    for item in nsmallest(batch_size, candidates):
        tid, pkg_id, fl_idx = item.target_id, item.pkg_id, item.flavor_idx
        fact = facts_by_pkg_id[pkg_id]
        t_build = fact.targets[tid]
        fl_build = t_build.flavors[fl_idx]
        assert fl_build.last_success is not None
        base_succ = replace(fl_build.last_success, version_attempted_at=ts)
        try:
            updated_succ = resolve_obs_success_version(
                client,
                stream.obs_project,
                stream.targets[tid],
                item.flavor,
                base_succ,
            )
            resolved_count += 1
        except (ObsTransportError, ObsParseError) as err:
            updated_succ = replace(
                base_succ,
                version_error=f"RPM version unavailable: {type(err).__name__}",
            )
        new_flavors = list(t_build.flavors)
        new_flavors[fl_idx] = replace(fl_build, last_success=updated_succ)
        new_targets = dict(fact.targets)
        new_targets[tid] = replace(t_build, flavors=tuple(new_flavors))
        facts_by_pkg_id[pkg_id] = replace(fact, targets=new_targets)
    return resolved_count
