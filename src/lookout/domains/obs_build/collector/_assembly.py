# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Multibuild status/history fact assembly and fair bounded RPM header version backfill."""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Final
from urllib.parse import quote

from lookout.config import StreamConfig, canonical_digest
from lookout.config.streams import BuildTarget
from lookout.domains.obs_build.collector._client import ObsTransport, ObsTransportError
from lookout.domains.obs_build.collector._xml import (
    ObsBuildResultList,
    ObsJobHistoryOutcome,
    ObsParseError,
    ObsRawStatus,
    ObsSourceEntry,
    parse_obs_binary_success_version,
    select_obs_success_binary,
)
from lookout.domains.obs_build.models import (
    ObsBuildFact,
    ObsFlavorBuild,
    ObsLastSuccess,
    ObsTargetBuild,
    describe_obs_status,
    encode_obs_build_fact,
    format_obs_log_url,
)

OBS_COLLECTOR_VERSION: Final[int] = 1


@dataclass(frozen=True, slots=True)
class ProjectMetadataSnapshot:
    """Authoritative OBS project inventory and source revision map for one collection pass."""

    inventory: Mapping[str, tuple[str, ...]]
    source_index: Mapping[str, ObsSourceEntry]
    source_index_checked_at: int | None
    source_index_error: str | None
    targets_verified: bool
    refreshed: bool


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


def compute_package_status_fp_and_builds(
    stream_env_digest: str,
    target_ids: tuple[str, ...],
    pkg_name: str,
    flavors: tuple[str, ...] | None,
    live_results: ObsBuildResultList,
) -> tuple[str, dict[str, str], bool]:
    """Compute 15-char live status fingerprint, target build map, and gap flag in one pass."""
    in_obs = flavors is not None
    eff_flavors = flavors if flavors is not None else (pkg_name,)
    has_gap = False
    status_payload: dict[str, list[list[str | None]]] = {}
    target_builds: dict[str, str] = {}

    for tid in target_ids:
        if not in_obs:
            status_payload[tid] = [[pkg_name, "unknown", None]]
            target_builds[tid] = "unknown"
            continue
        t_res = live_results.targets.get(tid)
        if t_res is None:
            has_gap = True
            continue
        rows: list[list[str | None]] = []
        codes: list[str] = []
        for fl in eff_flavors:
            st = t_res.get(fl)
            if st is None:
                has_gap = True
            else:
                rows.append([fl, st.code, st.details])
                codes.append(st.code)
        if codes and len(codes) == len(eff_flavors):
            status_payload[tid] = rows
            target_builds[tid] = min(codes, key=lambda code: describe_obs_status(code).rank)

    fp15 = canonical_digest(
        {
            "env": stream_env_digest,
            "in_obs": in_obs,
            "flavors": list(eff_flavors),
            "statuses": status_payload,
        }
    )[:15]
    return fp15, target_builds, has_gap


def _has_pending_header_version(fact: ObsBuildFact) -> bool:
    for t_build in fact.targets.values():
        if t_build.history_error is not None:
            continue
        for fl_build in t_build.flavors:
            succ = fl_build.last_success
            if (
                succ is not None
                and succ.version is None
                and succ.has_resolvable_identity
                and not fl_build.history_unresolved
            ):
                return True
    return False


def encode_fact_and_fingerprint(status_fp15: str, fact: ObsBuildFact) -> tuple[str, str]:
    """Encode ObsBuildFact once and return (fact_json, 32-char split input_fingerprint)."""
    fact_json = encode_obs_build_fact(fact)
    pending_flag = "1" if _has_pending_header_version(fact) else "0"
    history_fp16 = hashlib.sha256(fact_json.encode()).hexdigest()[:16]
    return fact_json, f"{pending_flag}{status_fp15}{history_fp16}"


def _merge_flavor_history(
    prior_flavor: ObsFlavorBuild | None,
    outcome: ObsJobHistoryOutcome | None,
    *,
    history_polled: bool,
) -> tuple[ObsLastSuccess | None, bool]:
    prior_success = prior_flavor.last_success if prior_flavor is not None else None
    if not history_polled:
        prior_unres = prior_flavor.history_unresolved if prior_flavor is not None else False
        return prior_success, prior_unres
    if outcome is None:
        return prior_success, False
    if outcome.last_success is None:
        return prior_success, outcome.history_unresolved

    fresh = outcome.last_success
    if prior_success is not None and prior_success.identity_key == fresh.identity_key:
        if prior_success.version is not None and fresh.version is None:
            return prior_success, False
        if fresh.version is None:
            return (
                replace(
                    fresh,
                    version_error=prior_success.version_error,
                    version_attempted_at=prior_success.version_attempted_at,
                ),
                False,
            )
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


def _assemble_flavor_build(
    stream: StreamConfig,
    target: BuildTarget,
    fl_name: str,
    *,
    in_obs: bool,
    meta: ProjectMetadataSnapshot,
    target_results: Mapping[str, ObsRawStatus] | None,
    target_history: Mapping[str, ObsJobHistoryOutcome] | None,
    prior_fl: ObsFlavorBuild | None,
) -> tuple[ObsFlavorBuild, bool]:
    st = target_results.get(fl_name) if (in_obs and target_results is not None) else None
    missing_status = False
    if not in_obs:
        raw_code, details = "unknown", None
    elif st is not None:
        raw_code, details = st.code, st.details
    else:
        missing_status = True
        raw_code = prior_fl.raw_status if prior_fl is not None else "unknown"
        details = prior_fl.details if prior_fl is not None else None

    last_succ, unres = _merge_flavor_history(
        prior_fl,
        target_history.get(fl_name) if target_history is not None else None,
        history_polled=(target_history is not None),
    )
    log_url = (
        format_obs_log_url(
            stream.obs_web_url,
            stream.obs_project,
            fl_name,
            target.repository,
            target.architecture,
        )
        if in_obs
        else None
    )
    return (
        ObsFlavorBuild(
            package=fl_name,
            raw_status=raw_code,
            details=details,
            srcmd5=_resolve_flavor_srcmd5(fl_name, meta, prior_fl),
            last_success=last_succ,
            history_unresolved=unres,
            log_url=log_url,
        ),
        missing_status,
    )


def _assemble_target_build(
    stream: StreamConfig,
    target: BuildTarget,
    pkg_name: str,
    flavors: tuple[str, ...] | None,
    meta: ProjectMetadataSnapshot,
    target_results: Mapping[str, ObsRawStatus] | None,
    target_history: Mapping[str, ObsJobHistoryOutcome] | None,
    reusable_prior: ObsTargetBuild | None,
    *,
    history_checked_at: int | None,
    history_error: str | None,
    target_status_error: str | None,
) -> ObsTargetBuild:
    prior_flavors = (
        {item.package: item for item in reusable_prior.flavors} if reusable_prior else {}
    )
    in_obs = flavors is not None
    eff_flavors = flavors if flavors is not None else (pkg_name,)

    built_flavors: list[ObsFlavorBuild] = []
    any_missing = False
    for fl_name in eff_flavors:
        fl_build, missing = _assemble_flavor_build(
            stream,
            target,
            fl_name,
            in_obs=in_obs,
            meta=meta,
            target_results=target_results,
            target_history=target_history,
            prior_fl=prior_flavors.get(fl_name),
        )
        built_flavors.append(fl_build)
        any_missing = any_missing or missing

    prior_confirmed = reusable_prior.history_confirmed if reusable_prior is not None else False
    prior_err = reusable_prior.history_error if reusable_prior is not None else None
    eff_confirmed = (history_checked_at is not None) or prior_confirmed
    eff_err = (
        history_error if (target_history is not None or history_error is not None) else prior_err
    )
    status_err: str | None = None
    if in_obs:
        if target_status_error is not None:
            status_err = target_status_error
        elif any_missing:
            status_err = "OBS target or package status unavailable"
    return ObsTargetBuild(
        target_id=target.target_id,
        label=target.label,
        repository=target.repository,
        architecture=target.architecture,
        flavors=tuple(built_flavors),
        history_confirmed=eff_confirmed,
        history_error=eff_err,
        status_error=status_err,
    )


def assemble_obs_package_fact(
    stream: StreamConfig,
    pkg_name: str,
    meta: ProjectMetadataSnapshot,
    live_results: ObsBuildResultList,
    histories: Mapping[str, Mapping[str, ObsJobHistoryOutcome]],
    hist_checked: Mapping[str, int | None],
    hist_errors: Mapping[str, str | None],
    prior_fact: ObsBuildFact | None,
) -> ObsBuildFact:
    """Merge live OBS statuses, source index hashes, and target job history into ObsBuildFact."""
    flavors = meta.inventory.get(pkg_name)
    targets = {
        tid: _assemble_target_build(
            stream,
            target,
            pkg_name,
            flavors,
            meta,
            live_results.targets.get(tid),
            histories.get(tid),
            (
                prior_fact.reusable_target(
                    obs_api_url=stream.obs_api_url,
                    obs_project=stream.obs_project,
                    target=target,
                )
                if prior_fact is not None
                else None
            ),
            history_checked_at=hist_checked.get(tid),
            history_error=hist_errors.get(tid),
            target_status_error=live_results.target_errors.get(tid),
        )
        for tid, target in stream.targets.items()
    }
    return ObsBuildFact(
        name=pkg_name,
        obs_project=stream.obs_project,
        in_obs_inventory=flavors is not None,
        targets=targets,
        source_index_confirmed=meta.source_index_checked_at is not None,
        source_index_error=meta.source_index_error,
        obs_api_url=stream.obs_api_url,
    )


def _is_due_header_candidate(
    fl_build: ObsFlavorBuild,
    cooldown_sec: int,
    ts: int,
) -> bool:
    succ = fl_build.last_success
    if (
        succ is None
        or succ.version is not None
        or not succ.has_resolvable_identity
        or fl_build.history_unresolved
    ):
        return False
    attempted = succ.version_attempted_at
    return attempted is None or (ts - attempted) > cooldown_sec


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

    candidates: list[tuple[int, int, str, str, str, int, int]] = []
    for pkg_id, fact in facts_by_pkg_id.items():
        for tid, t_build in fact.targets.items():
            if t_build.history_error is not None:
                continue
            for fl_idx, fl_build in enumerate(t_build.flavors):
                if not _is_due_header_candidate(fl_build, cooldown_sec, ts):
                    continue
                assert fl_build.last_success is not None
                attempted = fl_build.last_success.version_attempted_at
                candidates.append(
                    (
                        0 if attempted is None else 1,
                        attempted or 0,
                        fact.name,
                        tid,
                        fl_build.package,
                        pkg_id,
                        fl_idx,
                    )
                )

    if not candidates:
        return 0
    candidates.sort()

    resolved_count = 0
    for _, _, _, tid, fl_name, pkg_id, fl_idx in candidates[:batch_size]:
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
                fl_name,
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
