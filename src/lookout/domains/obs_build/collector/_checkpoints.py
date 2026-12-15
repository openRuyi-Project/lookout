# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Upstream OBS project metadata and target job-history checkpoint scheduling."""

import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any, cast
from urllib.parse import quote

from lookout.config import StreamConfig, canonical_digest
from lookout.config.streams import BuildTarget
from lookout.domains.obs_build.collector._assembly import (
    OBS_COLLECTOR_VERSION,
    ProjectMetadataSnapshot,
)
from lookout.domains.obs_build.collector._client import ObsTransport, ObsTransportError
from lookout.domains.obs_build.collector._xml import (
    ObsJobHistoryOutcome,
    ObsParseError,
    ObsSourceEntry,
    parse_obs_inventory,
    parse_obs_last_successes,
    parse_obs_source_index,
    validate_obs_project_targets,
)
from lookout.domains.obs_build.models import OBS_DOMAIN_ID
from lookout.kernel import UpstreamEvidenceWrite


@dataclass(frozen=True, slots=True)
class ObsScheduleConfig:
    """Cadence, freshness, backoff, and header-fallback budget for OBS build collection."""

    stale_after_sec: int = 3600
    status_interval_sec: int = 60
    metadata_interval_sec: int = 300
    history_interval_sec: int = 300
    retry_base_sec: int = 120
    retry_max_sec: int = 1800
    history_version_batch_size: int = 12

    def __post_init__(self) -> None:
        for name, val in (
            ("stale_after_sec", self.stale_after_sec),
            ("status_interval_sec", self.status_interval_sec),
            ("metadata_interval_sec", self.metadata_interval_sec),
            ("history_interval_sec", self.history_interval_sec),
            ("retry_base_sec", self.retry_base_sec),
        ):
            if val <= 0:
                raise ValueError(f"ObsScheduleConfig.{name} must be positive")
        if self.retry_max_sec < self.retry_base_sec:
            raise ValueError("ObsScheduleConfig.retry_max_sec must be >= retry_base_sec")
        if self.history_version_batch_size < 0:
            raise ValueError("ObsScheduleConfig.history_version_batch_size must be >= 0")


@dataclass(frozen=True, slots=True)
class StoredUpstreamCheckpoint:
    """Lightweight upstream_evidence row state for OBS metadata or target job history."""

    check_state: str
    input_fingerprint: str
    checked_at: int | None
    failure_count: int
    next_due_at: int
    last_error: str | None
    evidence_json: str | None


def backoff_sec(schedule: ObsScheduleConfig, prior_failures: int) -> int:
    """Compute bounded exponential retry delay from prior consecutive failure count."""
    exponent = min(max(prior_failures, 0), 16)
    return min(schedule.retry_max_sec, schedule.retry_base_sec * (2**exponent))


def _normalized_api(stream: StreamConfig) -> str:
    return stream.obs_api_url.strip().rstrip("/")


def meta_subject_key(stream: StreamConfig) -> str:
    return f"meta:{stream.stream_id}|{_normalized_api(stream)}|{stream.obs_project}"


def history_subject_key(stream: StreamConfig, target: BuildTarget) -> str:
    return (
        f"history:{stream.stream_id}|{_normalized_api(stream)}|{stream.obs_project}"
        f"|{target.repository}|{target.architecture}"
    )


def compute_meta_fingerprint(stream: StreamConfig) -> str:
    return canonical_digest(
        {
            "v": OBS_COLLECTOR_VERSION,
            "api": _normalized_api(stream),
            "project": stream.obs_project,
            "targets": [
                [t.target_id, t.repository, t.architecture] for t in stream.targets.values()
            ],
        }
    )[:32]


def compute_history_fingerprint(stream: StreamConfig, target: BuildTarget) -> str:
    return canonical_digest(
        {
            "v": OBS_COLLECTOR_VERSION,
            "api": _normalized_api(stream),
            "project": stream.obs_project,
            "repo": target.repository,
            "arch": target.architecture,
        }
    )[:32]


def _make_failed_upstream(
    subject_key: str,
    fp: str,
    schedule: ObsScheduleConfig,
    prior_failures: int,
    ts: int,
    error: str,
    *,
    retain_prior_evidence: bool = True,
) -> UpstreamEvidenceWrite:
    return UpstreamEvidenceWrite.failed(
        domain=OBS_DOMAIN_ID,
        subject_key=subject_key,
        input_fingerprint=fp,
        stale_after_sec=schedule.stale_after_sec,
        next_due_at=ts + backoff_sec(schedule, prior_failures),
        error=error,
        retain_prior_evidence=retain_prior_evidence,
    )


def _encode_cached_metadata(meta: ProjectMetadataSnapshot) -> str:
    payload = {
        "inventory": {owner: list(flavors) for owner, flavors in meta.inventory.items()},
        "source_index": {
            pkg: [entry.rev, entry.srcmd5] for pkg, entry in meta.source_index.items()
        },
        "source_index_checked_at": meta.source_index_checked_at,
        "source_index_error": meta.source_index_error,
    }
    return json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _decode_cached_source_entry(entry_raw: object) -> ObsSourceEntry | None:
    if not isinstance(entry_raw, list) or len(cast(list[object], entry_raw)) != 2:
        return None
    rev, md5 = cast(list[object], entry_raw)
    return ObsSourceEntry(
        rev=rev if isinstance(rev, str) else None,
        srcmd5=md5 if isinstance(md5, str) else None,
    )


def _decode_cached_metadata(raw_json: str | None) -> ProjectMetadataSnapshot | None:
    if not raw_json:
        return None
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    d = cast(dict[str, Any], parsed)
    raw_inv = d.get("inventory")
    raw_idx = d.get("source_index")
    if not isinstance(raw_inv, dict) or not isinstance(raw_idx, dict):
        return None
    inv = {
        str(owner): tuple(str(x) for x in cast(list[object], fl))
        for owner, fl in cast(dict[str, object], raw_inv).items()
        if isinstance(fl, list) and fl
    }
    idx: dict[str, ObsSourceEntry] = {}
    for pkg, entry_raw in cast(dict[str, object], raw_idx).items():
        decoded = _decode_cached_source_entry(entry_raw)
        if decoded is not None:
            idx[str(pkg)] = decoded
    checked_raw = d.get("source_index_checked_at")
    err_raw = d.get("source_index_error")
    return ProjectMetadataSnapshot(
        inventory=inv,
        source_index=idx,
        source_index_checked_at=checked_raw if isinstance(checked_raw, int) else None,
        source_index_error=err_raw if isinstance(err_raw, str) else None,
        targets_verified=True,
        refreshed=False,
    )


def _usable_cached_metadata(
    same_cp: StoredUpstreamCheckpoint | None,
) -> ProjectMetadataSnapshot | None:
    # Refuted project/target identity or malformed inventory evicts evidence_json in SQLite,
    # so only verified checkpoints (or transient outages preserving evidence_json) decode here.
    if same_cp is None:
        return None
    cached = _decode_cached_metadata(same_cp.evidence_json)
    if cached is None:
        return None
    if same_cp.check_state != "ok":
        reason = cached.source_index_error or same_cp.last_error or "OBS project metadata degraded"
        return replace(cached, targets_verified=False, source_index_error=reason)
    return cached


def _fetch_fresh_project_metadata(
    stream: StreamConfig,
    client: ObsTransport,
    schedule: ObsScheduleConfig,
    cached: ProjectMetadataSnapshot | None,
    *,
    meta_key: str,
    meta_fp: str,
    prior_failures: int,
    ts: int,
    upstream_writes: list[UpstreamEvidenceWrite],
) -> tuple[ProjectMetadataSnapshot | None, str | None]:
    encoded_proj = quote(stream.obs_project, safe="")
    try:
        validate_obs_project_targets(
            client.get_bytes(f"/source/{encoded_proj}/_meta"),
            stream.obs_project,
            stream.targets.values(),
        )
    except ObsParseError as err:
        reason = f"OBS target verification failed: {err}"
        upstream_writes.append(
            _make_failed_upstream(
                meta_key,
                meta_fp,
                schedule,
                prior_failures,
                ts,
                reason,
                retain_prior_evidence=False,
            )
        )
        return None, reason
    except ObsTransportError as err:
        reason = f"OBS project metadata unavailable: {err}"
        upstream_writes.append(
            _make_failed_upstream(meta_key, meta_fp, schedule, prior_failures, ts, reason)
        )
        if cached is not None:
            return replace(cached, targets_verified=False, source_index_error=reason), None
        return None, reason

    try:
        inventory = parse_obs_inventory(client.get_bytes(f"/source/{encoded_proj}"))
    except ObsParseError as err:
        reason = f"OBS source inventory invalid: {err}"
        upstream_writes.append(
            _make_failed_upstream(
                meta_key,
                meta_fp,
                schedule,
                prior_failures,
                ts,
                reason,
                retain_prior_evidence=False,
            )
        )
        return None, reason
    except ObsTransportError as err:
        reason = f"OBS source inventory unavailable: {err}"
        upstream_writes.append(
            _make_failed_upstream(meta_key, meta_fp, schedule, prior_failures, ts, reason)
        )
        if cached is not None:
            return replace(cached, targets_verified=False, source_index_error=reason), None
        return None, reason

    src_index: Mapping[str, ObsSourceEntry] = cached.source_index if cached is not None else {}
    src_checked = cached.source_index_checked_at if cached is not None else None
    src_error: str | None = None
    try:
        src_index = parse_obs_source_index(
            client.get_bytes(f"/source/{encoded_proj}?view=info&parse=1")
        )
        src_checked = ts
    except (ObsTransportError, ObsParseError) as err:
        src_error = f"OBS source index unavailable: {err}"

    fresh_meta = ProjectMetadataSnapshot(
        inventory=inventory,
        source_index=src_index,
        source_index_checked_at=src_checked,
        source_index_error=src_error,
        targets_verified=True,
        refreshed=True,
    )
    retry_step = min(schedule.metadata_interval_sec, schedule.retry_base_sec)
    next_due = ts + (schedule.metadata_interval_sec if src_error is None else retry_step)
    upstream_writes.append(
        UpstreamEvidenceWrite.fresh(
            domain=OBS_DOMAIN_ID,
            subject_key=meta_key,
            evidence_json=_encode_cached_metadata(fresh_meta),
            input_fingerprint=meta_fp,
            stale_after_sec=schedule.stale_after_sec,
            next_due_at=next_due,
        )
    )
    return fresh_meta, None


def resolve_project_metadata(
    stream: StreamConfig,
    client: ObsTransport,
    schedule: ObsScheduleConfig,
    checkpoint: StoredUpstreamCheckpoint | None,
    *,
    status_only: bool,
    ts: int,
    upstream_writes: list[UpstreamEvidenceWrite],
) -> tuple[ProjectMetadataSnapshot | None, str | None, bool]:
    """Return usable metadata snapshot, fatal metadata error, and whether network probe ran."""
    meta_key = meta_subject_key(stream)
    meta_fp = compute_meta_fingerprint(stream)
    same_cp = (
        checkpoint if (checkpoint is not None and checkpoint.input_fingerprint == meta_fp) else None
    )
    cached = _usable_cached_metadata(same_cp)
    if status_only:
        return cached, None, False
    if same_cp is not None and ts < same_cp.next_due_at:
        if cached is not None:
            return cached, None, False
        return None, same_cp.last_error or "OBS project metadata unavailable", False
    meta, err = _fetch_fresh_project_metadata(
        stream,
        client,
        schedule,
        cached,
        meta_key=meta_key,
        meta_fp=meta_fp,
        prior_failures=same_cp.failure_count if same_cp is not None else 0,
        ts=ts,
        upstream_writes=upstream_writes,
    )
    return meta, err, True


def poll_target_histories(
    stream: StreamConfig,
    client: ObsTransport,
    schedule: ObsScheduleConfig,
    checkpoints: Mapping[str, StoredUpstreamCheckpoint],
    *,
    enabled: bool,
    ts: int,
    upstream_writes: list[UpstreamEvidenceWrite],
) -> tuple[
    dict[str, Mapping[str, ObsJobHistoryOutcome]],
    dict[str, int | None],
    dict[str, str | None],
]:
    """Poll due per-target _jobhistory endpoints when target verification is healthy."""
    histories: dict[str, Mapping[str, ObsJobHistoryOutcome]] = {}
    checked_at_by_tid: dict[str, int | None] = {}
    errors_by_tid: dict[str, str | None] = {}
    encoded_proj = quote(stream.obs_project, safe="")

    for tid, target in stream.targets.items():
        h_key = history_subject_key(stream, target)
        h_fp = compute_history_fingerprint(stream, target)
        cp = checkpoints.get(h_key)
        same_cp = cp if (cp is not None and cp.input_fingerprint == h_fp) else None
        checked_at_by_tid[tid] = same_cp.checked_at if same_cp is not None else None

        if not enabled:
            errors_by_tid[tid] = None
            continue
        if same_cp is not None and ts < same_cp.next_due_at:
            errors_by_tid[tid] = None if same_cp.check_state == "ok" else same_cp.last_error
            continue

        prior_failures = same_cp.failure_count if same_cp is not None else 0
        repo_q = quote(target.repository, safe="")
        arch_q = quote(target.architecture, safe="")
        path = f"/build/{encoded_proj}/{repo_q}/{arch_q}/_jobhistory?code=lastfailures"
        try:
            histories[tid] = parse_obs_last_successes(client.get_bytes(path))
            checked_at_by_tid[tid] = ts
            errors_by_tid[tid] = None
            upstream_writes.append(
                UpstreamEvidenceWrite.fresh(
                    domain=OBS_DOMAIN_ID,
                    subject_key=h_key,
                    evidence_json="{}",
                    input_fingerprint=h_fp,
                    stale_after_sec=schedule.stale_after_sec,
                    next_due_at=ts + schedule.history_interval_sec,
                )
            )
        except (ObsTransportError, ObsParseError) as err:
            reason = f"OBS job history unavailable: {err}"
            errors_by_tid[tid] = reason
            upstream_writes.append(
                _make_failed_upstream(h_key, h_fp, schedule, prior_failures, ts, reason)
            )
    return histories, checked_at_by_tid, errors_by_tid
