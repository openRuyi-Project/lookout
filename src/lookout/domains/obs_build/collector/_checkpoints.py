# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Upstream OBS project metadata and target job-history checkpoint scheduling."""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from urllib.parse import quote

from lookout.config import StreamConfig
from lookout.domains.obs_build._evidence import (
    ProjectMetadataSnapshot,
    StoredUpstreamCheckpoint,
    compute_history_fingerprint,
    compute_meta_fingerprint,
    decode_metadata,
    encode_metadata,
    history_subject_key,
    meta_subject_key,
)
from lookout.domains.obs_build.collector._assembly import TargetHistory
from lookout.domains.obs_build.collector._client import ObsTransport, ObsTransportError
from lookout.domains.obs_build.collector._xml import (
    ObsParseError,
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
    status_stale_after_sec: int = 300
    status_interval_sec: int = 60
    metadata_interval_sec: int = 300
    history_interval_sec: int = 300
    retry_base_sec: int = 120
    retry_max_sec: int = 1800
    history_version_batch_size: int = 12

    def __post_init__(self) -> None:
        for name, val in (
            ("stale_after_sec", self.stale_after_sec),
            ("status_stale_after_sec", self.status_stale_after_sec),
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


def backoff_sec(schedule: ObsScheduleConfig, prior_failures: int) -> int:
    """Compute bounded exponential retry delay from prior consecutive failure count."""
    exponent = min(max(prior_failures, 0), 16)
    return min(schedule.retry_max_sec, schedule.retry_base_sec * (2**exponent))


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


def _usable_cached_metadata(
    checkpoint: StoredUpstreamCheckpoint | None,
) -> ProjectMetadataSnapshot | None:
    if checkpoint is None:
        return None
    cached = decode_metadata(checkpoint.evidence_json)
    if cached is not None and checkpoint.last_error is not None:
        return replace(cached, targets_verified=False, source_index_error=checkpoint.last_error)
    return cached


@dataclass(frozen=True, slots=True)
class MetadataFailure:
    reason: str
    attempted: bool


def resolve_project_metadata(
    stream: StreamConfig,
    client: ObsTransport,
    schedule: ObsScheduleConfig,
    checkpoint: StoredUpstreamCheckpoint | None,
    *,
    status_only: bool,
    ts: int,
    upstream_writes: list[UpstreamEvidenceWrite],
) -> ProjectMetadataSnapshot | MetadataFailure | None:
    """A status poll without verified inventory must wait for a full poll."""
    cached = _usable_cached_metadata(checkpoint)
    if status_only:
        # A live _result cannot renew the project inventory or its target bindings.
        if checkpoint is None or checkpoint.stale_at is None or ts >= checkpoint.stale_at:
            return None
        return cached
    if checkpoint is not None and ts < checkpoint.next_due_at:
        if cached is not None:
            return cached
        assert checkpoint.last_error is not None
        return MetadataFailure(checkpoint.last_error, attempted=False)
    meta_key = meta_subject_key(stream)
    meta_fp = compute_meta_fingerprint(stream)
    prior_failures = checkpoint.failure_count if checkpoint else 0
    encoded_proj = quote(stream.obs_project, safe="")
    stage = "target verification"
    try:
        validate_obs_project_targets(
            client.get_bytes(f"/source/{encoded_proj}/_meta"),
            stream.obs_project,
            stream.targets.values(),
        )
        stage = "source inventory"
        inventory = parse_obs_inventory(client.get_bytes(f"/source/{encoded_proj}"))
    except (ObsTransportError, ObsParseError) as err:
        # An outage does not invalidate a previously verified scope. A refutation does.
        transient = isinstance(err, ObsTransportError)
        reason = f"OBS {stage} failed: {err}"
        upstream_writes.append(
            _make_failed_upstream(
                meta_key,
                meta_fp,
                schedule,
                prior_failures,
                ts,
                reason,
                retain_prior_evidence=transient,
            )
        )
        if transient and cached is not None:
            return replace(cached, targets_verified=False, source_index_error=reason)
        return MetadataFailure(reason, attempted=True)

    fresh_meta = _with_source_index(client, encoded_proj, inventory, cached, ts)
    interval = schedule.metadata_interval_sec
    if fresh_meta.source_index_error:
        interval = min(interval, schedule.retry_base_sec)
    upstream_writes.append(
        UpstreamEvidenceWrite.fresh(
            domain=OBS_DOMAIN_ID,
            subject_key=meta_key,
            evidence_json=encode_metadata(fresh_meta),
            input_fingerprint=meta_fp,
            stale_after_sec=schedule.stale_after_sec,
            next_due_at=ts + interval,
        )
    )
    return fresh_meta


def _with_source_index(
    client: ObsTransport,
    encoded_proj: str,
    inventory: Mapping[str, tuple[str, ...]],
    cached: ProjectMetadataSnapshot | None,
    ts: int,
) -> ProjectMetadataSnapshot:
    try:
        index = parse_obs_source_index(
            client.get_bytes(f"/source/{encoded_proj}?view=info&parse=1")
        )
    except (ObsTransportError, ObsParseError) as err:
        return ProjectMetadataSnapshot(
            inventory,
            cached.source_index if cached else {},
            cached.source_index_checked_at if cached else None,
            f"OBS source index unavailable: {err}",
            targets_verified=True,
        )
    return ProjectMetadataSnapshot(inventory, index, ts, None, targets_verified=True)


def poll_target_histories(
    stream: StreamConfig,
    client: ObsTransport,
    schedule: ObsScheduleConfig,
    checkpoints: Mapping[str, StoredUpstreamCheckpoint],
    *,
    enabled: bool,
    ts: int,
    upstream_writes: list[UpstreamEvidenceWrite],
) -> dict[str, TargetHistory]:
    """Return only refreshed or degraded histories, not empty success markers."""
    histories: dict[str, TargetHistory] = {}
    if not enabled:
        return histories
    encoded_proj = quote(stream.obs_project, safe="")
    for tid, target in stream.targets.items():
        h_key = history_subject_key(stream, target)
        cp = checkpoints.get(h_key)
        if cp is not None and ts < cp.next_due_at:
            if cp.check_state != "ok":
                histories[tid] = TargetHistory(error=cp.last_error)
            continue

        h_fp = compute_history_fingerprint(stream, target)
        prior_failures = cp.failure_count if cp is not None else 0
        repo_q = quote(target.repository, safe="")
        arch_q = quote(target.architecture, safe="")
        path = f"/build/{encoded_proj}/{repo_q}/{arch_q}/_jobhistory?code=lastfailures"
        try:
            histories[tid] = TargetHistory(entries=parse_obs_last_successes(client.get_bytes(path)))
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
            histories[tid] = TargetHistory(error=reason)
            upstream_writes.append(
                _make_failed_upstream(h_key, h_fp, schedule, prior_failures, ts, reason)
            )
    return histories
