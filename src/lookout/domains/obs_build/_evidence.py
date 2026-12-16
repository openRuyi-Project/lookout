# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""OBS checkpoint identities and the persisted project snapshot shared by readers and writers."""

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from types import MappingProxyType
from typing import Final, TypeGuard, cast

from lookout.config import StreamConfig, canonical_digest
from lookout.config.streams import BuildTarget


def has_control_or_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 32 or code == 127 or 0xD800 <= code <= 0xDFFF:
            return True
    return False


def is_obs_name(value: object) -> TypeGuard[str]:
    if not isinstance(value, str) or not value or value in (".", ".."):
        return False
    if "/" in value or "\\" in value or "=" in value:
        return False
    return not has_control_or_surrogate(value) and not any(ch.isspace() for ch in value)


@dataclass(frozen=True, slots=True)
class ObsSourceEntry:
    """OBS sourceinfolist revision metadata for one OBS package entry."""

    rev: str | None
    srcmd5: str | None


OBS_COLLECTOR_VERSION: Final[int] = 2


@dataclass(frozen=True, slots=True)
class ProjectMetadataSnapshot:
    """Project inventory and independently refreshed source revisions."""

    inventory: Mapping[str, tuple[str, ...]]
    source_index: Mapping[str, ObsSourceEntry]
    source_index_checked_at: int | None
    source_index_error: str | None
    targets_verified: bool

    def source_fresh_at(self, now: int, stale_after_sec: int) -> bool:
        return (
            self.source_index_error is None
            and self.source_index_checked_at is not None
            and now < self.source_index_checked_at + stale_after_sec
        )


@dataclass(frozen=True, slots=True)
class StoredUpstreamCheckpoint:
    """Lightweight upstream_evidence row state for OBS metadata or target job history."""

    check_state: str
    stale_at: int | None
    stale_after_sec: int
    failure_count: int
    next_due_at: int
    last_error: str | None
    evidence_json: str | None

    def __post_init__(self) -> None:
        if (self.check_state == "error") != (self.evidence_json is None):
            raise ValueError("OBS checkpoint evidence conflicts with check_state")
        if (self.check_state == "ok") != (self.last_error is None):
            raise ValueError("OBS checkpoint last_error conflicts with check_state")

    def fresh_at(self, now: int) -> bool:
        return self.check_state == "ok" and self.stale_at is not None and now < self.stale_at


def _normalized_api(stream: StreamConfig) -> str:
    return stream.obs_api_url.strip().rstrip("/")


def meta_subject_key(stream: StreamConfig) -> str:
    return f"meta:{stream.stream_id}|{_normalized_api(stream)}|{stream.obs_project}"


def history_subject_key(stream: StreamConfig, target: BuildTarget) -> str:
    # The checkpoint stores timing, not results another stream could consume.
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


def read_checkpoints(
    conn: sqlite3.Connection, stream: StreamConfig
) -> dict[str, StoredUpstreamCheckpoint]:
    """Read only checkpoints for the requested configuration in the caller's snapshot."""
    expected = {meta_subject_key(stream): compute_meta_fingerprint(stream)}
    for target in stream.targets.values():
        expected[history_subject_key(stream, target)] = compute_history_fingerprint(stream, target)
    placeholders = ",".join("?" for _ in expected)
    rows = conn.execute(
        f"""
        SELECT subject_key, check_state, input_fingerprint, stale_at, stale_after_sec,
               failure_count, next_due_at, last_error, evidence_json
        FROM upstream_evidence
        WHERE domain = 'obs_build' AND subject_key IN ({placeholders})
        """,
        tuple(expected),
    )
    return {
        row["subject_key"]: StoredUpstreamCheckpoint(
            check_state=row["check_state"],
            stale_at=row["stale_at"],
            stale_after_sec=row["stale_after_sec"],
            failure_count=row["failure_count"],
            next_due_at=row["next_due_at"],
            last_error=row["last_error"],
            evidence_json=row["evidence_json"],
        )
        for row in rows
        if row["input_fingerprint"] == expected[row["subject_key"]]
    }


def encode_metadata(meta: ProjectMetadataSnapshot) -> str:
    if not meta.targets_verified:
        raise ValueError("cannot persist an unverified OBS project")
    payload = {
        "inventory": dict(meta.inventory),
        "source_index": {
            pkg: [entry.rev, entry.srcmd5] for pkg, entry in meta.source_index.items()
        },
        "source_index_checked_at": meta.source_index_checked_at,
        "source_index_error": meta.source_index_error,
    }
    return json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def validate_inventory(raw: Mapping[str, object]) -> dict[str, tuple[str, ...]]:
    """Every flavor has one owner, which must itself be in the inventory."""
    result: dict[str, tuple[str, ...]] = {}
    seen: set[str] = set()
    for owner, group in raw.items():
        if not isinstance(group, list) or not group:
            raise ValueError("OBS inventory requires non-empty flavor lists")
        names: list[str] = []
        for name in cast(list[object], group):
            if not is_obs_name(name) or name in seen:
                raise ValueError("invalid or duplicate OBS inventory flavor")
            names.append(name)
            seen.add(name)
        result[owner] = tuple(names)
    if not raw.keys() <= seen:
        raise ValueError("OBS inventory missing flavor owner")
    return result


def _source_entry(package: str, entry: object) -> ObsSourceEntry:
    match entry:
        case [str() | None as rev, str() | None as md5] if (
            is_obs_name(package) and rev != "" and md5 != ""
        ):
            return ObsSourceEntry(rev, md5)
        case _:
            raise ValueError("invalid OBS source_index entry")


# Share only the immutable content. Freshness belongs to each reader's clock.
@lru_cache(maxsize=2)
def decode_metadata(raw_json: str | None) -> ProjectMetadataSnapshot | None:
    if raw_json is None:
        return None
    match json.loads(raw_json):
        case {
            "inventory": owners,
            "source_index": index,
            "source_index_checked_at": int() | None as checked,
            "source_index_error": str() | None as error,
        } if isinstance(owners, dict) and isinstance(index, dict):
            if error == "":
                raise ValueError("empty OBS source_index_error")
            if isinstance(checked, bool) or (checked is None and (index or error is None)):
                raise ValueError("invalid OBS source_index_checked_at")
            inventory = validate_inventory(cast(dict[str, object], owners))
            sources = {
                name: _source_entry(name, entry)
                for name, entry in cast(dict[str, object], index).items()
            }
            return ProjectMetadataSnapshot(
                MappingProxyType(inventory),
                MappingProxyType(sources),
                checked,
                error,
                targets_verified=True,
            )
        case _:
            raise ValueError("invalid OBS project metadata")
