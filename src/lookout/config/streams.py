# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Distribution stream models and streams.toml parsing."""

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from lookout.config._common import (
    ConfigError,
    canonical_digest,
    optional_field,
    reject_unknown_keys,
    require_str_tuple,
    require_table,
    require_trimmed_str,
    required_field,
    validate_identifier,
)

type VersionPolicy = Literal["latest", "same_minor"]

_STREAM_KEYS = frozenset(
    {
        "display_name",
        "version_policy",
        "git_repo_url",
        "git_branch",
        "obs_api_url",
        "obs_web_url",
        "obs_project",
        "targets",
        "spec_macro_packages",
    }
)
_TARGET_KEYS = frozenset({"label", "repository", "architecture"})


# Note: frozen=True blocks attribute reassignment; slots=True cuts per-object memory.


@dataclass(frozen=True, slots=True)
class BuildTarget:
    """One OBS build target keyed by target_id (for example, rva23 and rva20 share riscv64)."""

    target_id: str
    label: str
    repository: str
    architecture: str


@dataclass(frozen=True, slots=True)
class StreamConfig:
    """Source repository, OBS project, and build targets for one distribution stream."""

    stream_id: str
    display_name: str
    version_policy: VersionPolicy
    git_repo_url: str
    git_branch: str
    obs_api_url: str
    obs_web_url: str | None
    obs_project: str
    targets: Mapping[str, BuildTarget]
    spec_macro_packages: tuple[str, ...]
    fingerprint: str


def _parse_version_policy(value: object, context: str) -> VersionPolicy:
    if value == "latest":
        return "latest"
    if value == "same_minor":
        return "same_minor"
    raise ConfigError(f"{context}: expected 'latest' or 'same_minor', got {value!r}")


def _parse_target(target_id: str, raw: Mapping[str, Any], context: str) -> BuildTarget:
    reject_unknown_keys(raw, _TARGET_KEYS, context)
    return BuildTarget(
        target_id=target_id,
        label=required_field(raw, "label", context, require_trimmed_str),
        repository=required_field(raw, "repository", context, require_trimmed_str),
        architecture=required_field(raw, "architecture", context, validate_identifier),
    )


def _parse_targets(raw_value: object, context: str) -> dict[str, BuildTarget]:
    raw_targets = require_table(raw_value, context)
    if not raw_targets:
        raise ConfigError(f"{context}: must declare at least one target")

    targets: dict[str, BuildTarget] = {}
    seen_coords: set[tuple[str, str]] = set()
    for target_id, target_val in raw_targets.items():
        target_ctx = f"{context}.{target_id}"
        raw_target = require_table(target_val, target_ctx)
        validate_identifier(target_id, target_ctx)
        target = _parse_target(target_id, raw_target, target_ctx)
        coord = (target.repository, target.architecture)
        if coord in seen_coords:
            raise ConfigError(
                f"{target_ctx}: duplicate OBS coordinate "
                f"({target.repository!r}, {target.architecture!r})"
            )
        seen_coords.add(coord)
        targets[target_id] = target
    return targets


def _parse_stream(stream_id: str, raw: Mapping[str, Any], context: str) -> StreamConfig:
    reject_unknown_keys(raw, _STREAM_KEYS, context)

    display_name = required_field(raw, "display_name", context, require_trimmed_str)
    version_policy = required_field(raw, "version_policy", context, _parse_version_policy)
    git_repo_url = required_field(raw, "git_repo_url", context, require_trimmed_str)
    git_branch = required_field(raw, "git_branch", context, require_trimmed_str)
    obs_api_url = required_field(raw, "obs_api_url", context, require_trimmed_str)
    obs_web_url = optional_field(raw, "obs_web_url", context, require_trimmed_str, None)
    obs_project = required_field(raw, "obs_project", context, require_trimmed_str)
    targets = required_field(raw, "targets", context, _parse_targets)
    spec_macro_packages = optional_field(raw, "spec_macro_packages", context, require_str_tuple, ())

    # Note: Hash targets as an ordered list so reordering UI target columns changes
    # the stream fingerprint, while field order inside each target remains irrelevant.

    fingerprint = canonical_digest(
        {
            "display_name": display_name,
            "git_branch": git_branch,
            "git_repo_url": git_repo_url,
            "obs_api_url": obs_api_url,
            "obs_project": obs_project,
            "obs_web_url": obs_web_url,
            "spec_macro_packages": spec_macro_packages,
            "targets": [asdict(target) for target in targets.values()],
            "version_policy": version_policy,
        }
    )[:32]
    return StreamConfig(
        stream_id=stream_id,
        display_name=display_name,
        version_policy=version_policy,
        git_repo_url=git_repo_url,
        git_branch=git_branch,
        obs_api_url=obs_api_url,
        obs_web_url=obs_web_url,
        obs_project=obs_project,
        targets=MappingProxyType(targets),
        spec_macro_packages=spec_macro_packages,
        fingerprint=fingerprint,
    )


def parse_streams(raw_streams: Mapping[str, Any], source_path: Path) -> dict[str, StreamConfig]:
    """Parse all stream definitions from a decoded streams.toml mapping."""
    streams: dict[str, StreamConfig] = {}
    for stream_id, stream_val in raw_streams.items():
        context = f"{source_path}: streams.{stream_id}"
        raw = require_table(stream_val, context)
        validate_identifier(stream_id, context)
        streams[stream_id] = _parse_stream(stream_id, raw, context)
    return streams
