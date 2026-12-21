# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Distribution stream models and streams.toml parsing."""

import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from lookout.config._common import (
    ConfigError,
    entity_fingerprint,
    optional_field,
    parse_http_base_url,
    parse_tuple,
    reject_unknown_keys,
    require_table,
    require_trimmed_str,
    required_field,
    split_url_safely,
    validate_identifier,
    validate_package_name,
)

_STREAM_KEYS = frozenset(
    {
        "display_name",
        "git_repo_url",
        "git_branch",
        "obs_api_url",
        "obs_web_url",
        "obs_project",
        "targets",
        "spec_macro_packages",
        "spec_macros",
    }
)
# Literal inputs only: configuration must not become a second RPM macro language.
_SPEC_LITERALS = {
    "__python": re.compile(r"/usr/bin/python3(?:\.[0-9]+)?"),
    "dist": re.compile(r"\.[A-Za-z0-9._]+"),
}
_TARGET_KEYS = frozenset({"label", "repository", "architecture"})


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
    git_repo_url: str
    git_branch: str
    obs_api_url: str
    obs_web_url: str | None
    obs_project: str
    targets: Mapping[str, BuildTarget]
    spec_macro_packages: tuple[str, ...] = ()
    spec_macros: Mapping[str, str] = MappingProxyType({})
    fingerprint: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "spec_macros", MappingProxyType(dict(self.spec_macros)))
        # Hash targets as an ordered list so reordering UI target columns changes
        # the stream fingerprint, while field order inside each target remains irrelevant.
        fp = entity_fingerprint(
            {
                "display_name": self.display_name,
                "git_branch": self.git_branch,
                "git_repo_url": self.git_repo_url,
                "obs_api_url": self.obs_api_url,
                "obs_project": self.obs_project,
                "obs_web_url": self.obs_web_url,
                "spec_macro_packages": self.spec_macro_packages,
                "spec_macros": self.spec_macros,
                "targets": [asdict(target) for target in self.targets.values()],
            }
        )
        object.__setattr__(self, "fingerprint", fp)


def _parse_git_ref_or_repo(value: object, context: str) -> str:
    # Leading '-' turns a branch or repo string into a git CLI option flag.
    raw = require_trimmed_str(value, context)
    if raw.startswith("-") or not raw.isprintable():
        raise ConfigError(f"{context}: value must be printable and must not start with '-'")
    split_url_safely(raw, context)
    return raw


def _parse_target(target_id: str, raw: Mapping[str, Any], context: str) -> BuildTarget:
    reject_unknown_keys(raw, _TARGET_KEYS, context)
    return BuildTarget(
        target_id=target_id,
        label=required_field(raw, "label", context, require_trimmed_str),
        repository=required_field(raw, "repository", context, require_trimmed_str),
        architecture=required_field(raw, "architecture", context, validate_identifier),
    )


def _parse_targets(raw_value: object, context: str) -> Mapping[str, BuildTarget]:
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
    return MappingProxyType(targets)


def _parse_spec_macros(value: object, context: str) -> dict[str, str]:
    raw = require_table(value, context)
    reject_unknown_keys(raw, frozenset(_SPEC_LITERALS), context)
    macros = {k: require_trimmed_str(v, f"{context}.{k}") for k, v in raw.items()}
    for key, literal in macros.items():
        if not _SPEC_LITERALS[key].fullmatch(literal):
            raise ConfigError(f"{context}.{key}: expected a literal RPM profile value")
    return macros


def _parse_package_tuple(value: object, context: str) -> tuple[str, ...]:
    return parse_tuple(value, context, validate_package_name)


def _parse_stream(stream_id: str, raw: Mapping[str, Any], context: str) -> StreamConfig:
    reject_unknown_keys(raw, _STREAM_KEYS, context)
    return StreamConfig(
        stream_id=stream_id,
        display_name=required_field(raw, "display_name", context, require_trimmed_str),
        git_repo_url=required_field(raw, "git_repo_url", context, _parse_git_ref_or_repo),
        git_branch=required_field(raw, "git_branch", context, _parse_git_ref_or_repo),
        obs_api_url=required_field(raw, "obs_api_url", context, parse_http_base_url),
        obs_web_url=optional_field(raw, "obs_web_url", context, parse_http_base_url, None),
        obs_project=required_field(raw, "obs_project", context, require_trimmed_str),
        targets=required_field(raw, "targets", context, _parse_targets),
        spec_macros=optional_field(
            raw, "spec_macros", context, _parse_spec_macros, dict[str, str]()
        ),
        spec_macro_packages=optional_field(
            raw, "spec_macro_packages", context, _parse_package_tuple, ()
        ),
    )


def parse_streams(
    raw_streams: Mapping[str, Any],
    source_path: Path | str,
) -> Mapping[str, StreamConfig]:
    """Parse all stream definitions from a decoded streams.toml mapping."""
    streams: dict[str, StreamConfig] = {}
    for stream_id, stream_val in raw_streams.items():
        context = f"{source_path}: streams.{stream_id}"
        raw = require_table(stream_val, context)
        validate_identifier(stream_id, context)
        streams[stream_id] = _parse_stream(stream_id, raw, context)
    return MappingProxyType(streams)
