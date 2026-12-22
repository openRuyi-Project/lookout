# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Upstream version track model, __config__ options, and versions.toml parsing."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from lookout.config._common import (
    ConfigError,
    ScalarValue,
    entity_fingerprint,
    require_scalar,
    require_table,
    require_trimmed_str,
    required_field,
    validate_identifier,
    validate_track_id,
)


@dataclass(frozen=True, slots=True)
class VersionTrack:
    """One nvchecker-compatible upstream version probing track."""

    track_id: str
    source: str
    options: Mapping[str, ScalarValue] = field(default_factory=lambda: MappingProxyType({}))
    series: str | None = field(default=None, kw_only=True, compare=False)
    fingerprint: str = field(init=False)

    def __post_init__(self) -> None:
        fp = entity_fingerprint({"source": self.source, **self.options})
        object.__setattr__(self, "fingerprint", fp)


def _parse_scalar_options(
    raw: Mapping[str, Any],
    context: str,
    *,
    skip_key: str | None = None,
) -> dict[str, ScalarValue]:
    options: dict[str, ScalarValue] = {}
    for key, val in raw.items():
        if key != skip_key:
            opt_ctx = f"{context}.{key}"
            validate_identifier(key, opt_ctx)
            options[key] = require_scalar(val, opt_ctx)
    return options


def crate_series(base: str) -> str:
    """Compatibility line of an already validated numeric SemVer triple."""
    major, minor, _ = base.split(".")
    if major != "0":
        return major
    return f"0.{minor}" if minor != "0" else base


def _expand_series(
    source: str, options: dict[str, ScalarValue], context: str
) -> str:
    series = require_trimmed_str(options.pop("series"), f"{context}.series")
    if source != "crates_index" or options.keys() != {"cratesio"}:
        raise ConfigError(f"{context}: series requires only source='crates_index' and cratesio")
    crate = require_trimmed_str(options["cratesio"], f"{context}.cratesio")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", crate):
        raise ConfigError(f"{context}: invalid cratesio name")
    if not re.fullmatch(r"[1-9][0-9]*|0\.[1-9][0-9]*|0\.0\.(?:0|[1-9][0-9]*)", series):
        raise ConfigError(f"{context}.series: expected a major, 0.minor or exact 0.0.patch")
    # Compile before hashing: changing the spelling alone must not invalidate a probe.
    suffix = r"\.[0-9]+" * (2 - series.count("."))
    options.update(
        include_regex="^" + re.escape(series) + suffix + r"(?:\+[^ ]+)?$",
        from_pattern="[+].*$",
        to_pattern="",
    )
    return series


def _parse_track(track_id: str, raw: Mapping[str, Any], context: str) -> VersionTrack:
    source = required_field(raw, "source", context, require_trimmed_str)
    options = _parse_scalar_options(raw, context, skip_key="source")
    series = _expand_series(source, options, context) if "series" in options else None
    return VersionTrack(
        track_id=track_id,
        series=series,
        source=source,
        options=MappingProxyType(options),
    )


def _apply_version_entries(
    raw_entries: Mapping[str, Any],
    tracks: dict[str, VersionTrack],
    options: dict[str, ScalarValue],
    source_path: Path | str,
    *,
    allow_removal: bool,
) -> None:
    for key, val in raw_entries.items():
        if key == "__config__":
            cfg_ctx = f"{source_path}: __config__"
            options.update(_parse_scalar_options(require_table(val, cfg_ctx), cfg_ctx))
            continue
        context = f"{source_path}: tracks.{key}"
        validate_track_id(key, context)
        if allow_removal and val is False:
            tracks.pop(key, None)
        else:
            tracks[key] = _parse_track(key, require_table(val, context), context)


def parse_versions(
    raw_versions: Mapping[str, Any],
    source_path: Path | str,
) -> tuple[Mapping[str, VersionTrack], Mapping[str, ScalarValue]]:
    """Parse all version tracks and reserved __config__ options from versions.toml."""
    tracks: dict[str, VersionTrack] = {}
    options: dict[str, ScalarValue] = {}
    _apply_version_entries(raw_versions, tracks, options, source_path, allow_removal=False)
    return MappingProxyType(tracks), MappingProxyType(options)


def apply_version_overrides(
    base_tracks: Mapping[str, VersionTrack],
    base_options: Mapping[str, ScalarValue],
    patch_versions: Mapping[str, Any],
    source_path: Path | str,
) -> tuple[Mapping[str, VersionTrack], Mapping[str, ScalarValue]]:
    """Apply host [versions] track replacements, exclusions (false), and __config__ patches."""
    tracks = dict(base_tracks)
    options = dict(base_options)
    _apply_version_entries(patch_versions, tracks, options, source_path, allow_removal=True)
    return MappingProxyType(tracks), MappingProxyType(options)
