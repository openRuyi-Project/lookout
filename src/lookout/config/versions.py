# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Upstream version track model, __config__ options, and versions.toml parsing."""

import re
from collections.abc import Mapping
from dataclasses import InitVar, dataclass, field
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

RELEASE_TRIPLE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
CRATE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")


@dataclass(frozen=True, slots=True)
class VersionTrack:
    """One nvchecker-compatible upstream version probing track."""

    track_id: str
    source: str
    options: Mapping[str, ScalarValue] = field(default_factory=dict[str, ScalarValue])
    series: str | None = field(default=None, kw_only=True)
    context: InitVar[str | None] = field(default=None, kw_only=True)
    fingerprint: str = field(init=False)

    def accepts_version(self, version: str) -> bool:
        """The runner strips build metadata; never publish a preview or a different line."""
        if self.series is None:
            return True
        return bool(RELEASE_TRIPLE.fullmatch(version)) and crate_series(version) == self.series

    def __post_init__(self, context: str | None) -> None:
        ctx = context or f"tracks.{self.track_id}"
        options = _parse_scalar_options(self.options, ctx)
        if "source" in options:
            raise ConfigError(f"{ctx}: source is not a provider option")
        if "series" in options or self.series is not None:
            if self.series is not None and "series" in options:
                raise ConfigError(f"{ctx}: duplicate series")
            line = require_trimmed_str(options.pop("series", self.series), f"{ctx}.series")
            if self.source != "crates_index" or options.keys() != {"cratesio"}:
                raise ConfigError(f"{ctx}: series requires only source='crates_index' and cratesio")
            object.__setattr__(self, "series", line)
            identity = _series_identity(options["cratesio"], line, ctx)
        elif self.source == "crates_index":
            # Custom selectors do not prove a Cargo line, even if the regex looks similar.
            identity = {**options, "series": None}
        else:
            identity = options
        object.__setattr__(self, "options", MappingProxyType(options))
        fp = entity_fingerprint({"source": self.source, **identity})
        object.__setattr__(self, "fingerprint", fp)


def _parse_scalar_options(
    raw: Mapping[str, Any],
    context: str,
) -> dict[str, ScalarValue]:
    options: dict[str, ScalarValue] = {}
    for key, val in raw.items():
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


def _series_identity(project: object, series: str, context: str) -> dict[str, ScalarValue]:
    crate = require_trimmed_str(project, f"{context}.cratesio")
    if not CRATE_NAME.fullmatch(crate):
        raise ConfigError(f"{context}: invalid cratesio name")
    if not re.fullmatch(r"[1-9][0-9]*|0\.[1-9][0-9]*|0\.0\.(?:0|[1-9][0-9]*)", series):
        raise ConfigError(f"{context}.series: expected a major, 0.minor or exact 0.0.patch")
    # Preserve the stored identity of declared lines. Changing the worker wire
    # format alone must not schedule thousands of unchanged network probes.
    suffix = r"\.[0-9]+" * (2 - series.count("."))
    return dict(
        cratesio=crate,
        include_regex="^" + re.escape(series) + suffix + r"(?:\+[^ ]+)?$",
        from_pattern="[+].*$",
        to_pattern="",
    )


def _parse_track(track_id: str, raw: Mapping[str, Any], context: str) -> VersionTrack:
    source = required_field(raw, "source", context, require_trimmed_str)
    options = dict(raw)
    del options["source"]
    return VersionTrack(track_id, source, options, context=context)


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
