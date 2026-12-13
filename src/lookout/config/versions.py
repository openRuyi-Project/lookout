# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Upstream version track model and nvchecker-compatible versions.toml parsing."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from lookout.config._common import (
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
    options: Mapping[str, ScalarValue]
    fingerprint: str


def _parse_track(track_id: str, raw: Mapping[str, Any], context: str) -> VersionTrack:
    source = required_field(raw, "source", context, require_trimmed_str)
    options: dict[str, ScalarValue] = {}
    for key, val in raw.items():
        if key != "source":
            opt_ctx = f"{context}.{key}"
            validate_identifier(key, opt_ctx)
            options[key] = require_scalar(val, opt_ctx)

    # Hash the flat nvchecker track table so migration and audit tools match,
    # and wrap the fresh options dict in MappingProxyType before returning.

    return VersionTrack(
        track_id=track_id,
        source=source,
        options=MappingProxyType(options),
        fingerprint=entity_fingerprint({"source": source, **options}),
    )


def parse_versions(
    raw_versions: Mapping[str, Any],
    source_path: Path | str,
) -> dict[str, VersionTrack]:
    """Parse all version tracks from a decoded versions.toml mapping, skipping __config__."""
    tracks: dict[str, VersionTrack] = {}
    for track_id, track_val in raw_versions.items():
        raw = require_table(track_val, f"{source_path}: {track_id}")
        if track_id != "__config__":
            context = f"{source_path}: tracks.{track_id}"
            validate_track_id(track_id, context)
            tracks[track_id] = _parse_track(track_id, raw, context)
    return tracks
