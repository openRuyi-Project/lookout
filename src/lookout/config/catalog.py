# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Base catalog model, regular-file TOML reader, and cross-table assembly."""

import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from lookout.config._common import ConfigError, canonical_digest
from lookout.config.packages import PackagePolicy, parse_packages
from lookout.config.streams import StreamConfig, parse_streams
from lookout.config.versions import VersionTrack, parse_versions


@dataclass(frozen=True, slots=True)
class ResolvedCatalog:
    """Validated, deeply immutable snapshot of streams, package policies, and version tracks."""

    streams: Mapping[str, StreamConfig]
    packages: Mapping[str, PackagePolicy]
    tracks: Mapping[str, VersionTrack]
    catalog_digest: str


def read_toml(path: Path) -> dict[str, Any]:
    """Read one regular UTF-8 TOML file and translate decode failures to ConfigError."""
    # Check S_ISREG via stat() before open() to reject directories or pipes
    # while still chaining FileNotFoundError and raw UnicodeDecodeError (PEP 3134).

    if "\x00" in str(path):
        raise ConfigError(f"{path!r}: path must not contain null characters")
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise ConfigError(f"{path}: expected a regular file")
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except OSError as err:
        raise ConfigError(f"{path}: cannot read TOML file: {err}") from err
    except UnicodeDecodeError as err:
        raise ConfigError(f"{path}: TOML file is not valid UTF-8: {err}") from err
    except tomllib.TOMLDecodeError as err:
        raise ConfigError(f"{path}: invalid TOML syntax: {err}") from err


def validate_track_references(
    packages: Mapping[str, PackagePolicy],
    tracks: Mapping[str, VersionTrack],
    source_context: Path | str,
) -> None:
    """Ensure every package compare and watch binding points to a defined track."""
    # Validate cross-table bindings during catalog assembly so packages.py
    # never depends on versions.py, while dangling track names still fail at load time.

    for policy in packages.values():
        referenced = (policy.compare, *policy.watch) if policy.compare else policy.watch
        for track_id in referenced:
            if track_id not in tracks:
                raise ConfigError(
                    f"{source_context}: package '{policy.package_name}' references "
                    f"unknown track '{track_id}'"
                )


def assemble_resolved_catalog(
    streams: dict[str, StreamConfig],
    packages: dict[str, PackagePolicy],
    tracks: dict[str, VersionTrack],
) -> ResolvedCatalog:
    """Compute the top-level catalog digest and freeze all three entity mappings."""
    catalog_digest = canonical_digest(
        {
            "packages": {pkg: policy.fingerprint for pkg, policy in packages.items()},
            "streams": {sid: stream.fingerprint for sid, stream in streams.items()},
            "tracks": {tid: track.fingerprint for tid, track in tracks.items()},
        }
    )
    return ResolvedCatalog(
        streams=MappingProxyType(streams),
        packages=MappingProxyType(packages),
        tracks=MappingProxyType(tracks),
        catalog_digest=catalog_digest,
    )


def load_catalog_dir(catalog_dir: Path) -> ResolvedCatalog:
    """Load and cross-validate streams.toml, versions.toml, and packages.toml."""
    streams_path = catalog_dir / "streams.toml"
    versions_path = catalog_dir / "versions.toml"
    packages_path = catalog_dir / "packages.toml"

    streams = parse_streams(read_toml(streams_path), streams_path)
    tracks = parse_versions(read_toml(versions_path), versions_path)
    packages = parse_packages(read_toml(packages_path), packages_path)

    validate_track_references(packages, tracks, packages_path)
    return assemble_resolved_catalog(streams, packages, tracks)
