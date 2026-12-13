# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Base catalog model, regular-file TOML reader, and unified catalog assembly."""

import hashlib
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from lookout.config._common import ConfigError, canonical_digest, require_table
from lookout.config.overlay import (
    filter_enabled_streams,
    merge_package_tables,
    merge_stream_tables,
    validate_overlay_sections,
)
from lookout.config.packages import PackagePolicy, parse_packages
from lookout.config.streams import StreamConfig, parse_streams
from lookout.config.versions import VersionTrack, parse_versions

_STREAMS_FILE = "streams.toml"
_VERSIONS_FILE = "versions.toml"
_PACKAGES_FILE = "packages.toml"
CATALOG_FILENAMES = (_STREAMS_FILE, _VERSIONS_FILE, _PACKAGES_FILE)


@dataclass(frozen=True, slots=True)
class CatalogBuffers:
    """In-memory raw bytes and combined SHA-256 digest of the three base TOML files."""

    catalog_dir: Path
    streams: bytes
    versions: bytes
    packages: bytes
    digest: bytes


@dataclass(frozen=True, slots=True)
class ResolvedCatalog:
    """Validated, deeply immutable snapshot of streams, package policies, and version tracks."""

    streams: Mapping[str, StreamConfig]
    packages: Mapping[str, PackagePolicy]
    tracks: Mapping[str, VersionTrack]
    catalog_digest: str


@dataclass(frozen=True, slots=True)
class BaseCatalog:
    """Independently validated base catalog paired with raw stream and package tables."""

    catalog: ResolvedCatalog
    raw_streams: Mapping[str, Any]
    raw_packages: Mapping[str, Any]


def read_regular_bytes(path: Path) -> bytes:
    """Read raw bytes from a regular file while rejecting null paths and special files."""
    # Check S_ISREG via stat() before reading to reject directories or pipes
    # while still chaining FileNotFoundError (PEP 3134).

    if "\x00" in str(path):
        raise ConfigError(f"{path!r}: path must not contain null characters")
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise ConfigError(f"{path}: expected a regular file")
        return path.read_bytes()
    except OSError as err:
        raise ConfigError(f"{path}: cannot read TOML file: {err}") from err


def parse_toml_bytes(raw_bytes: bytes, path: Path) -> dict[str, Any]:
    """Decode UTF-8 TOML bytes and translate decode failures to ConfigError."""
    try:
        return tomllib.loads(raw_bytes.decode("utf-8"))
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


def _read_only_view[V](mapping: Mapping[str, V]) -> Mapping[str, V]:
    return mapping if isinstance(mapping, MappingProxyType) else MappingProxyType(mapping)


def assemble_resolved_catalog(
    streams: Mapping[str, StreamConfig],
    packages: Mapping[str, PackagePolicy],
    tracks: Mapping[str, VersionTrack],
) -> ResolvedCatalog:
    """Compute the top-level catalog digest and wrap entity mappings in read-only views.

    Callers must not mutate the backing mappings after assembly.
    """
    catalog_digest = canonical_digest(
        {
            "packages": {pkg: policy.fingerprint for pkg, policy in packages.items()},
            "streams": {sid: stream.fingerprint for sid, stream in streams.items()},
            "tracks": {tid: track.fingerprint for tid, track in tracks.items()},
        }
    )
    return ResolvedCatalog(
        streams=_read_only_view(streams),
        packages=_read_only_view(packages),
        tracks=_read_only_view(tracks),
        catalog_digest=catalog_digest,
    )


def decode_base_catalog(
    raw_streams: Mapping[str, Any],
    raw_versions: Mapping[str, Any],
    raw_packages: Mapping[str, Any],
    *,
    streams_source: Path | str = _STREAMS_FILE,
    versions_source: Path | str = _VERSIONS_FILE,
    packages_source: Path | str = _PACKAGES_FILE,
) -> BaseCatalog:
    """Validate base tables independently and bundle raw stream/package tables for overlays."""
    streams = parse_streams(raw_streams, streams_source)
    tracks = parse_versions(raw_versions, versions_source)
    packages = parse_packages(raw_packages, packages_source)
    validate_track_references(packages, tracks, packages_source)
    return BaseCatalog(
        catalog=assemble_resolved_catalog(streams, packages, tracks),
        raw_streams=_read_only_view(raw_streams),
        raw_packages=_read_only_view(raw_packages),
    )


def apply_overlay(
    base: BaseCatalog,
    overlay_raw: Mapping[str, Any],
    *,
    enabled_streams: tuple[str, ...] | None = None,
    source: Path | str = "<overlay>",
) -> ResolvedCatalog:
    """Assemble raw overlay patches over a validated BaseCatalog and run the unified parsers."""
    source_ctx = str(source)
    validate_overlay_sections(overlay_raw, source_ctx)

    streams: Mapping[str, StreamConfig] = base.catalog.streams
    if "streams" in overlay_raw:
        patch_streams = require_table(overlay_raw["streams"], f"{source_ctx}: streams")
        if patch_streams:
            merged_raw_streams = merge_stream_tables(base.raw_streams, patch_streams)
            streams = parse_streams(merged_raw_streams, source_ctx)
    if enabled_streams is not None:
        streams = filter_enabled_streams(
            streams, enabled_streams, f"{source_ctx}: runtime.enabled_streams"
        )

    packages: Mapping[str, PackagePolicy] = base.catalog.packages
    if "packages" in overlay_raw:
        packages_ctx = f"{source_ctx}: packages"
        patch_packages = require_table(overlay_raw["packages"], packages_ctx)
        if patch_packages:
            merged_raw_packages = merge_package_tables(base.raw_packages, patch_packages)
            packages = parse_packages(merged_raw_packages, source_ctx)
            validate_track_references(packages, base.catalog.tracks, packages_ctx)

    if streams is base.catalog.streams and packages is base.catalog.packages:
        return base.catalog
    return assemble_resolved_catalog(streams, packages, base.catalog.tracks)


def read_catalog_buffers(catalog_dir: Path) -> CatalogBuffers:
    """Read streams.toml, versions.toml, and packages.toml once and digest their raw bytes."""
    streams = read_regular_bytes(catalog_dir / _STREAMS_FILE)
    versions = read_regular_bytes(catalog_dir / _VERSIONS_FILE)
    packages = read_regular_bytes(catalog_dir / _PACKAGES_FILE)
    hasher = hashlib.sha256()
    for buf in (streams, versions, packages):
        hasher.update(len(buf).to_bytes(8, "big"))
        hasher.update(buf)
    return CatalogBuffers(
        catalog_dir=catalog_dir,
        streams=streams,
        versions=versions,
        packages=packages,
        digest=hasher.digest(),
    )


def parse_catalog_buffers(buffers: CatalogBuffers) -> BaseCatalog:
    """Parse and cross-validate a pre-read CatalogBuffers bundle."""
    streams_path = buffers.catalog_dir / _STREAMS_FILE
    versions_path = buffers.catalog_dir / _VERSIONS_FILE
    packages_path = buffers.catalog_dir / _PACKAGES_FILE
    return decode_base_catalog(
        parse_toml_bytes(buffers.streams, streams_path),
        parse_toml_bytes(buffers.versions, versions_path),
        parse_toml_bytes(buffers.packages, packages_path),
        streams_source=streams_path,
        versions_source=versions_path,
        packages_source=packages_path,
    )


def load_catalog_dir(catalog_dir: Path) -> ResolvedCatalog:
    """Load and cross-validate streams.toml, versions.toml, and packages.toml."""
    return parse_catalog_buffers(read_catalog_buffers(catalog_dir)).catalog
