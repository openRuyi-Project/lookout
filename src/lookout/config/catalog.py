# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Base catalog model, regular-file TOML reader, and unified catalog assembly."""

import hashlib
import json
import stat
import tomllib
from collections.abc import KeysView, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from lookout.config._common import (
    ConfigError,
    ScalarValue,
    canonical_digest,
    canonical_json,
    is_table,
    require_table,
    validate_package_name,
)
from lookout.config.dependencies import (
    EMPTY_DEPENDENCIES,
    DependencyConfig,
    parse_dependencies,
)
from lookout.config.overlay import (
    filter_enabled_streams,
    merge_dependency_tables,
    patched_package_entries,
    patched_stream_entries,
    validate_overlay_sections,
)
from lookout.config.packages import PackagePolicy, PackageRules, parse_packages
from lookout.config.streams import StreamConfig, parse_streams
from lookout.config.versions import VersionTrack, apply_version_overrides, parse_versions

_STREAMS_FILE = "streams.toml"
_VERSIONS_FILE = "versions.toml"
_PACKAGES_FILE = "packages.toml"
_DEPENDENCIES_FILE = "dependencies.toml"
_REQUIRED_CATALOG_FILENAMES = (_STREAMS_FILE, _VERSIONS_FILE, _PACKAGES_FILE)
CATALOG_FILENAMES = (*_REQUIRED_CATALOG_FILENAMES, _DEPENDENCIES_FILE)


@dataclass(frozen=True, slots=True)
class CatalogDeclarations:
    """Public inputs before host overrides and branch inheritance."""

    package_json: Mapping[str, str]
    track_ids: KeysView[str]

    def package(self, name: str) -> dict[str, Any] | None:
        """Return a detached declaration, never a synthesized default."""
        data = self.package_json.get(name)
        return json.loads(data) if data is not None else None


@dataclass(frozen=True, slots=True)
class ResolvedCatalog:
    """Validated, deeply immutable snapshot of streams, package policies, and version tracks."""

    streams: Mapping[str, StreamConfig]
    packages: Mapping[str, PackageRules]
    tracks: Mapping[str, VersionTrack]
    track_options: Mapping[str, ScalarValue]
    catalog_digest: str
    declarations: CatalogDeclarations = field(repr=False, compare=False)
    dependencies: DependencyConfig = EMPTY_DEPENDENCIES

    def active_watches(self, policy: PackagePolicy) -> tuple[VersionTrack, ...]:
        """Resolve each available watch once, in declared order."""
        return tuple(self.tracks[k] for k in dict.fromkeys(policy.watch) if k in self.tracks)

    def declared_policy_for(
        self, package_name: str, stream_id: str | None = None
    ) -> PackagePolicy | None:
        """Resolve explicit rules without synthesizing a default comparison track."""
        validate_package_name(package_name, "policy_for.package_name")
        if stream_id is not None and stream_id not in self.streams:
            raise ConfigError(f"policy_for.stream_id: unknown active stream '{stream_id}'")

        rules = self.packages.get(package_name)
        return rules.resolve(stream_id) if rules is not None else None

    def policy_for(self, package_name: str, stream_id: str | None = None) -> PackagePolicy:
        """Undeclared packages compare against their namesake track."""
        return self.declared_policy_for(package_name, stream_id) or PackagePolicy(
            package_name=package_name, comparison_track=package_name
        )


@dataclass(frozen=True, slots=True)
class BaseCatalog:
    """Independently validated base catalog paired with source identity and raw tables.

    Callers must treat raw_streams and raw_packages as deeply immutable snapshots.
    """

    catalog: ResolvedCatalog
    raw_streams: Mapping[str, Any]
    raw_packages: Mapping[str, Any]
    raw_dependencies: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    source_dir: Path | None = None
    raw_digest: bytes = b""
    stamps: tuple[tuple[int, ...] | None, ...] = ()


def _file_stamp(path: Path) -> tuple[int, ...]:
    if "\x00" in str(path):
        raise ConfigError(f"{path!r}: path must not contain null characters")
    try:
        info = path.stat()
    except OSError as err:
        raise ConfigError(f"{path}: cannot read TOML file: {err}") from err
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError(f"{path}: expected a regular file")
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _optional_file_stamp(path: Path) -> tuple[int, ...] | None:
    try:
        return _file_stamp(path)
    except ConfigError as err:
        if isinstance(err.__cause__, FileNotFoundError):
            return None
        raise


def read_regular_bytes(path: Path) -> bytes:
    """Reject directories and pipes before opening the file."""
    _file_stamp(path)
    try:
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


def render_catalog_entry(name: str, fields: Mapping[str, Any]) -> str:
    """Keep the next top-level key outside this entry when pasting a draft."""
    import tomlkit

    table = tomlkit.inline_table()
    for key, value in fields.items():
        table[key] = value
    return tomlkit.dumps({name: table}).strip()


def _check_declared_tracks(
    pkg_name: str,
    policy: PackagePolicy,
    raw_entry: Mapping[str, Any],
    tracks: Mapping[str, VersionTrack],
    context: str,
) -> None:
    raw_compare = raw_entry.get("compare")
    if isinstance(raw_compare, str) and raw_compare not in tracks:
        raise ConfigError(
            f"{context}: package '{pkg_name}' references unknown track '{raw_compare}'"
        )
    if "watch" in raw_entry:
        for track_id in policy.watch:
            if track_id not in tracks:
                raise ConfigError(
                    f"{context}: package '{pkg_name}' references unknown track '{track_id}'"
                )


def validate_declared_policies(
    packages: Mapping[str, PackageRules],
    declared_raw: Mapping[str, Any],
    streams: Mapping[str, StreamConfig],
    tracks: Mapping[str, VersionTrack],
    source_context: Path | str,
) -> None:
    """Ensure declared branch IDs and compare/watch tracks exist in streams and tracks."""
    # Checking only newly declared bindings rejects typos in base and overlay while
    # allowing explicit [versions] '<track> = false' removals to leave base bindings untracked.
    ctx = str(source_context)
    for pkg_name, raw_entry in declared_raw.items():
        if not is_table(raw_entry):
            continue
        rules = packages[pkg_name]
        _check_declared_tracks(pkg_name, rules.shared, raw_entry, tracks, ctx)
        raw_branches = raw_entry.get("branches")
        if is_table(raw_branches):
            for stream_id, raw_branch in raw_branches.items():
                if stream_id not in streams:
                    raise ConfigError(
                        f"{ctx}: package '{pkg_name}' references "
                        f"unknown branch stream '{stream_id}'"
                    )
                if is_table(raw_branch):
                    _check_declared_tracks(
                        pkg_name,
                        rules.branches[stream_id],
                        raw_branch,
                        tracks,
                        f"{ctx} (branch '{stream_id}')",
                    )


def _read_only_view[V](mapping: Mapping[str, V]) -> Mapping[str, V]:
    return mapping if isinstance(mapping, MappingProxyType) else MappingProxyType(mapping)


def assemble_resolved_catalog(
    streams: Mapping[str, StreamConfig],
    packages: Mapping[str, PackageRules],
    tracks: Mapping[str, VersionTrack],
    track_options: Mapping[str, ScalarValue],
    *,
    declarations: CatalogDeclarations | None = None,
    dependencies: DependencyConfig = EMPTY_DEPENDENCIES,
) -> ResolvedCatalog:
    """Compute the top-level catalog digest and wrap entity mappings in read-only views.

    Callers must not mutate the backing mappings after assembly.
    """
    catalog_digest = canonical_digest(
        {
            "dependencies": dependencies.fingerprint,
            "packages": {pkg: policy.fingerprint for pkg, policy in packages.items()},
            "streams": {sid: stream.fingerprint for sid, stream in streams.items()},
            "track_options": track_options,
            "tracks": {tid: track.fingerprint for tid, track in tracks.items()},
        }
    )
    return ResolvedCatalog(
        streams=_read_only_view(streams),
        packages=_read_only_view(packages),
        tracks=_read_only_view(tracks),
        track_options=_read_only_view(track_options),
        catalog_digest=catalog_digest,
        declarations=declarations or CatalogDeclarations(MappingProxyType({}), tracks.keys()),
        dependencies=dependencies,
    )


def decode_base_catalog(
    raw_streams: Mapping[str, Any],
    raw_versions: Mapping[str, Any],
    raw_packages: Mapping[str, Any],
    *,
    raw_dependencies: Mapping[str, Any] = MappingProxyType({}),
    streams_source: Path | str = _STREAMS_FILE,
    versions_source: Path | str = _VERSIONS_FILE,
    packages_source: Path | str = _PACKAGES_FILE,
    dependencies_source: Path | str = _DEPENDENCIES_FILE,
    source_dir: Path | None = None,
    raw_digest: bytes = b"",
) -> BaseCatalog:
    """Validate base tables independently and bundle raw stream/package tables for overlays."""
    streams = parse_streams(raw_streams, streams_source)
    tracks, track_options = parse_versions(raw_versions, versions_source)
    packages = parse_packages(raw_packages, packages_source)
    dependencies = parse_dependencies(raw_dependencies, dependencies_source)
    validate_declared_policies(packages, raw_packages, streams, tracks, packages_source)
    declarations = CatalogDeclarations(
        MappingProxyType({k: canonical_json(v) for k, v in raw_packages.items()}),
        tracks.keys(),
    )
    return BaseCatalog(
        catalog=assemble_resolved_catalog(
            streams,
            packages,
            tracks,
            track_options,
            declarations=declarations,
            dependencies=dependencies,
        ),
        raw_streams=_read_only_view(raw_streams),
        raw_packages=_read_only_view(raw_packages),
        raw_dependencies=_read_only_view(raw_dependencies),
        source_dir=source_dir,
        raw_digest=raw_digest,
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

    def section(key: str) -> Mapping[str, Any]:
        return require_table(overlay_raw.get(key, {}), f"{source_ctx}: {key}")

    patch_streams = section("streams")
    patch_versions = section("versions")
    patch_packages = section("packages")
    patch_dependencies = section("dependencies")
    if not any(
        (
            patch_streams,
            patch_versions,
            patch_packages,
            patch_dependencies,
            enabled_streams is not None,
        )
    ):
        return base.catalog

    cat = base.catalog
    all_streams = cat.streams
    packages = cat.packages
    tracks, track_options = cat.tracks, cat.track_options
    dependencies = cat.dependencies

    if patch_streams:
        changed = patched_stream_entries(base.raw_streams, patch_streams)
        all_streams = {**cat.streams, **parse_streams(changed, source_ctx)}
    streams = all_streams
    if enabled_streams is not None:
        streams = filter_enabled_streams(
            all_streams, enabled_streams, f"{source_ctx}: runtime.enabled_streams"
        )
    if patch_versions:
        tracks, track_options = apply_version_overrides(
            tracks, track_options, patch_versions, source_ctx
        )
    if patch_packages:
        changed = patched_package_entries(base.raw_packages, patch_packages)
        packages = {**cat.packages, **parse_packages(changed, source_ctx)}
        validate_declared_policies(packages, patch_packages, all_streams, tracks, source_ctx)
    if patch_dependencies:
        dependencies = parse_dependencies(
            merge_dependency_tables(base.raw_dependencies, patch_dependencies), source_ctx
        )

    return assemble_resolved_catalog(
        streams,
        packages,
        tracks,
        track_options,
        declarations=cat.declarations,
        dependencies=dependencies,
    )


def _catalog_stamps(paths: Mapping[str, Path]) -> tuple[tuple[int, ...] | None, ...]:
    return (
        *(_file_stamp(paths[name]) for name in _REQUIRED_CATALOG_FILENAMES),
        _optional_file_stamp(paths[_DEPENDENCIES_FILE]),
    )


def _hash_catalog_buffers(buffers: Mapping[str, bytes | None]) -> bytes:
    hasher = hashlib.sha256()
    for buf in buffers.values():
        if buf is None:
            hasher.update(b"\x00")
        else:
            hasher.update(b"\x01")
            hasher.update(len(buf).to_bytes(8, "big"))
            hasher.update(buf)
    return hasher.digest()


def load_base_catalog(
    catalog_dir: Path,
    *,
    cached: BaseCatalog | None = None,
) -> BaseCatalog:
    """Reuse unchanged local files. A new publication must pass the byte check."""
    paths = {name: catalog_dir / name for name in CATALOG_FILENAMES}
    stamps = _catalog_stamps(paths)
    if cached is not None and cached.source_dir == catalog_dir and cached.stamps == stamps:
        return cached

    buffers: dict[str, bytes | None] = {
        name: read_regular_bytes(paths[name]) for name in _REQUIRED_CATALOG_FILENAMES
    }
    buffers[_DEPENDENCIES_FILE] = (
        read_regular_bytes(paths[_DEPENDENCIES_FILE]) if stamps[-1] is not None else None
    )
    if stamps != _catalog_stamps(paths):
        raise ConfigError(f"{catalog_dir}: catalog changed during read")
    raw_digest = _hash_catalog_buffers(buffers)

    if cached is not None and cached.source_dir == catalog_dir and cached.raw_digest == raw_digest:
        return replace(cached, stamps=stamps)

    raw_streams = parse_toml_bytes(buffers[_STREAMS_FILE] or b"", paths[_STREAMS_FILE])
    raw_versions = parse_toml_bytes(buffers[_VERSIONS_FILE] or b"", paths[_VERSIONS_FILE])
    raw_packages = parse_toml_bytes(buffers[_PACKAGES_FILE] or b"", paths[_PACKAGES_FILE])
    dep_buf = buffers[_DEPENDENCIES_FILE]
    raw_dependencies: Mapping[str, Any] = (
        parse_toml_bytes(dep_buf, paths[_DEPENDENCIES_FILE]) if dep_buf is not None else {}
    )
    base = decode_base_catalog(
        raw_streams,
        raw_versions,
        raw_packages,
        raw_dependencies=raw_dependencies,
        streams_source=paths[_STREAMS_FILE],
        versions_source=paths[_VERSIONS_FILE],
        packages_source=paths[_PACKAGES_FILE],
        dependencies_source=paths[_DEPENDENCIES_FILE],
        source_dir=catalog_dir,
        raw_digest=raw_digest,
    )
    return replace(base, stamps=stamps)


def load_catalog_dir(catalog_dir: Path) -> ResolvedCatalog:
    """Load and cross-validate streams.toml, versions.toml, and packages.toml."""
    return load_base_catalog(catalog_dir).catalog
