# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""POSIX atomic file writer and fault-tolerant hot-reload catalog manager."""

import logging
import os
import stat
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from lookout.config._common import ConfigError
from lookout.config.catalog import (
    CATALOG_FILENAMES,
    BaseCatalog,
    ResolvedCatalog,
    apply_overlay,
    parse_catalog_buffers,
    parse_toml_bytes,
    read_catalog_buffers,
    read_regular_bytes,
)
from lookout.config.overlay import validate_overlay_sections
from lookout.config.packages import PackagePolicy
from lookout.config.runtime import DEFAULT_RUNTIME, RuntimeSettings, parse_runtime_section

_LOGGER = logging.getLogger(__name__)
_PUBLIC_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH


class _HasFingerprint(Protocol):
    @property
    def fingerprint(self) -> str: ...


@dataclass(frozen=True, slots=True)
class _ManagerSnapshot:
    base_key: tuple[Path, bytes]
    base_bundle: BaseCatalog
    overlay_bytes: bytes | None
    current: ResolvedCatalog
    settings: RuntimeSettings


def atomic_write_bytes(target: Path, data: bytes, *, mode: int = _PUBLIC_FILE_MODE) -> None:
    """Write bytes to a same-directory tempfile, fsync, chmod, and atomically replace target."""
    # Create the tempfile in target.parent so os.replace stays on one filesystem,
    # and start from mkstemp's 0600 permissions before applying the requested mode.

    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _has_dir_entry(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _select_catalog_dir(builtin_dir: Path, hot_catalog_dir: Path | None) -> Path:
    # Avoid Path.exists()/is_dir() because genericpath swallows all OSError (including ELOOP).
    # Only a genuinely absent hot_catalog_dir or empty directory falls back to builtin_dir.
    if hot_catalog_dir is None:
        return builtin_dir
    try:
        hot_catalog_dir.lstat()
    except FileNotFoundError:
        return builtin_dir
    except OSError as err:
        raise ConfigError(f"{hot_catalog_dir}: cannot inspect hot_catalog_dir: {err}") from err

    try:
        dir_mode = hot_catalog_dir.stat().st_mode
        if stat.S_ISDIR(dir_mode) and not any(
            _has_dir_entry(hot_catalog_dir / name) for name in CATALOG_FILENAMES
        ):
            return builtin_dir
    except OSError as err:
        raise ConfigError(f"{hot_catalog_dir}: cannot inspect hot_catalog_dir: {err}") from err
    return hot_catalog_dir


def _changed_keys(
    old_map: Mapping[str, _HasFingerprint],
    new_map: Mapping[str, _HasFingerprint],
) -> set[str]:
    changed = set(old_map.keys() ^ new_map.keys())
    for key in old_map.keys() & new_map.keys():
        if old_map[key].fingerprint != new_map[key].fingerprint:
            changed.add(key)
    return changed


def _bind_track_changes(
    changed_tracks: set[str],
    policies: Iterable[PackagePolicy],
) -> set[str]:
    affected_pkgs: set[str] = set()
    for policy in policies:
        if policy.disabled:
            continue
        compare_track = policy.compare if policy.compare is not None else policy.package_name
        if compare_track in changed_tracks or changed_tracks.intersection(policy.watch):
            affected_pkgs.add(policy.package_name)
    return affected_pkgs


def _diff_affected_packages(old: ResolvedCatalog, new: ResolvedCatalog) -> set[str]:
    changed_pkgs = _changed_keys(old.packages, new.packages)
    changed_tracks = _changed_keys(old.tracks, new.tracks)
    if not changed_tracks:
        return changed_pkgs

    # Unqualified tracks ('@' not in tid) implicitly map to a same-named package unless
    # overridden in packages; '<pkg>@<channel>' auxiliary tracks require explicit binding.
    all_policies = (*old.packages.values(), *new.packages.values())
    affected = changed_pkgs | _bind_track_changes(changed_tracks, all_policies)
    for track_id in changed_tracks:
        if "@" not in track_id and track_id not in old.packages and track_id not in new.packages:
            affected.add(track_id)
    return affected


class CatalogManager:
    """Hold the active catalog snapshot and reload safely without dropping last known-good state."""

    def __init__(self, builtin_dir: Path, overlay_path: Path | None = None) -> None:
        self._builtin_dir = builtin_dir
        self._overlay_path = overlay_path
        self._snapshot = self._build_snapshot(previous=None)

    @property
    def current(self) -> ResolvedCatalog:
        """Return the active, deeply immutable resolved catalog."""
        return self._snapshot.current

    @property
    def settings(self) -> RuntimeSettings:
        """Return the active host runtime settings."""
        return self._snapshot.settings

    def _resolve_base(
        self,
        active_dir: Path,
        previous: _ManagerSnapshot | None,
    ) -> tuple[tuple[Path, bytes], BaseCatalog]:
        buffers = read_catalog_buffers(active_dir)
        base_key = (active_dir, buffers.digest)
        # Reuse the validated base bundle whenever the three base TOML buffers are unchanged.
        if previous is not None and previous.base_key == base_key:
            return base_key, previous.base_bundle
        return base_key, parse_catalog_buffers(buffers)

    def _build_snapshot(self, *, previous: _ManagerSnapshot | None) -> _ManagerSnapshot:
        if self._overlay_path is None:
            base_key, base_bundle = self._resolve_base(self._builtin_dir, previous)
            return _ManagerSnapshot(
                base_key=base_key,
                base_bundle=base_bundle,
                overlay_bytes=None,
                current=base_bundle.catalog,
                settings=DEFAULT_RUNTIME,
            )

        overlay_path = self._overlay_path
        overlay_bytes = read_regular_bytes(overlay_path)
        overlay_raw = parse_toml_bytes(overlay_bytes, overlay_path)
        source_ctx = str(overlay_path)
        validate_overlay_sections(overlay_raw, source_ctx)
        settings = parse_runtime_section(overlay_raw, source_ctx)

        active_dir = _select_catalog_dir(self._builtin_dir, settings.hot_catalog_dir)
        base_key, base_bundle = self._resolve_base(active_dir, previous)

        if (
            previous is not None
            and previous.base_key == base_key
            and previous.overlay_bytes == overlay_bytes
        ):
            current = previous.current
        else:
            current = apply_overlay(
                base_bundle,
                overlay_raw,
                enabled_streams=settings.enabled_streams,
                source=overlay_path,
            )

        return _ManagerSnapshot(
            base_key=base_key,
            base_bundle=base_bundle,
            overlay_bytes=overlay_bytes,
            current=current,
            settings=settings,
        )

    def reload_if_changed(self) -> tuple[bool, set[str]]:
        """Reload configuration and report catalog changes.

        Return whether the effective catalog digest changed and the packages
        affected by policy or track changes.

        A changed catalog may affect no packages. Changes that leave the
        effective catalog digest unchanged return (False, set()). Failed reloads
        retain the last known-good snapshot.
        """
        prev = self._snapshot
        try:
            next_snap = self._build_snapshot(previous=prev)
        except (ConfigError, OSError) as err:
            _LOGGER.warning(
                "Catalog hot reload failed; retaining last known-good snapshot: %s",
                err,
            )
            return False, set()

        self._snapshot = next_snap
        if next_snap.current.catalog_digest == prev.current.catalog_digest:
            return False, set()
        return True, _diff_affected_packages(prev.current, next_snap.current)
