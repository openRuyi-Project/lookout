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
import threading
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lookout.config._common import ConfigError
from lookout.config.catalog import (
    CATALOG_FILENAMES,
    BaseCatalog,
    ResolvedCatalog,
    apply_overlay,
    load_base_catalog,
    parse_toml_bytes,
    read_regular_bytes,
)
from lookout.config.overlay import validate_overlay_sections
from lookout.config.packages import PackagePolicy, PackageRules
from lookout.config.runtime import RuntimeSettings, parse_runtime_section
from lookout.config.versions import VersionTrack

_LOGGER = logging.getLogger(__name__)
_PUBLIC_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH


@dataclass(frozen=True, slots=True)
class _ManagerSnapshot:
    base: BaseCatalog
    overlay_bytes: bytes | None
    current: ResolvedCatalog
    settings: RuntimeSettings
    removed_tracks: frozenset[str]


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


def _has_hot_catalog(hot_dir: Path) -> bool:
    # Avoid Path.exists()/is_dir() because genericpath swallows all OSError (including ELOOP),
    # and probe known filenames via lstat() so traverse-only (0111) directories still work.
    if not _has_dir_entry(hot_dir):
        return False
    dir_mode = hot_dir.stat().st_mode
    if not stat.S_ISDIR(dir_mode):
        return True
    return any(_has_dir_entry(hot_dir / name) for name in CATALOG_FILENAMES)


def _load_effective_base(
    builtin_dir: Path,
    hot_dir: Path | None,
    cached: BaseCatalog | None,
) -> BaseCatalog:
    if hot_dir is not None:
        try:
            if _has_hot_catalog(hot_dir):
                return load_base_catalog(hot_dir, cached=cached)
        except (ConfigError, OSError) as err:
            _LOGGER.warning(
                "Hot catalog %s is unusable; falling back to built-in catalog: %s",
                hot_dir,
                err,
            )
    return load_base_catalog(builtin_dir, cached=cached)


def _changed_keys(
    old_map: Mapping[str, PackageRules | VersionTrack],
    new_map: Mapping[str, PackageRules | VersionTrack],
) -> set[str]:
    changed = set(old_map.keys() ^ new_map.keys())
    for key in old_map.keys() & new_map.keys():
        if old_map[key].fingerprint != new_map[key].fingerprint:
            changed.add(key)
    return changed


def _rules_use_tracks(
    rules: PackageRules,
    streams: Mapping[str, Any],
    changed_tracks: set[str],
) -> bool:
    candidates: Iterable[PackagePolicy] = (rules.shared,)
    if streams and rules.branches:
        candidates = (rules.resolve(sid) for sid in streams)
    for policy in candidates:
        track = policy.comparison_track
        if (track is not None and track in changed_tracks) or not changed_tracks.isdisjoint(
            policy.watch
        ):
            return True
    return False


def _diff_affected_packages(old: ResolvedCatalog, new: ResolvedCatalog) -> set[str]:
    affected = _changed_keys(old.packages, new.packages)
    changed_tracks = _changed_keys(old.tracks, new.tracks)
    if not changed_tracks:
        return affected

    # Added, deleted, or modified policies are already in affected; remaining policies
    # have identical bindings, and '@'-qualified auxiliary tracks never bind implicitly.
    for pkg_name, rules in new.packages.items():
        if pkg_name in affected:
            continue
        if _rules_use_tracks(rules, new.streams, changed_tracks):
            affected.add(pkg_name)

    affected.update(
        track_id
        for track_id in changed_tracks
        if "@" not in track_id and track_id not in new.packages
    )
    return affected


class CatalogManager:
    """Hold the active catalog snapshot and reload safely without dropping last known-good state."""

    def __init__(self, builtin_dir: Path, overlay_path: Path | None = None) -> None:
        self._builtin_dir = builtin_dir
        self._overlay_path = overlay_path
        self._lock = threading.Lock()
        self._snapshot = self._build_snapshot(previous=None)

    @property
    def current(self) -> ResolvedCatalog:
        """Return the active, deeply immutable resolved catalog."""
        return self._snapshot.current

    @property
    def settings(self) -> RuntimeSettings:
        """Return the active host runtime settings."""
        return self._snapshot.settings

    @property
    def removed_tracks(self) -> frozenset[str]:
        """Explicit removals, even if a track was already absent from the base."""
        return self._snapshot.removed_tracks

    def _build_snapshot(self, *, previous: _ManagerSnapshot | None) -> _ManagerSnapshot:
        overlay_bytes: bytes | None = None
        overlay_raw: Mapping[str, Any] = {}
        source_ctx = "<overlay>"
        if self._overlay_path is not None:
            overlay_bytes = read_regular_bytes(self._overlay_path)
            overlay_raw = parse_toml_bytes(overlay_bytes, self._overlay_path)
            source_ctx = str(self._overlay_path)

        validate_overlay_sections(overlay_raw, source_ctx)
        settings = parse_runtime_section(overlay_raw, source_ctx)
        base = _load_effective_base(
            self._builtin_dir,
            settings.hot_catalog_dir,
            previous.base if previous is not None else None,
        )

        if (
            previous is not None
            and base.catalog is previous.base.catalog
            and overlay_bytes == previous.overlay_bytes
        ):
            current = previous.current
        else:
            current = apply_overlay(
                base,
                overlay_raw,
                enabled_streams=settings.enabled_streams,
                source=source_ctx,
            )

        return _ManagerSnapshot(
            base=base,
            overlay_bytes=overlay_bytes,
            current=current,
            settings=settings,
            removed_tracks=frozenset(
                k for k, v in overlay_raw.get("versions", {}).items() if v is False
            ),
        )

    def _refresh_locked(self) -> ResolvedCatalog:
        try:
            self._snapshot = self._build_snapshot(previous=self._snapshot)
        except (ConfigError, OSError) as err:
            _LOGGER.warning(
                "Catalog hot reload failed; retaining last known-good snapshot: %s", err
            )
        return self._snapshot.current

    def reload_catalog(self) -> ResolvedCatalog:
        """Reload for a reader without computing a collector's scheduling diff."""
        with self._lock:
            return self._refresh_locked()

    def reload_if_changed(self) -> tuple[bool, set[str]]:
        """Reload configuration and report catalog changes.

        Return whether the effective catalog digest changed and the packages
        affected by policy or track changes.

        A changed catalog may affect no packages. Changes that leave the
        effective catalog digest unchanged return (False, set()). Failed reloads
        retain the last known-good snapshot.
        """
        with self._lock:
            prev = self._snapshot.current
            current = self._refresh_locked()
        if current.catalog_digest == prev.catalog_digest:
            return False, set()
        return True, _diff_affected_packages(prev, current)
