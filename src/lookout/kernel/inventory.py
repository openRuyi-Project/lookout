# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Lifecycle-isolated SPEC package source inventory and OBS per-target build writes."""

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from lookout.kernel.db import (
    SQL_CHUNK_SIZE,
    StorageError,
    clean_optional_text,
    require_token,
)
from lookout.kernel.dependency import CapabilityEdge, collect_package_capabilities
from lookout.kernel.evidence import KnownPackageMap

type CapabilityRelation = Literal["provides", "requires_build", "requires_run"]
type _FullCapRow = tuple[str, str, str, str | None]

_CAPABILITY_RELATIONS: Final[frozenset[str]] = frozenset(
    {"provides", "requires_build", "requires_run"}
)


@dataclass(frozen=True, slots=True)
class CapabilitySpec:
    """Single target-scoped capability relation declared by a package SPEC."""

    capability_name: str
    relation: CapabilityRelation
    target_id: str = "all"
    version_constraint: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "capability_name", require_token(self.capability_name, "capability_name")
        )
        if self.relation not in _CAPABILITY_RELATIONS:
            raise StorageError(f"unsupported capability relation {self.relation!r}")
        object.__setattr__(self, "target_id", require_token(self.target_id, "target_id"))
        object.__setattr__(
            self,
            "version_constraint",
            clean_optional_text(self.version_constraint, "version_constraint"),
        )


@dataclass(frozen=True, slots=True)
class PackageSourceWrite:
    """SPEC-owned package identity, source attributes, and optional capability graph declaration."""

    stream_id: str
    name: str
    has_bundled_vendor: bool = False
    buildsystem: str | None = None
    spec_commit: str | None = None
    packaged_version: str | None = None
    packaged_release: str | None = None
    capabilities: tuple[CapabilitySpec, ...] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "stream_id", require_token(self.stream_id, "stream_id"))
        object.__setattr__(self, "name", require_token(self.name, "package.name"))
        object.__setattr__(
            self, "buildsystem", clean_optional_text(self.buildsystem, "buildsystem")
        )
        object.__setattr__(
            self, "spec_commit", clean_optional_text(self.spec_commit, "spec_commit")
        )
        object.__setattr__(
            self,
            "packaged_version",
            clean_optional_text(self.packaged_version, "packaged_version"),
        )
        object.__setattr__(
            self,
            "packaged_release",
            clean_optional_text(self.packaged_release, "packaged_release"),
        )


@dataclass(frozen=True, slots=True)
class PackageBuildWrite:
    """OBS-owned per-target build state write isolated from SPEC metadata and capabilities.

    Only supplied target_ids are upserted by default (replace_all_targets=False); set
    replace_all_targets=True only for an authoritative full-stream target snapshot.
    """

    stream_id: str
    name: str
    target_builds: Mapping[str, str]
    replace_all_targets: bool = False
    in_flight: bool = False
    expected_spec_commit: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "stream_id", require_token(self.stream_id, "stream_id"))
        object.__setattr__(self, "name", require_token(self.name, "package.name"))
        cleaned_builds = {
            require_token(tid, "target_id"): require_token(state, "build_state")
            for tid, state in self.target_builds.items()
        }
        if not cleaned_builds and not self.replace_all_targets:
            raise StorageError(
                "partial PackageBuildWrite requires at least one target_id (or replace_all_targets)"
            )
        object.__setattr__(self, "target_builds", MappingProxyType(cleaned_builds))
        cleaned_commit = clean_optional_text(self.expected_spec_commit, "expected_spec_commit")
        object.__setattr__(self, "expected_spec_commit", cleaned_commit)
        if cleaned_commit is not None and not self.in_flight:
            object.__setattr__(self, "in_flight", True)


@dataclass(slots=True)
class SourceMutationEffects:
    """Exact invalidation signals derived from true input changes on SPEC inventory writes."""

    changed_provides: set[CapabilityEdge]
    changed_requires_topo: set[CapabilityEdge]
    rev_dep_dirty_pkgs: set[int]
    self_requires_dirty_pkgs: set[int]
    provider_change_pkgs: set[int]


def prune_removed_packages(
    conn: sqlite3.Connection,
    prune_map: Mapping[str, frozenset[str]],
    effects: SourceMutationEffects,
    known_packages: KnownPackageMap,
) -> None:
    """Delete packages absent from authoritative stream SPEC inventories and record lost edges."""
    for stream_id, keep_names in prune_map.items():
        clean_stream = require_token(stream_id, "prune_stream_packages.stream_id")
        existing_rows = conn.execute(
            "SELECT pkg_id, name FROM packages WHERE stream_id = ?",
            (clean_stream,),
        ).fetchall()
        remove_ids: list[int] = []
        for row in existing_rows:
            pkg_name = str(row["name"])
            if pkg_name not in keep_names:
                remove_ids.append(int(row["pkg_id"]))
                known_packages.pop((clean_stream, pkg_name), None)
        if not remove_ids:
            continue
        collect_package_capabilities(
            conn, remove_ids, effects.changed_provides, effects.changed_requires_topo
        )
        for start in range(0, len(remove_ids), SQL_CHUNK_SIZE):
            chunk = remove_ids[start : start + SQL_CHUNK_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            conn.execute(f"DELETE FROM packages WHERE pkg_id IN ({placeholders})", tuple(chunk))


def _read_and_sync_capability_rows(
    conn: sqlite3.Connection,
    pkg_id: int,
    stream_id: str,
    declared: tuple[CapabilitySpec, ...],
) -> tuple[set[_FullCapRow], set[_FullCapRow]]:
    rows = conn.execute(
        "SELECT capability_name, relation, target_id, version_constraint "
        "FROM package_capabilities WHERE pkg_id = ?",
        (pkg_id,),
    ).fetchall()
    old_caps: set[_FullCapRow] = set()
    for r in rows:
        vc = None if r["version_constraint"] is None else str(r["version_constraint"])
        old_caps.add((str(r["capability_name"]), str(r["relation"]), str(r["target_id"]), vc))
    new_caps: set[_FullCapRow] = {
        (c.capability_name, c.relation, c.target_id, c.version_constraint) for c in declared
    }
    if old_caps != new_caps:
        conn.execute("DELETE FROM package_capabilities WHERE pkg_id = ?", (pkg_id,))
        if declared:
            conn.executemany(
                "INSERT INTO package_capabilities ("
                "stream_id, target_id, capability_name, pkg_id, relation, version_constraint"
                ") VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        stream_id,
                        c.target_id,
                        c.capability_name,
                        pkg_id,
                        c.relation,
                        c.version_constraint,
                    )
                    for c in declared
                ],
            )
    return old_caps, new_caps


def _partition_capabilities(
    stream_id: str,
    caps: set[_FullCapRow],
) -> tuple[set[_FullCapRow], set[CapabilityEdge], set[_FullCapRow], set[CapabilityEdge]]:
    prov_full: set[_FullCapRow] = set()
    prov_topo: set[CapabilityEdge] = set()
    req_full: set[_FullCapRow] = set()
    req_topo: set[CapabilityEdge] = set()
    for cap_name, rel, tid, vc in caps:
        row = (cap_name, rel, tid, vc)
        edge = (stream_id, cap_name, tid)
        if rel == "provides":
            prov_full.add(row)
            prov_topo.add(edge)
        else:
            req_full.add(row)
            req_topo.add(edge)
    return prov_full, prov_topo, req_full, req_topo


def _sync_package_capabilities(
    conn: sqlite3.Connection,
    pkg_id: int,
    stream_id: str,
    declared: tuple[CapabilitySpec, ...],
    *,
    source_version_changed: bool,
    effects: SourceMutationEffects,
) -> None:
    old_caps, new_caps = _read_and_sync_capability_rows(conn, pkg_id, stream_id, declared)
    if old_caps == new_caps and not source_version_changed:
        return
    old_prov_full, old_prov_topo, old_req_full, old_req_topo = _partition_capabilities(
        stream_id, old_caps
    )
    new_prov_full, new_prov_topo, new_req_full, new_req_topo = _partition_capabilities(
        stream_id, new_caps
    )
    if old_prov_topo != new_prov_topo:
        effects.rev_dep_dirty_pkgs.add(pkg_id)

    # Version or SPEC commit changes may alter downstream version-constraint satisfaction even
    # when provided capability names did not change, without needing reverse_dep_count rescans.
    if source_version_changed:
        effects.changed_provides.update(old_prov_topo | new_prov_topo)
    elif old_prov_full != new_prov_full:
        for cap_name, _, tid, _ in old_prov_full ^ new_prov_full:
            effects.changed_provides.add((stream_id, cap_name, tid))

    if old_req_full != new_req_full:
        effects.self_requires_dirty_pkgs.add(pkg_id)
        effects.changed_requires_topo.update(old_req_topo ^ new_req_topo)


def apply_package_source_write(
    conn: sqlite3.Connection,
    pkg: PackageSourceWrite,
    effects: SourceMutationEffects,
    known_packages: KnownPackageMap,
) -> int:
    """Upsert SPEC-owned package columns and diff capabilities against true topology changes."""
    prior = conn.execute(
        "SELECT pkg_id, spec_commit, packaged_version, packaged_release "
        "FROM packages WHERE stream_id = ? AND name = ?",
        (pkg.stream_id, pkg.name),
    ).fetchone()
    source_version_changed = prior is not None and (
        prior["spec_commit"],
        prior["packaged_version"],
        prior["packaged_release"],
    ) != (pkg.spec_commit, pkg.packaged_version, pkg.packaged_release)

    row = conn.execute(
        """
        INSERT INTO packages (
            stream_id, name, has_bundled_vendor, buildsystem,
            spec_commit, packaged_version, packaged_release
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(stream_id, name) DO UPDATE SET
            has_bundled_vendor = excluded.has_bundled_vendor,
            buildsystem = excluded.buildsystem,
            spec_commit = excluded.spec_commit,
            packaged_version = excluded.packaged_version,
            packaged_release = excluded.packaged_release
        RETURNING pkg_id
        """,
        (
            pkg.stream_id,
            pkg.name,
            int(pkg.has_bundled_vendor),
            pkg.buildsystem,
            pkg.spec_commit,
            pkg.packaged_version,
            pkg.packaged_release,
        ),
    ).fetchone()
    if row is None:
        raise StorageError(f"failed to upsert package ({pkg.stream_id!r}, {pkg.name!r})")
    pkg_id = int(row[0])
    known_packages[(pkg.stream_id, pkg.name)] = (pkg_id, pkg.spec_commit)

    if pkg.capabilities is not None:
        _sync_package_capabilities(
            conn,
            pkg_id,
            pkg.stream_id,
            pkg.capabilities,
            source_version_changed=source_version_changed,
            effects=effects,
        )
    elif source_version_changed:
        effects.provider_change_pkgs.add(pkg_id)

    return pkg_id


def write_package_build_rows(
    conn: sqlite3.Connection,
    pkg_id: int,
    build: PackageBuildWrite,
) -> bool:
    """Persist per-target build rows and return whether stored target states changed."""
    changed = False
    if build.replace_all_targets:
        if build.target_builds:
            placeholders = ",".join("?" for _ in build.target_builds)
            del_cur = conn.execute(
                f"DELETE FROM package_builds "
                f"WHERE pkg_id = ? AND target_id NOT IN ({placeholders})",
                (pkg_id, *build.target_builds.keys()),
            )
        else:
            del_cur = conn.execute("DELETE FROM package_builds WHERE pkg_id = ?", (pkg_id,))
        changed = del_cur.rowcount > 0

    if build.target_builds:
        up_cur = conn.executemany(
            """
            INSERT INTO package_builds (pkg_id, stream_id, target_id, build_state)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(pkg_id, target_id) DO UPDATE SET build_state = excluded.build_state
            WHERE package_builds.build_state != excluded.build_state
            """,
            [(pkg_id, build.stream_id, tid, state) for tid, state in build.target_builds.items()],
        )
        if up_cur.rowcount > 0:
            changed = True
    return changed
