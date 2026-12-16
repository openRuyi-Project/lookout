# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Lifecycle-isolated SPEC package source inventory and OBS per-target build writes."""

import sqlite3
from collections import defaultdict
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from itertools import batched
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
    """Single explicit target-scoped capability relation declared by a package SPEC."""

    capability_name: str
    relation: CapabilityRelation
    target_id: str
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


def _clean_target_scope(
    targets: AbstractSet[str] | None,
    field_name: str,
) -> frozenset[str] | None:
    if targets is None:
        return None
    return frozenset(require_token(tid, field_name) for tid in targets)


def _validate_capability_scope(
    capabilities: tuple[CapabilitySpec, ...] | None,
    eval_targets: frozenset[str] | None,
    act_targets: frozenset[str] | None,
) -> None:
    if capabilities is None:
        if eval_targets is not None or act_targets is not None:
            raise StorageError("evaluated_targets and active_targets require capabilities")
        return
    if act_targets is not None and not act_targets:
        raise StorageError("active_targets cannot be empty")
    if eval_targets is not None and act_targets is not None and not (eval_targets <= act_targets):
        raise StorageError("evaluated_targets must be a subset of active_targets")
    for cap in capabilities:
        if eval_targets is not None and cap.target_id not in eval_targets:
            raise StorageError(
                f"capability target_id {cap.target_id!r} is outside evaluated_targets"
            )
        if act_targets is not None and cap.target_id not in act_targets:
            raise StorageError(f"capability target_id {cap.target_id!r} is outside active_targets")


@dataclass(frozen=True, slots=True)
class PackageSourceWrite:
    """SPEC-owned package identity, source attributes, and target-aware capability update.

    Capability completeness contract:
    - capabilities is None: keep stored edges only when spec_commit is unchanged.
    - evaluated_targets is None: replace the complete capability snapshot across all targets.
    - evaluated_targets is provided: replace capability rows only for target_ids that
      completed evaluation (clearing targets in evaluated_targets that produced zero edges)
      and retain sibling targets when spec_commit is unchanged. When active_targets is set,
      prune rows for removed stream targets. When spec_commit changes, unverified
      prior-commit target rows exit the live capability graph so stale dependencies never
      masquerade under the new commit.
    """

    stream_id: str
    name: str
    has_bundled_vendor: bool = False
    buildsystem: str | None = None
    spec_commit: str | None = None
    packaged_version: str | None = None
    packaged_release: str | None = None
    capabilities: tuple[CapabilitySpec, ...] | None = None
    evaluated_targets: AbstractSet[str] | None = None
    active_targets: AbstractSet[str] | None = None
    preserve_metadata: bool = False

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
        caps = None if self.capabilities is None else tuple(self.capabilities)
        eval_targets = _clean_target_scope(self.evaluated_targets, "evaluated_targets")
        act_targets = _clean_target_scope(self.active_targets, "active_targets")
        _validate_capability_scope(caps, eval_targets, act_targets)
        if self.preserve_metadata:
            has_meta = self.has_bundled_vendor or any(
                val is not None
                for val in (
                    self.buildsystem,
                    self.spec_commit,
                    self.packaged_version,
                    self.packaged_release,
                )
            )
            has_scope = eval_targets is not None and bool(eval_targets or act_targets)
            if has_meta or caps != () or not has_scope:
                raise StorageError(
                    "preserve_metadata requires empty capabilities, explicit target scope, "
                    "and unset package metadata fields"
                )
        object.__setattr__(self, "capabilities", caps)
        object.__setattr__(self, "evaluated_targets", eval_targets)
        object.__setattr__(self, "active_targets", act_targets)

    @classmethod
    def revoke_targets(
        cls,
        *,
        stream_id: str,
        name: str,
        excluded_targets: AbstractSet[str],
        active_targets: AbstractSet[str] | None = None,
    ) -> PackageSourceWrite:
        """Revoke confirmed excluded target capabilities without overwriting package metadata."""
        return cls(
            stream_id=stream_id,
            name=name,
            capabilities=(),
            evaluated_targets=excluded_targets,
            active_targets=active_targets,
            preserve_metadata=True,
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
        if len(cleaned_builds) != len(self.target_builds):
            raise StorageError("duplicate target_id after normalization in PackageBuildWrite")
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
    """Exact invalidation signals derived from true input changes on SPEC and OBS writes."""

    changed_provides: set[CapabilityEdge]
    changed_requires_topo: set[CapabilityEdge]
    rev_dep_dirty_pkgs: set[int]
    self_requires_dirty_pkgs: set[int]
    provider_scope: dict[int, set[str] | None]

    def mark_provider_scope(
        self,
        pkg_id: int,
        targets: AbstractSet[str] | None = None,
    ) -> None:
        """Merge whole-package (None) or non-empty target-scoped provider invalidation."""
        if targets is None:
            self.provider_scope[pkg_id] = None
            return
        if not targets:
            return
        if pkg_id not in self.provider_scope:
            self.provider_scope[pkg_id] = set(targets)
            return
        existing = self.provider_scope[pkg_id]
        if existing is not None:
            existing.update(targets)


def prune_removed_packages(
    conn: sqlite3.Connection,
    stream_id: str,
    names: frozenset[str],
    effects: SourceMutationEffects,
) -> None:
    """Only the stream's complete SPEC inventory can retire a package."""
    rows = conn.execute("SELECT pkg_id, name FROM packages WHERE stream_id = ?", (stream_id,))
    removed = [pid for pid, name in rows if name not in names]
    if not removed:
        return
    collect_package_capabilities(
        conn, removed, effects.changed_provides, effects.changed_requires_topo
    )
    for group in batched(removed, SQL_CHUNK_SIZE, strict=False):
        conn.execute(f"DELETE FROM packages WHERE pkg_id IN ({','.join('?' * len(group))})", group)


def _retain_untouched_capabilities(
    old_caps: set[_FullCapRow],
    evaluated_targets: frozenset[str],
    active_targets: frozenset[str] | None,
) -> set[_FullCapRow]:
    return {
        row
        for row in old_caps
        if row[2] not in evaluated_targets and (active_targets is None or row[2] in active_targets)
    }


def _read_and_sync_capability_rows(
    conn: sqlite3.Connection,
    pkg_id: int,
    stream_id: str,
    declared: tuple[CapabilitySpec, ...],
    *,
    evaluated_targets: frozenset[str] | None,
    active_targets: frozenset[str] | None,
    spec_commit_changed: bool,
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
    if evaluated_targets is not None and not spec_commit_changed and old_caps:
        new_caps |= _retain_untouched_capabilities(old_caps, evaluated_targets, active_targets)
    if old_caps != new_caps:
        conn.execute("DELETE FROM package_capabilities WHERE pkg_id = ?", (pkg_id,))
        if new_caps:
            conn.executemany(
                "INSERT INTO package_capabilities ("
                "stream_id, target_id, capability_name, pkg_id, relation, version_constraint"
                ") VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (stream_id, tid, cap_name, pkg_id, rel, vc)
                    for cap_name, rel, tid, vc in new_caps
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
    evaluated_targets: frozenset[str] | None,
    active_targets: frozenset[str] | None,
    spec_commit_changed: bool,
    source_version_changed: bool,
    effects: SourceMutationEffects,
) -> None:
    old_caps, new_caps = _read_and_sync_capability_rows(
        conn,
        pkg_id,
        stream_id,
        declared,
        evaluated_targets=evaluated_targets,
        active_targets=active_targets,
        spec_commit_changed=spec_commit_changed,
    )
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


def _upsert_package_metadata_row(conn: sqlite3.Connection, pkg: PackageSourceWrite) -> int:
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
    return int(row[0])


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
    prior_commit = (
        None if prior is None or prior["spec_commit"] is None else str(prior["spec_commit"])
    )
    if pkg.preserve_metadata:
        if prior is None:
            raise StorageError(
                f"cannot revoke target capabilities of unknown package "
                f"({pkg.stream_id!r}, {pkg.name!r})"
            )
        pkg_id = int(prior["pkg_id"])
        known_packages[(pkg.stream_id, pkg.name)] = (pkg_id, prior_commit)
        spec_commit_changed = False
        source_version_changed = False
    else:
        spec_commit_changed = prior is not None and prior_commit != pkg.spec_commit
        source_version_changed = prior is not None and (
            prior_commit,
            prior["packaged_version"],
            prior["packaged_release"],
        ) != (pkg.spec_commit, pkg.packaged_version, pkg.packaged_release)
        pkg_id = _upsert_package_metadata_row(conn, pkg)
        known_packages[(pkg.stream_id, pkg.name)] = (pkg_id, pkg.spec_commit)

    if pkg.capabilities is not None or spec_commit_changed:
        assert pkg.evaluated_targets is None or isinstance(pkg.evaluated_targets, frozenset)
        assert pkg.active_targets is None or isinstance(pkg.active_targets, frozenset)
        _sync_package_capabilities(
            conn,
            pkg_id,
            pkg.stream_id,
            pkg.capabilities or (),
            evaluated_targets=pkg.evaluated_targets,
            active_targets=pkg.active_targets,
            spec_commit_changed=spec_commit_changed,
            source_version_changed=source_version_changed,
            effects=effects,
        )
    elif source_version_changed:
        effects.mark_provider_scope(pkg_id)

    return pkg_id


def read_package_builds(
    conn: sqlite3.Connection, pkg_ids: Iterable[int]
) -> dict[int, dict[str, str]]:
    builds: dict[int, dict[str, str]] = defaultdict(dict)
    for group in batched(pkg_ids, SQL_CHUNK_SIZE, strict=False):
        for pkg_id, target, state in conn.execute(
            f"SELECT pkg_id, target_id, build_state FROM package_builds "
            f"WHERE pkg_id IN ({','.join('?' * len(group))}) ORDER BY pkg_id, target_id",
            group,
        ):
            builds[pkg_id][target] = state
    return builds


def write_package_build_rows(
    conn: sqlite3.Connection,
    pkg_id: int,
    build: PackageBuildWrite,
    prior: Mapping[str, str],
) -> set[str]:
    """Compare one package update with its snapshot under the write lock."""
    removed: set[str] = (
        prior.keys() - build.target_builds.keys() if build.replace_all_targets else set()
    )
    if removed:
        conn.executemany(
            "DELETE FROM package_builds WHERE pkg_id = ? AND target_id = ?",
            ((pkg_id, tid) for tid in removed),
        )
    changed = {tid for tid, state in build.target_builds.items() if prior.get(tid) != state}
    if changed:
        conn.executemany(
            """
            INSERT INTO package_builds (pkg_id, stream_id, target_id, build_state)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(pkg_id, target_id) DO UPDATE SET build_state = excluded.build_state
            """,
            ((pkg_id, build.stream_id, tid, build.target_builds[tid]) for tid in changed),
        )
    return removed | changed
