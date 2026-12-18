# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for SPEC source vs OBS build ownership isolation and target updates."""

import json
import sqlite3
from collections.abc import Generator
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType

import pytest

from lookout.config import ResolvedCatalog
from lookout.config.catalog import assemble_resolved_catalog
from lookout.kernel import (
    CapabilitySpec,
    ObservationWrite,
    PackageBuildWrite,
    PackageSourceWrite,
    StorageError,
    commit_package_batch,
    drain_dirty_capabilities,
    open_writer,
    read_meta_state,
    sync_catalog_streams,
)
from lookout.kernel.dependency import CapabilityEdge, collect_package_capabilities


@dataclass(frozen=True, slots=True)
class _DualTargetGraph:
    writer: sqlite3.Connection

    def reset_due(self, ts: int) -> None:
        commit_package_batch(
            self.writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="consumer-rv",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="fp-rv",
                    stale_after_sec=600,
                    next_due_at=900,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="consumer-x86",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="fp-x86",
                    stale_after_sec=600,
                    next_due_at=900,
                ),
            ),
            now=ts,
        )

    def due_map(self) -> dict[str, int]:
        return {
            str(r[0]): int(r[1])
            for r in self.writer.execute(
                """
                SELECT p.name, o.next_due_at
                FROM observations AS o
                JOIN packages AS p ON p.pkg_id = o.pkg_id
                WHERE o.domain = 'requires'
                """
            )
        }


@pytest.fixture
def dual_target_graph(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> Generator[_DualTargetGraph]:
    writer = open_writer(tmp_path / "dual_target.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=105)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "hub",
                    spec_commit="A",
                    capabilities=(
                        CapabilitySpec("lib", "provides", "rva23"),
                        CapabilitySpec("lib", "provides", "x86_64"),
                        *(
                            CapabilitySpec(f"build-dep-{idx}", "requires_build", "rva23")
                            for idx in range(20)
                        ),
                    ),
                ),
                PackageSourceWrite(
                    "creek",
                    "consumer-rv",
                    spec_commit="A",
                    capabilities=(CapabilitySpec("lib", "requires_run", "rva23"),),
                ),
                PackageSourceWrite(
                    "creek",
                    "consumer-x86",
                    spec_commit="A",
                    capabilities=(CapabilitySpec("lib", "requires_run", "x86_64"),),
                ),
            ),
            now=110,
        )
        graph = _DualTargetGraph(writer)
        graph.reset_due(115)
        yield graph
    finally:
        writer.close()


def test_obs_build_writes_preserve_spec_metadata_capabilities_and_sibling_targets(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "inventory.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)

        # 1. SPEC collector writes authoritative source attributes and capability edges.
        seeded = commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="openssl",
                    has_bundled_vendor=True,
                    buildsystem="cmake",
                    spec_commit="abc1234",
                    packaged_version="3.5.1",
                    packaged_release="2.ruyi",
                    capabilities=(CapabilitySpec("libcrypto.so.3", "provides", "rva23"),),
                ),
            ),
            now=200,
        )
        pkg_id = seeded.package_ids[("creek", "openssl")]

        # 2. OBS collector writes initial 3-architecture build matrix without SPEC fields.
        commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="openssl",
                    target_builds={
                        "rva20": "succeeded",
                        "rva23": "succeeded",
                        "x86_64": "succeeded",
                    },
                ),
            ),
            now=210,
        )

        pkg_row = writer.execute("SELECT * FROM packages WHERE pkg_id = ?", (pkg_id,)).fetchone()
        assert int(pkg_row["has_bundled_vendor"]) == 1
        assert pkg_row["buildsystem"] == "cmake"
        assert pkg_row["spec_commit"] == "abc1234"
        assert pkg_row["packaged_version"] == "3.5.1"
        assert pkg_row["packaged_release"] == "2.ruyi"
        assert (
            writer.execute(
                "SELECT COUNT(*) FROM package_capabilities WHERE pkg_id = ?",
                (pkg_id,),
            ).fetchone()[0]
            == 1
        )

        # 3. Partial single-target OBS update (default replace_all_targets=False) updates only
        #    rva23 while preserving rva20 and x86_64.
        commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="openssl",
                    target_builds={"rva23": "failed"},
                ),
            ),
            now=220,
        )
        proj = writer.execute(
            "SELECT buildsystem, summary_json FROM package_projection WHERE pkg_id = ?",
            (pkg_id,),
        ).fetchone()
        assert proj["buildsystem"] == "cmake"
        summary = json.loads(proj["summary_json"])
        assert summary["packaged_version"] == "3.5.1"
        assert summary["has_bundled_vendor"] is True
        assert summary["targets"] == {
            "rva20": "succeeded",
            "rva23": "failed",
            "x86_64": "succeeded",
        }

        # 4. Authoritative full-snapshot OBS write (replace_all_targets=True) prunes omitted target.
        commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="openssl",
                    target_builds={"rva20": "succeeded", "rva23": "succeeded"},
                    replace_all_targets=True,
                ),
            ),
            now=230,
        )
        summary_pruned = json.loads(
            writer.execute(
                "SELECT summary_json FROM package_projection WHERE pkg_id = ?",
                (pkg_id,),
            ).fetchone()[0]
        )
        assert summary_pruned["targets"] == {"rva20": "succeeded", "rva23": "succeeded"}

        # 5. Late in-flight build result for deleted package drops cleanly; direct unknown errors.
        rev_before = read_meta_state(writer).revision
        dropped = commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="deleted-pkg",
                    target_builds={"rva23": "failed"},
                    in_flight=True,
                ),
            ),
            now=240,
        )
        assert dropped.dropped_stale_count == 1
        assert read_meta_state(writer).revision == rev_before

        with pytest.raises(StorageError, match="unknown package"):
            commit_package_batch(
                writer,
                builds=(
                    PackageBuildWrite(
                        stream_id="creek",
                        name="deleted-pkg",
                        target_builds={"rva23": "failed"},
                    ),
                ),
                now=245,
            )
    finally:
        writer.close()


def test_stale_obs_collection_result_is_rejected_atomically_across_builds_and_observation(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "atomic_obs.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)

        # Package is already at SPEC commit v2 with succeeded rva20 build and obs_build fact.
        commit_package_batch(
            writer,
            sources=(PackageSourceWrite(stream_id="creek", name="pkg", spec_commit="v2"),),
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="pkg",
                    target_builds={"rva20": "succeeded"},
                    expected_spec_commit="v2",
                ),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="pkg",
                    domain="obs_build",
                    fact_state="succeeded",
                    fact_json="{}",
                    input_fingerprint="obs-v2",
                    stale_after_sec=1800,
                    next_due_at=2000,
                    expected_spec_commit="v2",
                ),
            ),
            now=200,
        )
        rev_v2 = read_meta_state(writer).revision

        # Late v1 anchor on ObservationWrite drops both PackageBuildWrite and ObservationWrite.
        late_obs_anchored = commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="pkg",
                    target_builds={"rva20": "failed"},
                    in_flight=True,
                ),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="pkg",
                    domain="obs_build",
                    fact_state="failed",
                    fact_json="{}",
                    input_fingerprint="obs-v1",
                    stale_after_sec=1800,
                    next_due_at=2100,
                    expected_spec_commit="v1",
                ),
            ),
            now=210,
        )
        assert late_obs_anchored.dropped_stale_count == 1
        assert late_obs_anchored.inline_projected_count == 0
        assert read_meta_state(writer).revision == rev_v2

        # Late v1 anchor on PackageBuildWrite likewise drops the paired obs_build observation.
        late_build_anchored = commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="pkg",
                    target_builds={"rva20": "failed"},
                    expected_spec_commit="v1",
                ),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="pkg",
                    domain="obs_build",
                    fact_state="failed",
                    fact_json="{}",
                    input_fingerprint="obs-v1",
                    stale_after_sec=1800,
                    next_due_at=2100,
                    in_flight=True,
                ),
            ),
            now=215,
        )
        assert late_build_anchored.dropped_stale_count == 1
        assert read_meta_state(writer).revision == rev_v2

        # Conflicting expected_spec_commit anchors within one OBS package unit fail fast.
        with pytest.raises(StorageError, match="conflicting OBS expected_spec_commit"):
            commit_package_batch(
                writer,
                builds=(
                    PackageBuildWrite(
                        stream_id="creek",
                        name="pkg",
                        target_builds={"rva20": "failed"},
                        expected_spec_commit="v1",
                    ),
                ),
                observations=(
                    ObservationWrite.fresh(
                        stream_id="creek",
                        name="pkg",
                        domain="obs_build",
                        fact_state="failed",
                        fact_json="{}",
                        input_fingerprint="obs-v2",
                        stale_after_sec=1800,
                        next_due_at=2100,
                        expected_spec_commit="v2",
                    ),
                ),
                now=220,
            )

        b_state = writer.execute(
            "SELECT build_state FROM package_builds WHERE target_id = 'rva20'"
        ).fetchone()[0]
        obs_state = writer.execute(
            "SELECT fact_state FROM observations WHERE domain = 'obs_build'"
        ).fetchone()[0]
        proj_state = writer.execute(
            "SELECT build_state FROM package_projection WHERE name = 'pkg'"
        ).fetchone()[0]
        assert (b_state, obs_state, proj_state) == ("succeeded", "succeeded", "succeeded")
    finally:
        writer.close()


def test_partial_target_updates_preserve_failed_siblings_and_clear_zero_dep_targets(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "target_caps.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)

        def stored_caps(pkg_name: str) -> list[tuple[str, str]]:
            rows = writer.execute(
                """
                SELECT pc.target_id, pc.capability_name
                FROM package_capabilities AS pc
                JOIN packages AS p ON p.pkg_id = pc.pkg_id
                WHERE p.stream_id = 'creek' AND p.name = ?
                ORDER BY pc.target_id, pc.capability_name
                """,
                (pkg_name,),
            ).fetchall()
            return [(str(r[0]), str(r[1])) for r in rows]

        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="sample",
                    spec_commit="c1",
                    capabilities=(
                        CapabilitySpec("old", "requires_build", "rva23"),
                        CapabilitySpec("old", "requires_build", "rva20"),
                        CapabilitySpec("xdep", "requires_build", "x86_64"),
                        CapabilitySpec("legacy", "requires_build", "rv32"),
                    ),
                ),
            ),
            now=200,
        )

        writer.execute(
            "CREATE TEMP TRIGGER preserve_sibling BEFORE DELETE ON package_capabilities "
            "WHEN old.target_id = 'x86_64' BEGIN SELECT RAISE(ABORT, 'sibling rewritten'); END"
        )
        # Same spec_commit c1: rva20 updates to 'new', rva23 succeeds with zero capabilities,
        # x86_64 fails evaluation (omitted from evaluated_targets), and retired rv32 is pruned.
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="sample",
                    spec_commit="c1",
                    capabilities=(CapabilitySpec("new", "requires_build", "rva20"),),
                    evaluated_targets=frozenset({"rva23", "rva20"}),
                    active_targets=frozenset({"rva23", "rva20", "x86_64"}),
                ),
            ),
            now=210,
        )
        assert stored_caps("sample") == [("rva20", "new"), ("x86_64", "xdep")]

        # Zero-success run under the same commit leaves explicit target edges untouched.
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="sample",
                    spec_commit="c1",
                    capabilities=(),
                    evaluated_targets=frozenset(),
                    active_targets=frozenset({"rva23", "rva20", "x86_64"}),
                ),
            ),
            now=215,
        )
        assert stored_caps("sample") == [("rva20", "new"), ("x86_64", "xdep")]

        # Scope mismatches fail closed at PackageSourceWrite construction.
        with pytest.raises(StorageError, match="require capabilities"):
            PackageSourceWrite("creek", "bad", evaluated_targets=frozenset({"rva23"}))
        with pytest.raises(StorageError, match="cannot be empty"):
            PackageSourceWrite("creek", "bad", capabilities=(), active_targets=frozenset())
        with pytest.raises(StorageError, match="subset of active_targets"):
            PackageSourceWrite(
                "creek",
                "bad",
                capabilities=(),
                evaluated_targets=frozenset({"x86_64"}),
                active_targets=frozenset({"rva23"}),
            )
        with pytest.raises(StorageError, match="outside evaluated_targets"):
            PackageSourceWrite(
                "creek",
                "bad",
                capabilities=(CapabilitySpec("dep", "requires_build", "x86_64"),),
                evaluated_targets=frozenset({"rva23"}),
            )
        with pytest.raises(StorageError, match="outside active_targets"):
            PackageSourceWrite(
                "creek",
                "bad",
                capabilities=(CapabilitySpec("dep", "requires_build", "x86_64"),),
                active_targets=frozenset({"rva23"}),
            )
    finally:
        writer.close()


def test_staged_source_updates_converge(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "staged_equiv.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)

        def pkg_state(pkg_name: str) -> list[tuple[str | None, str | None, str | None, str | None]]:
            rows = writer.execute(
                """
                SELECT p.spec_commit, pc.target_id, pc.capability_name, pc.version_constraint
                FROM packages AS p
                LEFT JOIN package_capabilities AS pc USING (pkg_id)
                WHERE p.stream_id = 'creek' AND p.name = ?
                ORDER BY 2, 3, 4
                """,
                (pkg_name,),
            ).fetchall()
            return [
                (
                    None if r[0] is None else str(r[0]),
                    None if r[1] is None else str(r[1]),
                    None if r[2] is None else str(r[2]),
                    None if r[3] is None else str(r[3]),
                )
                for r in rows
            ]

        seed_caps = (
            CapabilitySpec("xdep", "requires_build", "x86_64"),
            CapabilitySpec("rdep", "requires_build", "rva23"),
        )
        b_rv_caps = (CapabilitySpec("rnew", "requires_build", "rva23"),)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite("creek", "direct", spec_commit="A", capabilities=seed_caps),
                PackageSourceWrite("creek", "staged", spec_commit="A", capabilities=seed_caps),
                PackageSourceWrite("creek", "retried", spec_commit="A", capabilities=seed_caps),
            ),
            now=200,
        )
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "direct",
                    spec_commit="B",
                    capabilities=b_rv_caps,
                    evaluated_targets={"rva23"},
                ),
                PackageSourceWrite("creek", "staged", spec_commit="B"),
                PackageSourceWrite(
                    "creek",
                    "retried",
                    spec_commit="B",
                    capabilities=(),
                    evaluated_targets=set(),
                ),
            ),
            now=210,
        )
        assert pkg_state("staged") == [("B", None, None, None)]
        assert pkg_state("retried") == [("B", None, None, None)]

        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "staged",
                    spec_commit="B",
                    capabilities=b_rv_caps,
                    evaluated_targets={"rva23"},
                ),
                PackageSourceWrite(
                    "creek",
                    "retried",
                    spec_commit="B",
                    capabilities=b_rv_caps,
                    evaluated_targets={"rva23"},
                ),
            ),
            now=220,
        )
        assert pkg_state("direct") == [("B", "rva23", "rnew", None)]
        assert pkg_state("staged") == pkg_state("direct")
        assert pkg_state("retried") == pkg_state("direct")
    finally:
        writer.close()


def test_mixed_version_constraints_coexist(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "mixed_constraints.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)
        rev_before = read_meta_state(writer).revision
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite("creek", "neighbor", spec_commit="A"),
                PackageSourceWrite(
                    "creek",
                    "mixed",
                    spec_commit="A",
                    capabilities=(
                        CapabilitySpec("lib", "requires_run", "rva23"),
                        CapabilitySpec("lib", "requires_run", "rva23", ">= 2"),
                    ),
                ),
            ),
            now=200,
        )
        assert read_meta_state(writer).revision == rev_before + 1
        neighbor_rows = writer.execute(
            "SELECT spec_commit FROM packages WHERE stream_id = 'creek' AND name = 'neighbor'"
        ).fetchall()
        assert [str(r[0]) for r in neighbor_rows] == ["A"]
        mixed_rows = writer.execute(
            """
            SELECT pc.target_id, pc.capability_name, pc.version_constraint
            FROM package_capabilities AS pc
            JOIN packages AS p ON p.pkg_id = pc.pkg_id
            WHERE p.stream_id = 'creek' AND p.name = 'mixed'
            ORDER BY 1, 2, 3
            """
        ).fetchall()
        assert [
            (str(r[0]), str(r[1]), None if r[2] is None else str(r[2])) for r in mixed_rows
        ] == [
            ("rva23", "lib", None),
            ("rva23", "lib", ">= 2"),
        ]
    finally:
        writer.close()


@pytest.mark.parametrize("sync_before_prune", [False, True])
def test_retired_target_only_invalidates_affected_consumers_independently_of_sync_order(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
    sync_before_prune: bool,
) -> None:
    creek = shipped_catalog.streams["creek"]
    rv_targets = MappingProxyType(
        {tid: tgt for tid, tgt in creek.targets.items() if tid != "x86_64"}
    )
    reduced_catalog = assemble_resolved_catalog(
        {**shipped_catalog.streams, "creek": replace(creek, targets=rv_targets)},
        shipped_catalog.packages,
        shipped_catalog.tracks,
        shipped_catalog.track_options,
    )

    db_file = tmp_path / f"retire_{int(sync_before_prune)}.sqlite3"
    writer = open_writer(db_file, now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)
        full_targets = tuple(creek.targets.keys())
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "hub",
                    spec_commit="A",
                    capabilities=tuple(
                        CapabilitySpec("lib", "provides", tid) for tid in full_targets
                    ),
                ),
                PackageSourceWrite(
                    "creek",
                    "consumer-rv",
                    spec_commit="A",
                    capabilities=(CapabilitySpec("lib", "requires_run", "rva23"),),
                ),
                PackageSourceWrite(
                    "creek",
                    "consumer-x86",
                    spec_commit="A",
                    capabilities=(CapabilitySpec("lib", "requires_run", "x86_64"),),
                ),
            ),
            now=200,
        )
        commit_package_batch(
            writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="consumer-rv",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="fp-rv",
                    stale_after_sec=60,
                    next_due_at=900,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="consumer-x86",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="fp-x86",
                    stale_after_sec=60,
                    next_due_at=900,
                ),
            ),
            now=205,
        )

        # Retire x86_64 in either order: sync_catalog_streams first vs prune capabilities first.
        rv_active = frozenset(rv_targets.keys())
        update = PackageSourceWrite(
            "creek",
            "hub",
            spec_commit="A",
            capabilities=(),
            evaluated_targets=frozenset(),
            active_targets=rv_active,
        )
        if sync_before_prune:
            sync_catalog_streams(writer, reduced_catalog, now=210)
        pruned = commit_package_batch(writer, sources=(update,), now=220)
        if not sync_before_prune:
            sync_catalog_streams(writer, reduced_catalog, now=225)

        assert pruned.invalidated_downstream_count == 1
        hub_targets = [
            str(r[0])
            for r in writer.execute(
                """
                SELECT pc.target_id FROM package_capabilities AS pc
                JOIN packages AS p ON p.pkg_id = pc.pkg_id
                WHERE p.name = 'hub' ORDER BY pc.target_id
                """
            )
        ]
        assert hub_targets == sorted(rv_active)

        due_by_pkg = {
            str(r[0]): int(r[1])
            for r in writer.execute(
                """
                SELECT p.name, o.next_due_at
                FROM observations AS o
                JOIN packages AS p ON p.pkg_id = o.pkg_id
                WHERE o.domain = 'requires'
                """
            )
        }
        assert due_by_pkg == {"consumer-rv": 900, "consumer-x86": 220}

        # Prune retired consumer-x86 edge, then re-enable x86_64 and consumer-x86 before hub is
        # re-evaluated: hub must not fabricate x86_64 satisfaction in either execution order!
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "consumer-x86",
                    spec_commit="A",
                    capabilities=(),
                    evaluated_targets=frozenset(),
                    active_targets=rv_active,
                ),
            ),
            now=230,
        )
        sync_catalog_streams(writer, shipped_catalog, now=240)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "consumer-x86",
                    spec_commit="A",
                    capabilities=(CapabilitySpec("lib", "requires_run", "x86_64"),),
                    evaluated_targets=frozenset({"x86_64"}),
                    active_targets=frozenset(full_targets),
                ),
            ),
            now=250,
        )
        hub_rev = int(
            writer.execute(
                "SELECT reverse_dep_count FROM package_projection WHERE name = 'hub'"
            ).fetchone()[0]
        )
        assert hub_rev == 1
    finally:
        writer.close()


def test_obs_build_target_scoped_invalidation_covers_paired_observations_and_snapshots(
    dual_target_graph: _DualTargetGraph,
) -> None:
    writer = dual_target_graph.writer
    commit_package_batch(
        writer,
        builds=(PackageBuildWrite("creek", "hub", {"rva23": "succeeded", "x86_64": "succeeded"}),),
        observations=(
            ObservationWrite.fresh(
                stream_id="creek",
                name="hub",
                domain="obs_build",
                fact_state="succeeded",
                fact_json="{}",
                input_fingerprint="obs-a",
                stale_after_sec=600,
                next_due_at=900,
            ),
        ),
        now=200,
    )

    # 1. Multi-target write + paired ObservationWrite.fresh where only x86_64 flips to failed:
    #    only consumer-x86 wakes, and target-scoped capability collection isolates x86_64 provides.
    dual_target_graph.reset_due(205)
    only_x86 = commit_package_batch(
        writer,
        builds=(PackageBuildWrite("creek", "hub", {"rva23": "succeeded", "x86_64": "failed"}),),
        observations=(
            ObservationWrite.fresh(
                stream_id="creek",
                name="hub",
                domain="obs_build",
                fact_state="failed",
                fact_json="{}",
                input_fingerprint="obs-a",
                stale_after_sec=600,
                next_due_at=910,
            ),
        ),
        now=210,
    )
    assert only_x86.invalidated_downstream_count == 1
    assert dual_target_graph.due_map() == {"consumer-rv": 900, "consumer-x86": 210}

    hub_id = int(writer.execute("SELECT pkg_id FROM packages WHERE name = 'hub'").fetchone()[0])
    provides_only: set[CapabilityEdge] = set()
    collect_package_capabilities(writer, [hub_id], provides_only, target_scope={hub_id: {"x86_64"}})
    assert provides_only == {("creek", "lib", "x86_64")}

    # 2. Resubmitting identical target build states and fact_state wakes 0 consumers.
    dual_target_graph.reset_due(215)
    repeat = commit_package_batch(
        writer,
        builds=(PackageBuildWrite("creek", "hub", {"rva23": "succeeded", "x86_64": "failed"}),),
        observations=(
            ObservationWrite.fresh(
                stream_id="creek",
                name="hub",
                domain="obs_build",
                fact_state="failed",
                fact_json="{}",
                input_fingerprint="obs-a",
                stale_after_sec=600,
                next_due_at=920,
            ),
        ),
        now=220,
    )
    assert repeat.invalidated_downstream_count == 0
    assert dual_target_graph.due_map() == {"consumer-rv": 900, "consumer-x86": 900}

    # 3. Both targets changing in one write wakes both consumers; duplicate per-batch or
    #    post-normalization colliding target_ids and stream_ids fail closed before mutating SQLite.
    rev_before = read_meta_state(writer).revision
    for colliding_map in (
        {"x86_64": "succeeded", " x86_64": "failed"},
        {" x86_64": "succeeded", "x86_64": "failed"},
    ):
        with pytest.raises(
            StorageError, match="duplicate target_id after normalization in PackageBuildWrite"
        ):
            PackageBuildWrite("creek", "hub", colliding_map)
    with pytest.raises(StorageError, match="duplicate build"):
        commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite("creek", "hub", {"x86_64": "succeeded"}),
                PackageBuildWrite("creek", "hub", {"rva23": "failed"}),
            ),
            now=225,
        )
    assert read_meta_state(writer).revision == rev_before

    both = commit_package_batch(
        writer,
        builds=(PackageBuildWrite("creek", "hub", {"rva23": "failed", "x86_64": "succeeded"}),),
        now=230,
    )
    assert both.invalidated_downstream_count == 2
    assert dual_target_graph.due_map() == {"consumer-rv": 230, "consumer-x86": 230}

    # 4. replace_all_targets=True deleting x86_64 while keeping rva23 unchanged wakes only x86.
    dual_target_graph.reset_due(235)
    snap_del = commit_package_batch(
        writer,
        builds=(PackageBuildWrite("creek", "hub", {"rva23": "failed"}, replace_all_targets=True),),
        now=240,
    )
    assert snap_del.invalidated_downstream_count == 1
    assert dual_target_graph.due_map() == {"consumer-rv": 900, "consumer-x86": 240}

    # 5. Package-level obs_build failure and recovery cascade across all provided targets.
    dual_target_graph.reset_due(245)
    pkg_fail = commit_package_batch(
        writer,
        observations=(
            ObservationWrite.failed(
                stream_id="creek",
                name="hub",
                domain="obs_build",
                input_fingerprint="obs-a",
                stale_after_sec=600,
                next_due_at=950,
                error="OBS HTTP 503",
            ),
        ),
        now=250,
    )
    assert pkg_fail.invalidated_downstream_count == 2
    assert dual_target_graph.due_map() == {"consumer-rv": 250, "consumer-x86": 250}

    dual_target_graph.reset_due(255)
    pkg_recover = commit_package_batch(
        writer,
        builds=(PackageBuildWrite("creek", "hub", {"rva23": "failed"}),),
        observations=(
            ObservationWrite.fresh(
                stream_id="creek",
                name="hub",
                domain="obs_build",
                fact_state="failed",
                fact_json="{}",
                input_fingerprint="obs-a",
                stale_after_sec=600,
                next_due_at=960,
            ),
        ),
        now=260,
    )
    assert pkg_recover.invalidated_downstream_count == 2
    assert dual_target_graph.due_map() == {"consumer-rv": 260, "consumer-x86": 260}


@pytest.mark.parametrize("domain", ["obs_build", "rpm_spec"])
def test_degraded_to_ok_health_recovery_cascades_identically_for_304_and_200(
    dual_target_graph: _DualTargetGraph,
    domain: str,
) -> None:
    writer = dual_target_graph.writer
    good = ObservationWrite.fresh(
        stream_id="creek",
        name="hub",
        domain=domain,
        fact_state="succeeded",
        fact_json="{}",
        input_fingerprint="fp-a",
        stale_after_sec=600,
        next_due_at=950,
    )
    fail = ObservationWrite.failed(
        stream_id="creek",
        name="hub",
        domain=domain,
        input_fingerprint="fp-a",
        stale_after_sec=600,
        next_due_at=950,
        error="HTTP 503",
    )
    reval = ObservationWrite.revalidated(
        stream_id="creek",
        name="hub",
        domain=domain,
        input_fingerprint="fp-a",
        stale_after_sec=600,
        next_due_at=950,
    )
    commit_package_batch(writer, observations=(good,), now=118)

    # 1. Healthy ok -> ok HTTP 304 revalidation wakes 0 consumers.
    dual_target_graph.reset_due(119)
    healthy_304 = commit_package_batch(writer, observations=(reval,), now=120)
    assert healthy_304.invalidated_downstream_count == 0
    assert dual_target_graph.due_map() == {"consumer-rv": 900, "consumer-x86": 900}

    # 2. Failure transitions ok -> degraded and wakes both consumers; subsequent HTTP 304
    #    recovery degraded -> ok must likewise wake both consumers!
    dual_target_graph.reset_due(125)
    degraded_1 = commit_package_batch(writer, observations=(fail,), now=130)
    assert degraded_1.invalidated_downstream_count == 2
    assert dual_target_graph.due_map() == {"consumer-rv": 130, "consumer-x86": 130}

    dual_target_graph.reset_due(135)
    recover_304 = commit_package_batch(writer, observations=(reval,), now=140)
    assert recover_304.invalidated_downstream_count == 2
    assert dual_target_graph.due_map() == {"consumer-rv": 140, "consumer-x86": 140}

    # 3. Failure followed by HTTP 200 fresh recovery degraded -> ok produces the exact same
    #    downstream wake count as HTTP 304 recovery.
    dual_target_graph.reset_due(145)
    degraded_2 = commit_package_batch(writer, observations=(fail,), now=150)
    assert degraded_2.invalidated_downstream_count == 2

    dual_target_graph.reset_due(155)
    recover_200 = commit_package_batch(writer, observations=(good,), now=160)
    assert recover_200.invalidated_downstream_count == 2
    assert dual_target_graph.due_map() == {"consumer-rv": 160, "consumer-x86": 160}


def test_repointing_one_repository_expires_its_build_and_only_its_consumers(
    dual_target_graph: _DualTargetGraph,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = dual_target_graph.writer
    commit_package_batch(
        writer,
        builds=[PackageBuildWrite("creek", "hub", {"rva23": "succeeded", "x86_64": "failed"})],
        now=120,
    )
    dual_target_graph.reset_due(125)
    creek = shipped_catalog.streams["creek"]
    moved = replace(creek.targets["rva23"], repository="new_repo")
    stream = replace(creek, targets={**creek.targets, "rva23": moved})
    catalog = assemble_resolved_catalog(
        {**shipped_catalog.streams, "creek": stream},
        shipped_catalog.packages,
        shipped_catalog.tracks,
        shipped_catalog.track_options,
    )
    sync_catalog_streams(writer, catalog, now=130)
    assert dict(writer.execute("SELECT target_id, build_state FROM package_builds")) == {
        "x86_64": "failed"
    }
    summary = writer.execute(
        "SELECT summary_json FROM package_projection WHERE name='hub'"
    ).fetchone()[0]
    assert json.loads(summary)["targets"] == {"x86_64": "failed"}
    assert read_meta_state(writer).dirty_count == 1
    assert drain_dirty_capabilities(writer, now=140) == 1
    assert dual_target_graph.due_map() == {"consumer-rv": 140, "consumer-x86": 900}
    assert read_meta_state(writer).dirty_count == 0
