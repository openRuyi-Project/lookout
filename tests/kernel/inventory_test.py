# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for SPEC source vs OBS build ownership isolation and target updates."""

import json
from pathlib import Path

import pytest

from lookout.config import ResolvedCatalog
from lookout.kernel import (
    CapabilitySpec,
    ObservationWrite,
    PackageBuildWrite,
    PackageSourceWrite,
    StorageError,
    commit_package_batch,
    open_writer,
    read_meta_state,
    sync_catalog_streams,
)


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
                    capabilities=(CapabilitySpec("libcrypto.so.3", "provides"),),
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
