# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract and invariant tests for projection, degree invariants, and capability cursor fan-out."""

import json
from contextlib import closing
from pathlib import Path

import pytest

from lookout.config import ResolvedCatalog
from lookout.kernel import (
    CapabilitySpec,
    ObservationWrite,
    ObsPoll,
    PackageBuildWrite,
    PackageSourceWrite,
    SpecInventory,
    StorageError,
    UpstreamEvidenceWrite,
    commit_package_batch,
    drain_dirty_capabilities,
    open_writer,
    query_due_dependency_checks,
    read_meta_state,
    sync_catalog_streams,
)


def test_observation_lifecycle_materializes_projection_selective_fts_and_watermarks(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "proj.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)

        res = commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="OpenSSL",
                    has_bundled_vendor=True,
                    buildsystem="cmake",
                    spec_commit="deadbeef",
                    packaged_version="3.5.1",
                    packaged_release="1.ruyi",
                ),
            ),
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="OpenSSL",
                    target_builds={"rva23": "succeeded", "rva20": "failed"},
                ),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="rpm_spec",
                    fact_state="ok",
                    fact_json='{"subpackages":["openssl-libs","openssl-devel"]}',
                    input_fingerprint="spec-fp-1",
                    stale_after_sec=7200,
                    next_due_at=8200,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="obs_build",
                    fact_state="failed",
                    fact_json="{}",
                    input_fingerprint="obs-fp-1",
                    stale_after_sec=1800,
                    next_due_at=2800,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="upstream_version",
                    fact_state="outdated",
                    fact_json='{"upstream_id":"openssl/openssl","latest_version":"3.5.2"}',
                    input_fingerprint="ver-fp-1",
                    stale_after_sec=3600,
                    next_due_at=4600,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="security",
                    fact_state="vulnerable",
                    fact_json='{"advisory_ids":["CVE-2026-4242"]}',
                    input_fingerprint="sec-fp-3.5.1",
                    stale_after_sec=900,
                    next_due_at=1900,
                ),
                ObservationWrite.inactive(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="eol",
                    state="not_applicable",
                    input_fingerprint="eol-disabled",
                    next_due_at=99999,
                ),
            ),
            now=1000,
        )
        pkg_id = res.package_ids[("creek", "OpenSSL")]
        assert res.inline_projected_count == 1
        assert res.queued_dirty_count == 0

        proj = writer.execute(
            "SELECT * FROM package_projection WHERE pkg_id = ?",
            (pkg_id,),
        ).fetchone()
        assert proj["name"] == "OpenSSL"
        assert proj["name_sort"] == "openssl"
        assert proj["buildsystem"] == "cmake"
        assert proj["source_state"] == "ok"
        assert proj["build_state"] == "failed"
        assert proj["version_state"] == "outdated"
        assert proj["security_state"] == "vulnerable"
        assert proj["eol_state"] == "not_applicable"
        assert proj["license_state"] == "untracked"
        assert int(proj["has_check_error"]) == 0
        assert int(proj["min_stale_at"]) == 1900
        assert read_meta_state(writer).next_stale_at == 1900

        summary = json.loads(proj["summary_json"])
        assert summary["packaged_version"] == "3.5.1"
        assert summary["upstream_version"] == "3.5.2"
        assert summary["has_bundled_vendor"] is True
        assert summary["targets"] == {"rva20": "failed", "rva23": "succeeded"}
        assert summary["domains"]["security"]["stale_at"] == 1900

        for needle in ('"ssl"', '"devel"', '"4242"'):
            hits = writer.execute(
                "SELECT rowid FROM package_fts WHERE package_fts MATCH ?",
                (needle,),
            ).fetchall()
            assert [int(r[0]) for r in hits] == [pkg_id]

        commit_package_batch(
            writer,
            observations=(
                ObservationWrite.failed(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="security",
                    input_fingerprint="sec-fp-3.5.1",
                    stale_after_sec=900,
                    next_due_at=1300,
                    error="osv_timeout",
                ),
            ),
            now=1200,
        )
        proj_degraded = writer.execute(
            "SELECT security_state, has_check_error, min_stale_at "
            "FROM package_projection WHERE pkg_id = ?",
            (pkg_id,),
        ).fetchone()
        assert proj_degraded["security_state"] == "vulnerable"
        assert int(proj_degraded["has_check_error"]) == 1
        assert int(proj_degraded["min_stale_at"]) == 1900

        commit_package_batch(
            writer,
            observations=(
                ObservationWrite.failed(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="security",
                    input_fingerprint="sec-fp-3.5.2",
                    stale_after_sec=900,
                    next_due_at=1600,
                    error="osv_timeout",
                ),
            ),
            now=1400,
        )
        proj_error = writer.execute(
            "SELECT security_state, has_check_error, min_stale_at "
            "FROM package_projection WHERE pkg_id = ?",
            (pkg_id,),
        ).fetchone()
        assert proj_error["security_state"] == "unknown"
        assert int(proj_error["has_check_error"]) == 1
        assert int(proj_error["min_stale_at"]) == 2800
        assert read_meta_state(writer).next_stale_at == 2800
        assert (
            writer.execute(
                "SELECT rowid FROM package_fts WHERE package_fts MATCH ?",
                ('"4242"',),
            ).fetchall()
            == []
        )
    finally:
        writer.close()


def test_reverse_dep_count_stays_invariant_across_insert_order_mutual_cycles_and_fanout_modes(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    # 1. Mutual dependency cycle A <-> B where A drops its requirement on B must yield
    #    identical reverse_dep_count (A=1, B=0) under both inline and queued fan-out strategies.
    for fanout_limit in (64, 0):
        db_file = tmp_path / f"cycle_{fanout_limit}.sqlite3"
        conn = open_writer(db_file, now=100)
        try:
            sync_catalog_streams(conn, shipped_catalog, now=110)
            commit_package_batch(
                conn,
                sources=(
                    PackageSourceWrite(
                        stream_id="creek",
                        name="pkg-a",
                        capabilities=(
                            CapabilitySpec("cap-x", "provides", "rva23"),
                            CapabilitySpec("cap-y", "requires_run", "rva23"),
                        ),
                    ),
                    PackageSourceWrite(
                        stream_id="creek",
                        name="pkg-b",
                        capabilities=(
                            CapabilitySpec("cap-y", "provides", "rva23"),
                            CapabilitySpec("cap-x", "requires_run", "rva23"),
                        ),
                    ),
                ),
                fanout_limit=fanout_limit,
                now=120,
            )
            before = {
                str(r["name"]): int(r["reverse_dep_count"])
                for r in conn.execute("SELECT name, reverse_dep_count FROM package_projection")
            }
            assert before == {"pkg-a": 1, "pkg-b": 1}

            commit_package_batch(
                conn,
                sources=(
                    PackageSourceWrite(
                        stream_id="creek",
                        name="pkg-a",
                        capabilities=(CapabilitySpec("cap-x", "provides", "rva23"),),
                    ),
                ),
                fanout_limit=fanout_limit,
                now=130,
            )
            while drain_dirty_capabilities(conn, now=135) > 0:
                pass

            after = {
                str(r["name"]): int(r["reverse_dep_count"])
                for r in conn.execute("SELECT name, reverse_dep_count FROM package_projection")
            }
            assert after == {"pkg-a": 1, "pkg-b": 0}
        finally:
            conn.close()

    # 2. Target scoping, self-dependency exclusion, and stream inventory pruning.
    writer = open_writer(tmp_path / "revdeps.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)
        first = commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="openssl",
                    capabilities=(
                        CapabilitySpec("libcrypto.so.3", "provides", target_id="rva23"),
                        CapabilitySpec("libcrypto.so.3", "provides", target_id="rva20"),
                        CapabilitySpec("libcrypto.so.3", "provides", target_id="x86_64"),
                        CapabilitySpec("libssl-riscv", "provides", target_id="rva23"),
                        CapabilitySpec("libcrypto.so.3", "requires_run", target_id="rva23"),
                    ),
                ),
            ),
            now=200,
        )
        openssl_id = first.package_ids[("creek", "openssl")]

        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="curl",
                    capabilities=(
                        CapabilitySpec("libcrypto.so.3", "requires_build", target_id="rva23"),
                        CapabilitySpec("libcrypto.so.3", "requires_run", target_id="x86_64"),
                    ),
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="rust-rv",
                    capabilities=(
                        CapabilitySpec("libssl-riscv", "requires_run", target_id="rva23"),
                    ),
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="x86-tool",
                    capabilities=(
                        CapabilitySpec("libssl-riscv", "requires_run", target_id="x86_64"),
                    ),
                ),
            ),
            now=210,
        )
        assert (
            int(
                writer.execute(
                    "SELECT reverse_dep_count FROM package_projection WHERE pkg_id = ?",
                    (openssl_id,),
                ).fetchone()[0]
            )
            == 2
        )

        commit_package_batch(
            writer,
            publication=SpecInventory(
                "creek",
                shipped_catalog,
                None,
                "h1",
                frozenset({"openssl", "x86-tool"}),
            ),
            now=230,
        )
        assert (
            int(
                writer.execute(
                    "SELECT reverse_dep_count FROM package_projection WHERE pkg_id = ?",
                    (openssl_id,),
                ).fetchone()[0]
            )
            == 0
        )
    finally:
        writer.close()


def test_provider_change_schedules_downstream_requires_inline_and_via_nonstarving_cursor(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "fanout.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)

        seed_pkgs = [
            PackageSourceWrite(
                stream_id="creek",
                name="glibc",
                capabilities=(CapabilitySpec("libc.so.6", "provides", "rva23"),),
            ),
            PackageSourceWrite(
                stream_id="creek",
                name="zlib",
                capabilities=(CapabilitySpec("libz.so.1", "provides", "rva23"),),
            ),
        ]
        for idx in range(70):
            caps = [CapabilitySpec("libc.so.6", "requires_run", "rva23")]
            if idx < 3:
                caps.append(CapabilitySpec("libz.so.1", "requires_run", "rva23"))
            seed_pkgs.append(
                PackageSourceWrite(
                    stream_id="creek",
                    name=f"app-{idx:03d}",
                    capabilities=tuple(caps),
                )
            )

        commit_package_batch(writer, sources=seed_pkgs, now=200)
        assert read_meta_state(writer).dirty_count == 0

        # Never-assessed consumer packages are immediately discoverable for initial requires check.
        initial_due = query_due_dependency_checks(writer, stream_id="creek", now=205, limit=100)
        assert len(initial_due) == 70

        # Record satisfied 'requires' observations scheduled far in the future (next_due_at=999).
        commit_package_batch(
            writer,
            observations=tuple(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name=f"app-{idx:03d}",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-1",
                    stale_after_sec=800,
                    next_due_at=999,
                )
                for idx in range(70)
            ),
            now=210,
        )
        assert query_due_dependency_checks(writer, stream_id="creek", now=250) == []

        # 1. Small fan-out (|D| = 3 <= 64): dropping zlib's capability pulls next_due_at to 300
        #    for app-000..002 without falsely bumping their package_projection.updated_at.
        small = commit_package_batch(
            writer,
            sources=(PackageSourceWrite(stream_id="creek", name="zlib", capabilities=()),),
            now=300,
        )
        assert small.inline_projected_count == 1
        assert small.invalidated_downstream_count == 3
        assert small.queued_dirty_count == 0
        assert query_due_dependency_checks(writer, stream_id="creek", now=300) == [
            ("creek", "app-000"),
            ("creek", "app-001"),
            ("creek", "app-002"),
        ]
        # Projection updated_at on app-000 stays 210 until requires domain actually writes new fact.
        app0_updated = writer.execute(
            "SELECT updated_at FROM package_projection WHERE name = 'app-000'"
        ).fetchone()[0]
        assert int(app0_updated) == 210

        # Reset app-000..002 requires next_due_at back to 999 before testing super-node fan-out.
        commit_package_batch(
            writer,
            observations=tuple(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name=f"app-{idx:03d}",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-2",
                    stale_after_sec=800,
                    next_due_at=999,
                )
                for idx in range(3)
            ),
            now=310,
        )

        # 2. Super-node fan-out (|D| = 70 > 64): records 1 capability event in dirty_capabilities.
        supernode = commit_package_batch(
            writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="glibc",
                    domain="obs_build",
                    fact_state="failed",
                    fact_json="{}",
                    input_fingerprint="g-obs-2",
                    stale_after_sec=1800,
                    next_due_at=2200,
                ),
            ),
            now=400,
        )
        assert supernode.inline_projected_count == 1
        assert supernode.queued_dirty_count == 1
        assert read_meta_state(writer).dirty_count == 1

        # Drain first slice of 30 (covers app-000..029 at ts=410).
        assert drain_dirty_capabilities(writer, batch_size=30, now=410) == 30
        assert read_meta_state(writer).dirty_count == 1

        # Mid-drain upstream mutation sets replay_required=1 WITHOUT resetting cursor to 0,
        # so the next two slices finish covering tail packages app-030..069 first!
        commit_package_batch(
            writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="glibc",
                    domain="rpm_spec",
                    fact_state="ok",
                    fact_json="{}",
                    input_fingerprint="g-spec-3",
                    stale_after_sec=3600,
                    next_due_at=4000,
                ),
            ),
            now=415,
        )
        assert drain_dirty_capabilities(writer, batch_size=30, now=420) == 30
        assert drain_dirty_capabilities(writer, batch_size=30, now=425) == 10
        # All 70 downstream packages (including tail app-069!) are already due at <= 425!
        assert len(query_due_dependency_checks(writer, now=425, limit=100)) == 70
        # Replay pass still pending (dirty_count == 1) to re-notify app-000..029 at >= 430.
        assert read_meta_state(writer).dirty_count == 1

        assert drain_dirty_capabilities(writer, batch_size=30, now=430) == 30
        assert drain_dirty_capabilities(writer, batch_size=30, now=435) == 30
        assert drain_dirty_capabilities(writer, batch_size=30, now=440) == 10
        assert read_meta_state(writer).dirty_count == 0

        rev_after_drain = read_meta_state(writer).revision
        assert drain_dirty_capabilities(writer, batch_size=30, now=450) == 0
        assert read_meta_state(writer).revision == rev_after_drain
    finally:
        writer.close()


def test_validation_and_failed_batch_leave_zero_persistent_side_effects(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    with pytest.raises(StorageError, match="JSON object"):
        ObservationWrite.fresh(
            stream_id="creek",
            name="openssl",
            domain="security",
            fact_state="clean",
            fact_json="[1, 2, 3]",
            input_fingerprint="fp",
            stale_after_sec=60,
            next_due_at=120,
        )
    with pytest.raises(StorageError, match="NaN"):
        UpstreamEvidenceWrite.fresh(
            domain="upstream_version",
            subject_key="k",
            input_fingerprint="fp",
            evidence_json='{"score": NaN}',
            stale_after_sec=60,
            next_due_at=120,
        )
    for overflow_json in ('{"v": 1e999}', '{"v": -1e999}'):
        with pytest.raises(StorageError, match="finite float range"):
            ObservationWrite.fresh(
                stream_id="creek",
                name="openssl",
                domain="security",
                fact_state="clean",
                fact_json=overflow_json,
                input_fingerprint="fp",
                stale_after_sec=60,
                next_due_at=120,
            )

    writer = open_writer(tmp_path / "atomic.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)
        empty_res = commit_package_batch(writer, now=115)
        assert empty_res.inline_projected_count == 0
        assert read_meta_state(writer).revision == 1

        with pytest.raises(StorageError, match="unknown package"):
            commit_package_batch(
                writer,
                sources=(PackageSourceWrite(stream_id="creek", name="valid-pkg"),),
                observations=(
                    ObservationWrite.fresh(
                        stream_id="creek",
                        name="missing-pkg",
                        domain="security",
                        fact_state="clean",
                        fact_json="{}",
                        input_fingerprint="fp",
                        stale_after_sec=60,
                        next_due_at=200,
                    ),
                ),
                now=120,
            )

        assert read_meta_state(writer).revision == 1
        assert writer.execute("SELECT COUNT(*) FROM packages").fetchone()[0] == 0
        assert writer.execute("SELECT COUNT(*) FROM package_projection").fetchone()[0] == 0
    finally:
        writer.close()


@pytest.mark.parametrize("fanout_limit", [64, 0])
def test_mixed_batch_consumer_self_edits_and_unchanged_capability_resubmit(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
    fanout_limit: int,
) -> None:
    writer = open_writer(tmp_path / f"mixed_{fanout_limit}.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)

        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="hub",
                    spec_commit="v1",
                    capabilities=(CapabilitySpec("x", "provides", "rva23"),),
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="b",
                    spec_commit="v1",
                    capabilities=(CapabilitySpec("x", "requires_run", "rva23"),),
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="c",
                    spec_commit="v1",
                    capabilities=(CapabilitySpec("x", "requires_run", "rva23"),),
                ),
            ),
            now=140,
            fanout_limit=fanout_limit,
        )
        assert read_meta_state(writer).dirty_count == 0

        commit_package_batch(
            writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="b",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-b",
                    stale_after_sec=1800,
                    next_due_at=999,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="c",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-c",
                    stale_after_sec=1800,
                    next_due_at=999,
                ),
            ),
            now=150,
            fanout_limit=fanout_limit,
        )

        # Resubmitting hub with new spec_commit and identical capabilities keeps reverse_dep_count
        # accurate while invalidating downstream requires observations.
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="hub",
                    spec_commit="v2",
                    capabilities=(CapabilitySpec("x", "provides", "rva23"),),
                ),
            ),
            now=160,
            fanout_limit=fanout_limit,
        )
        if fanout_limit == 0:
            drain_dirty_capabilities(writer, now=160)

        hub_rev = writer.execute(
            "SELECT reverse_dep_count FROM package_projection WHERE name = 'hub'"
        ).fetchone()[0]
        assert hub_rev == 2
        due_after_resubmit = dict(
            writer.execute(
                """
                SELECT p.name, o.next_due_at
                FROM observations AS o
                JOIN packages AS p ON p.pkg_id = o.pkg_id
                WHERE o.domain = 'requires'
                """
            ).fetchall()
        )
        assert due_after_resubmit == {"b": 160, "c": 160}

        # Reset b and c requires observations back to due=999, then submit a mixed batch where
        # hub drops capability x AND consumer b updates an unrelated security observation.
        commit_package_batch(
            writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="b",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-b2",
                    stale_after_sec=1800,
                    next_due_at=999,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="c",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-c2",
                    stale_after_sec=1800,
                    next_due_at=999,
                ),
            ),
            now=170,
            fanout_limit=fanout_limit,
        )
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="hub",
                    spec_commit="v3",
                    capabilities=(),
                ),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="b",
                    domain="security",
                    fact_state="clean",
                    fact_json="{}",
                    input_fingerprint="sec-b",
                    stale_after_sec=1800,
                    next_due_at=999,
                ),
            ),
            now=200,
            fanout_limit=fanout_limit,
        )
        if fanout_limit == 0:
            drain_dirty_capabilities(writer, now=200)

        due_mixed = dict(
            writer.execute(
                """
                SELECT p.name, o.next_due_at
                FROM observations AS o
                JOIN packages AS p ON p.pkg_id = o.pkg_id
                WHERE o.domain = 'requires'
                """
            ).fetchall()
        )
        assert due_mixed == {"b": 200, "c": 200}
        hub_rev_dropped = writer.execute(
            "SELECT reverse_dep_count FROM package_projection WHERE name = 'hub'"
        ).fetchone()[0]
        assert hub_rev_dropped == 0

        # Restoring capability x returns reverse_dep_count to 2; renaming x to an unused capability
        # y resets reverse_dep_count back to 0 instead of retaining the cached non-zero count.
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="hub",
                    spec_commit="v4",
                    capabilities=(CapabilitySpec("x", "provides", "rva23"),),
                ),
            ),
            now=205,
            fanout_limit=fanout_limit,
        )
        assert (
            writer.execute(
                "SELECT reverse_dep_count FROM package_projection WHERE name = 'hub'"
            ).fetchone()[0]
            == 2
        )
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="hub",
                    spec_commit="v5",
                    capabilities=(CapabilitySpec("unused-y", "provides", "rva23"),),
                ),
            ),
            now=210,
            fanout_limit=fanout_limit,
        )
        assert (
            writer.execute(
                "SELECT reverse_dep_count FROM package_projection WHERE name = 'hub'"
            ).fetchone()[0]
            == 0
        )

        # Consumer modifying its own requires declaration or deleting its last dependency edge
        # immediately schedules its own requires re-evaluation.
        for next_caps, ts in (
            ((CapabilitySpec("missing", "requires_run", "rva23"),), 220),
            ((), 240),
        ):
            commit_package_batch(
                writer,
                observations=(
                    ObservationWrite.fresh(
                        stream_id="creek",
                        name="b",
                        domain="requires",
                        fact_state="satisfied",
                        fact_json="{}",
                        input_fingerprint=f"req-{ts}",
                        stale_after_sec=1800,
                        next_due_at=999,
                    ),
                ),
                now=ts - 5,
                fanout_limit=fanout_limit,
            )
            commit_package_batch(
                writer,
                sources=(
                    PackageSourceWrite(
                        stream_id="creek",
                        name="b",
                        spec_commit=f"self-{ts}",
                        capabilities=next_caps,
                    ),
                ),
                now=ts,
                fanout_limit=fanout_limit,
            )
            b_due = writer.execute(
                """
                SELECT o.next_due_at
                FROM observations AS o
                JOIN packages AS p ON p.pkg_id = o.pkg_id
                WHERE p.name = 'b' AND o.domain = 'requires'
                """
            ).fetchone()[0]
            assert b_due == ts
    finally:
        writer.close()


@pytest.mark.parametrize("multi_relation", [False, True])
@pytest.mark.parametrize("consumer_count", [64, 65])
def test_multi_constraint_consumers_never_truncate_distinct_package_fanout(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
    multi_relation: bool,
    consumer_count: int,
) -> None:
    db_file = tmp_path / f"edges_{int(multi_relation)}_{consumer_count}.sqlite3"
    writer = open_writer(db_file, now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=100)
        names = [f"p{idx:03d}" for idx in range(consumer_count)]
        sources = [
            PackageSourceWrite(
                stream_id="creek",
                name="hub",
                capabilities=(CapabilitySpec("x", "provides", "rva23"),),
            )
        ]
        for idx, pkg_name in enumerate(names):
            caps = [
                CapabilitySpec("x", "requires_run", "rva23", version_constraint=">= 1.0"),
                CapabilitySpec("x", "requires_run", "rva23", version_constraint="< 3.0"),
            ]
            if multi_relation and idx == 0:
                caps.append(CapabilitySpec("x", "requires_build", "rva23"))
            sources.append(
                PackageSourceWrite(stream_id="creek", name=pkg_name, capabilities=tuple(caps))
            )
        commit_package_batch(writer, sources=sources, now=100)
        commit_package_batch(
            writer,
            observations=tuple(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name=pkg_name,
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="fp-1",
                    stale_after_sec=500,
                    next_due_at=999,
                )
                for pkg_name in names
            ),
            now=110,
        )

        res = commit_package_batch(
            writer,
            sources=(PackageSourceWrite(stream_id="creek", name="hub", capabilities=()),),
            now=120,
        )
        drained = 0
        while True:
            step = drain_dirty_capabilities(writer, batch_size=20, now=121)
            if step == 0:
                break
            drained += step

        if consumer_count <= 64:
            assert res.invalidated_downstream_count == 64
            assert res.queued_dirty_count == 0
            assert drained == 0
        else:
            assert res.invalidated_downstream_count == 0
            assert res.queued_dirty_count == 1
            assert drained == 65

        due_names = {
            name
            for _, name in query_due_dependency_checks(
                writer, stream_id="creek", now=122, limit=100
            )
        }
        assert due_names == set(names)
    finally:
        writer.close()


def test_identical_build_resubmit_revalidation_and_live_in_flight_batch(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "work.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=100)
        consumers = [f"app-{idx:02d}" for idx in range(65)]
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="hub",
                    spec_commit="v1",
                    capabilities=(CapabilitySpec("x", "provides", "rva23"),),
                ),
                *(
                    PackageSourceWrite(
                        stream_id="creek",
                        name=name,
                        spec_commit="v1",
                        capabilities=(CapabilitySpec("x", "requires_run", "rva23"),),
                    )
                    for name in consumers
                ),
            ),
            now=100,
        )

        build_ok = PackageBuildWrite(
            stream_id="creek",
            name="hub",
            target_builds={"rva23": "succeeded", "rva20": "succeeded"},
        )
        commit_package_batch(
            writer,
            builds=(build_ok,),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="hub",
                    domain="obs_build",
                    fact_state="succeeded",
                    fact_json="{}",
                    input_fingerprint="obs-1",
                    stale_after_sec=600,
                    next_due_at=700,
                ),
            ),
            now=105,
        )
        commit_package_batch(
            writer,
            observations=tuple(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name=name,
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-1",
                    stale_after_sec=600,
                    next_due_at=999,
                )
                for name in consumers
            ),
            now=110,
        )
        assert read_meta_state(writer).dirty_count == 0
        assert query_due_dependency_checks(writer, stream_id="creek", now=115, limit=100) == []

        # 1. Resubmitting identical target build states triggers 0 projections and 0 fan-out.
        repeat = commit_package_batch(writer, builds=(build_ok,), now=120)
        assert repeat.inline_projected_count == 0
        assert repeat.queued_dirty_count == 0
        assert repeat.invalidated_downstream_count == 0
        assert drain_dirty_capabilities(writer, now=121) == 0
        assert query_due_dependency_checks(writer, stream_id="creek", now=122, limit=100) == []

        # 2. HTTP 304 revalidation on obs_build advances stale_at without waking consumers.
        reval = commit_package_batch(
            writer,
            builds=(build_ok,),
            observations=(
                ObservationWrite.revalidated(
                    stream_id="creek",
                    name="hub",
                    domain="obs_build",
                    input_fingerprint="obs-1",
                    stale_after_sec=600,
                    next_due_at=850,
                ),
            ),
            now=150,
        )
        assert reval.inline_projected_count == 1
        assert reval.queued_dirty_count == 0
        hub_stale = writer.execute(
            "SELECT min_stale_at FROM package_projection WHERE name = 'hub'"
        ).fetchone()[0]
        assert int(hub_stale) == 750
        assert query_due_dependency_checks(writer, stream_id="creek", now=155, limit=100) == []

        # 3. Removing unreferenced target rva20 via replace_all_targets=True updates hub's
        #    projection without waking rva23 consumers; deleting rva23 wakes all 65 consumers.
        unreferenced_del = commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="hub",
                    target_builds={"rva23": "succeeded"},
                    replace_all_targets=True,
                ),
            ),
            now=158,
        )
        assert unreferenced_del.inline_projected_count == 1
        assert unreferenced_del.queued_dirty_count == 0
        assert unreferenced_del.invalidated_downstream_count == 0
        assert query_due_dependency_checks(writer, stream_id="creek", now=159, limit=100) == []

        shrunk = commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="hub",
                    target_builds={"rva20": "succeeded"},
                    replace_all_targets=True,
                ),
            ),
            now=160,
        )
        assert shrunk.inline_projected_count == 1
        assert shrunk.queued_dirty_count == 1
        assert drain_dirty_capabilities(writer, batch_size=100, now=161) == 65
        assert len(query_due_dependency_checks(writer, stream_id="creek", now=162, limit=100)) == 65

        # 4. Live in-flight writes commit cleanly when expected_spec_commit matches,
        #    and failure_count resets to 1 whenever input_fingerprint changes.
        live_in_flight = commit_package_batch(
            writer,
            observations=tuple(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name=name,
                    domain="security",
                    fact_state="clean",
                    fact_json="{}",
                    input_fingerprint="sec-1",
                    stale_after_sec=600,
                    next_due_at=900,
                    expected_spec_commit="v1",
                )
                for name in consumers
            ),
            now=170,
        )
        assert live_in_flight.dropped_stale_count == 0
        assert live_in_flight.inline_projected_count == 65

        for fp, expected_cnt, ts in (("a", 1, 180), ("a", 2, 181), ("b", 1, 182)):
            commit_package_batch(
                writer,
                observations=(
                    ObservationWrite.failed(
                        stream_id="creek",
                        name="hub",
                        domain="security",
                        input_fingerprint=fp,
                        stale_after_sec=60,
                        next_due_at=ts + 60,
                        error="timeout",
                    ),
                ),
                now=ts,
            )
            obs_fc = writer.execute(
                """
                SELECT o.failure_count FROM observations AS o
                JOIN packages AS p ON p.pkg_id = o.pkg_id
                WHERE p.name = 'hub' AND o.domain = 'security'
                """
            ).fetchone()[0]
            assert int(obs_fc) == expected_cnt

        # 5. 'not_applicable' (0-edge) requires observation auto-activates when requires_* edges
        #    appear, while policy-disabled 'untracked' never spins even with requires_* edges.
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(stream_id="creek", name="zero-edge-pkg"),
                PackageSourceWrite(
                    stream_id="creek",
                    name="disabled-pkg",
                    capabilities=(CapabilitySpec("x", "requires_run", "rva23"),),
                ),
            ),
            observations=(
                ObservationWrite.inactive(
                    stream_id="creek",
                    name="zero-edge-pkg",
                    domain="requires",
                    state="not_applicable",
                    input_fingerprint="zero-edges",
                    next_due_at=999,
                ),
                ObservationWrite.inactive(
                    stream_id="creek",
                    name="disabled-pkg",
                    domain="requires",
                    state="untracked",
                    input_fingerprint="policy-off",
                    next_due_at=0,
                ),
            ),
            now=190,
        )
        commit_package_batch(
            writer,
            observations=tuple(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name=name,
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-2",
                    stale_after_sec=600,
                    next_due_at=999,
                )
                for name in consumers
            ),
            now=195,
        )
        assert query_due_dependency_checks(writer, stream_id="creek", now=196, limit=100) == []
        reactivated = commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="zero-edge-pkg",
                    capabilities=(CapabilitySpec("x", "requires_run", "rva23"),),
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="disabled-pkg",
                    capabilities=(CapabilitySpec("x", "requires_run", "rva23"),),
                ),
            ),
            now=200,
        )
        assert reactivated.invalidated_downstream_count == 0
        assert query_due_dependency_checks(writer, stream_id="creek", now=205, limit=100) == [
            ("creek", "zero-edge-pkg")
        ]
    finally:
        writer.close()


def test_heartbeat_preserves_sibling_clocks_and_rebuilds_missing_or_degraded_rows(
    tmp_path: Path, shipped_catalog: ResolvedCatalog
) -> None:
    names = ("healthy", "recovering", "missing")
    with closing(open_writer(tmp_path / "clocks.sqlite3")) as conn:
        sync_catalog_streams(conn, shipped_catalog)
        commit_package_batch(
            conn,
            now=100,
            sources=[PackageSourceWrite("creek", name) for name in names],
            observations=[
                ObservationWrite.fresh(
                    stream_id="creek",
                    name=name,
                    domain=domain,
                    fact_state="current",
                    input_fingerprint=domain,
                    next_due_at=150,
                    fact_json='{"latest_version":"1.2"}' if domain == "upstream_version" else "{}",
                    stale_after_sec=250 if domain == "upstream_version" else 20,
                    error="retry" if name == "recovering" and domain == "obs_build" else None,
                )
                for name in names
                for domain in ("upstream_version", "obs_build")
            ],
        )
        conn.execute("DELETE FROM package_projection WHERE name='missing'")
        before = read_meta_state(conn).revision
        result = commit_package_batch(
            conn,
            now=200,
            observations=[
                ObservationWrite.revalidated(
                    stream_id="creek",
                    name=name,
                    domain="obs_build",
                    input_fingerprint="obs_build",
                    stale_after_sec=ttl,
                    next_due_at=300,
                )
                for name, ttl in zip(names, (100, 200, 300), strict=True)
            ],
        )
        assert result.inline_projected_count == 3
        assert read_meta_state(conn).revision == before + 1
        assert read_meta_state(conn).next_stale_at == 300
        for name, deadline in zip(names, (300, 400, 500), strict=True):
            row = conn.execute("SELECT * FROM package_projection WHERE name=?", (name,)).fetchone()
            assert row["updated_at"] == 200
            assert row["min_stale_at"] == min(deadline, 350)
            assert not row["has_check_error"]
            data = json.loads(row["summary_json"])
            assert data["upstream_version"] == "1.2"
            assert data["domains"]["upstream_version"]["stale_at"] == 350
            assert data["domains"]["obs_build"] == {
                "check_state": "ok",
                "fact_state": "current",
                "stale_at": deadline,
            }


def test_batch_is_not_an_ordered_edit_script(
    tmp_path: Path, shipped_catalog: ResolvedCatalog
) -> None:
    source = PackageSourceWrite("creek", "demo", spec_commit="c1")
    fact = ObservationWrite.fresh(
        stream_id="creek",
        name="demo",
        domain="obs_build",
        fact_state="built",
        fact_json="{}",
        input_fingerprint="fp",
        stale_after_sec=60,
        next_due_at=100,
    )
    with closing(open_writer(tmp_path / "scope.db")) as conn:
        sync_catalog_streams(conn, shipped_catalog)
        before = read_meta_state(conn)
        with pytest.raises(StorageError, match="duplicate source"):
            commit_package_batch(conn, sources=(source, source))
        with pytest.raises(StorageError, match="duplicate observation"):
            commit_package_batch(conn, observations=(fact, fact))
        poll = ObsPoll("creek", shipped_catalog)
        with pytest.raises(StorageError, match="OBS poll"):
            commit_package_batch(conn, sources=(source,), publication=poll)
        with pytest.raises(StorageError, match="without target snapshot"):
            commit_package_batch(conn, observations=(fact,), publication=poll)
        with pytest.raises(StorageError, match="full target"):
            commit_package_batch(
                conn,
                builds=(PackageBuildWrite("creek", "demo", {"rva23": "failed"}),),
                publication=poll,
            )
        inventory = SpecInventory("creek", shipped_catalog, None, "h1", frozenset())
        with pytest.raises(StorageError, match="outside declared"):
            commit_package_batch(conn, sources=(source,), publication=inventory)
        inventory = SpecInventory("creek", shipped_catalog, None, "h1", frozenset({"demo"}))
        with pytest.raises(StorageError, match="rpm_spec"):
            commit_package_batch(conn, observations=(fact,), publication=inventory)
        assert read_meta_state(conn) == before
        assert conn.execute("SELECT 1 FROM packages").fetchone() is None


def test_upgrade_verdict_belongs_to_one_registry_project(
    tmp_path: Path, shipped_catalog: ResolvedCatalog,
) -> None:
    def fact(domain: str, state: str, **fields: str | dict[str, str]) -> ObservationWrite:
        return ObservationWrite.fresh(
            stream_id="creek", name="demo", domain=domain, fact_state=state,
            fact_json=json.dumps({"spec_commit": "c1", **fields}),
            input_fingerprint=str(fields), stale_after_sec=600, next_due_at=500,
        )

    with closing(open_writer(tmp_path / "identity.db")) as db:
        sync_catalog_streams(db, shipped_catalog)
        commit_package_batch(
            db, sources=[PackageSourceWrite("creek", "demo", spec_commit="c1")],
            observations=[fact(
                "upstream_requirements", "blocked", ecosystem="PyPI",
                upstream_name="first", upgrade={"version": "2.0"},
            )],
        )
        # A version poll may finish before the dependency check for the new project.
        cases = (("first", "blocked"), ("second", "unknown"), ("first", "blocked"))
        for project, expected in cases:
            commit_package_batch(db, observations=[fact(
                "upstream_version", "outdated", latest_version="2.0", upstream_id=f"PyPI:{project}",
            )])
            state, raw = db.execute(
                "SELECT upstream_requirements_state, summary_json FROM package_projection"
            ).fetchone()
            assert state == expected
            assert json.loads(raw)["domains"]["upstream_requirements"]["fact_state"] == state
