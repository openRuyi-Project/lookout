# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract and invariant tests for projection, degree invariants, and capability cursor fan-out."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from functools import partial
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
    StalePublicationError,
    StorageError,
    UpstreamEvidenceWrite,
    UpstreamRequirementsPoll,
    VersionPoll,
    commit_package_batch,
    drain_dirty_capabilities,
    open_writer,
    query_due_dependency_checks,
    read_meta_state,
    sync_catalog_streams,
)
from lookout.kernel.db import SQL_CHUNK_SIZE
from lookout.kernel.dependency import enqueue_dirty_capabilities, probe_downstream_dependents


@pytest.mark.parametrize(
    ("kind", "domain", "other"),
    [
        (VersionPoll, "upstream_version", "upstream_requirements"),
        (UpstreamRequirementsPoll, "upstream_requirements", "upstream_version"),
    ],
)
def test_shared_poll_binds_domain_inventory_and_revision(
    tmp_path: Path, kind: type[VersionPoll | UpstreamRequirementsPoll], domain: str, other: str
) -> None:
    with closing(open_writer(tmp_path / "poll.sqlite3", now=100)) as writer:
        before = read_meta_state(writer)
        poll = kind(before.revision, frozenset({"creek"}))
        other_stream = ObservationWrite.inactive(
            stream_id="outside",
            name="sample",
            domain=domain,
            state="untracked",
            input_fingerprint="fp",
            next_due_at=200,
        )
        wrong_domain = UpstreamEvidenceWrite.fresh(
            domain=other,
            subject_key="sample",
            input_fingerprint="fp",
            evidence_json="{}",
            stale_after_sec=60,
            next_due_at=200,
        )
        with pytest.raises(StorageError, match="outside selected inventories"):
            commit_package_batch(writer, publication=poll, observations=(other_stream,))
        with pytest.raises(StorageError, match=f"only accepts {domain}"):
            commit_package_batch(writer, publication=poll, upstream_evidence=(wrong_domain,))
        assert read_meta_state(writer) == before

        evidence = (replace(wrong_domain, domain=domain),)
        commit_package_batch(writer, publication=poll, upstream_evidence=evidence, now=101)
        with pytest.raises(StalePublicationError):
            commit_package_batch(writer, publication=poll, upstream_evidence=evidence, now=102)


def _satisfied(name: str, fp: str, ttl: int = 1800) -> ObservationWrite:
    return ObservationWrite.fresh(
        stream_id="creek",
        name=name,
        domain="requires",
        fact_state="satisfied",
        fact_json="{}",
        input_fingerprint=fp,
        stale_after_sec=ttl,
        next_due_at=999,
    )


def _degrees(writer: sqlite3.Connection) -> dict[str, int]:
    return dict(writer.execute("SELECT name, reverse_dep_count FROM package_projection"))


def _requires_due(writer: sqlite3.Connection) -> dict[str, int]:
    return dict(
        writer.execute(
            "SELECT name, next_due_at FROM observations JOIN packages USING (pkg_id) "
            "WHERE domain = 'requires'"
        )
    )


def test_observation_lifecycle_materializes_projection_selective_fts_and_watermarks(
    writer: sqlite3.Connection,
) -> None:
    def fact(domain: str, state: str, ttl: int, fp: str, payload: str) -> ObservationWrite:
        return ObservationWrite.fresh(
            stream_id="creek",
            name="OpenSSL",
            domain=domain,
            fact_state=state,
            fact_json=payload,
            input_fingerprint=fp,
            stale_after_sec=ttl,
            next_due_at=1000 + ttl,
        )

    source = PackageSourceWrite(
        "creek",
        "OpenSSL",
        has_bundled_vendor=True,
        buildsystem="cmake",
        spec_commit="deadbeef",
        packaged_version="3.5.1",
        packaged_release="1.ruyi",
    )
    res = commit_package_batch(
        writer,
        sources=[source],
        builds=[PackageBuildWrite("creek", "OpenSSL", {"rva23": "succeeded", "rva20": "failed"})],
        observations=[
            fact(
                "rpm_spec",
                "ok",
                7200,
                "spec-fp-1",
                '{"subpackages":["openssl-libs","openssl-devel"]}',
            ),
            fact("obs_build", "failed", 1800, "obs-fp-1", "{}"),
            fact(
                "upstream_version",
                "outdated",
                3600,
                "ver-fp-1",
                '{"upstream_id":"openssl/openssl","latest_version":"3.5.2"}',
            ),
            fact(
                "security", "vulnerable", 900, "sec-fp-3.5.1", '{"advisory_ids":["CVE-2026-4242"]}'
            ),
            ObservationWrite.inactive(
                stream_id="creek",
                name="OpenSSL",
                domain="eol",
                state="not_applicable",
                input_fingerprint="eol-disabled",
                next_due_at=99999,
            ),
        ],
        now=1000,
    )
    pkg_id = res.package_ids[("creek", "OpenSSL")]
    assert res.inline_projected_count == 1
    assert res.queued_dirty_count == 0

    def projection() -> sqlite3.Row:
        return writer.execute(
            "SELECT * FROM package_projection WHERE pkg_id=?", (pkg_id,)
        ).fetchone()

    proj = projection()
    assert proj["name"] == "OpenSSL"
    assert proj["name_sort"] == "openssl"
    assert proj["buildsystem"] == "cmake"
    assert proj["source_state"] == "ok"
    assert proj["build_state"] == "failed"
    assert proj["version_state"] == "outdated"
    assert proj["eol_state"] == "not_applicable"
    assert proj["license_state"] == "untracked"
    summary = json.loads(proj["summary_json"])
    assert summary["packaged_version"] == "3.5.1"
    assert summary["upstream_version"] == "3.5.2"
    assert summary["has_bundled_vendor"] is True
    assert summary["targets"] == {"rva20": "failed", "rva23": "succeeded"}
    assert summary["domains"]["security"]["stale_at"] == 1900

    # The old CVE remains searchable during an outage, but never for another input.
    for ts, due, version, state, deadline, cve_hits in (
        (1000, 0, None, "vulnerable", 1900, [pkg_id]),
        (1200, 1300, "3.5.1", "vulnerable", 1900, [pkg_id]),
        (1400, 1600, "3.5.2", "unknown", 2800, []),
    ):
        if version:
            failure = ObservationWrite.failed(
                stream_id="creek",
                name="OpenSSL",
                domain="security",
                input_fingerprint=f"sec-fp-{version}",
                stale_after_sec=900,
                next_due_at=due,
                error="osv_timeout",
            )
            commit_package_batch(writer, observations=[failure], now=ts)
        current = projection()
        assert current["security_state"] == state
        assert current["has_check_error"] == int(version is not None)
        assert current["min_stale_at"] == read_meta_state(writer).next_stale_at == deadline
        for term, expected in (("ssl", [pkg_id]), ("devel", [pkg_id]), ("4242", cve_hits)):
            rows = writer.execute(
                "SELECT rowid FROM package_fts WHERE package_fts MATCH ?", (f'"{term}"',)
            )
            assert [r[0] for r in rows] == expected, (ts, term)


@pytest.mark.parametrize("fanout_limit", [64, 0])
@pytest.mark.parametrize("order", [("a", "b"), ("b", "a")])
def test_breaking_a_cycle_changes_only_the_former_provider_degree(
    writer: sqlite3.Connection,
    fanout_limit: int,
    order: tuple[str, str],
) -> None:
    def member(name: str, provides: str, needs: str) -> PackageSourceWrite:
        return PackageSourceWrite(
            "creek",
            name,
            capabilities=(
                CapabilitySpec(provides, "provides", "rva23"),
                CapabilitySpec(needs, "requires_run", "rva23"),
            ),
        )

    cycle = {"a": member("a", "x", "y"), "b": member("b", "y", "x")}
    commit_package_batch(
        writer, sources=[cycle[n] for n in order], fanout_limit=fanout_limit, now=120
    )
    assert _degrees(writer) == {"a": 1, "b": 1}
    no_deps = replace(cycle["a"], capabilities=(CapabilitySpec("x", "provides", "rva23"),))
    commit_package_batch(writer, sources=[no_deps], fanout_limit=fanout_limit, now=130)
    while drain_dirty_capabilities(writer, now=135):
        pass
    assert _degrees(writer) == {"a": 1, "b": 0}


@pytest.mark.parametrize("provider_first", [True, False])
def test_degree_counts_distinct_other_consumers_on_matching_targets(
    writer: sqlite3.Connection,
    shipped_catalog: ResolvedCatalog,
    provider_first: bool,
) -> None:
    provider = PackageSourceWrite(
        "creek",
        "openssl",
        capabilities=(
            CapabilitySpec("libcrypto.so.3", "provides", "rva23"),
            CapabilitySpec("libcrypto.so.3", "provides", "rva20"),
            CapabilitySpec("libcrypto.so.3", "provides", "x86_64"),
            CapabilitySpec("libssl-riscv", "provides", "rva23"),
            CapabilitySpec("libcrypto.so.3", "requires_run", "rva23"),
        ),
    )
    consumers = (
        PackageSourceWrite(
            "creek",
            "curl",
            capabilities=(
                CapabilitySpec("libcrypto.so.3", "requires_build", "rva23"),
                CapabilitySpec("libcrypto.so.3", "requires_run", "x86_64"),
            ),
        ),
        PackageSourceWrite(
            "creek",
            "rust-rv",
            capabilities=(CapabilitySpec("libssl-riscv", "requires_run", "rva23"),),
        ),
        PackageSourceWrite(
            "creek",
            "x86-tool",
            capabilities=(CapabilitySpec("libssl-riscv", "requires_run", "x86_64"),),
        ),
    )
    groups = ((provider,), consumers) if provider_first else (consumers, (provider,))
    for ts, batch in zip((200, 210), groups, strict=True):
        commit_package_batch(writer, sources=batch, now=ts)
    assert _degrees(writer) == {"openssl": 2, "curl": 0, "rust-rv": 0, "x86-tool": 0}
    remaining = frozenset({"openssl", "x86-tool"})
    inventory = SpecInventory("creek", shipped_catalog, None, "h1", remaining)
    commit_package_batch(writer, publication=inventory, now=230)
    assert _degrees(writer) == {"openssl": 0, "x86-tool": 0}


def test_downstream_probe_deduplicates_across_batches_before_limiting(
    writer: sqlite3.Connection,
) -> None:
    changed = {("creek", f"lib-{i}", "rva23") for i in range(SQL_CHUNK_SIZE)}
    # The first consumer repeats in every batch; only the final edge adds another.
    common = tuple(CapabilitySpec(name, "requires_run", tid) for _, name, tid in changed)
    last = common[-1]
    sources = (
        PackageSourceWrite("creek", "common", capabilities=common),
        PackageSourceWrite(
            "creek", "tail", capabilities=(last, replace(last, relation="requires_build"))
        ),
        PackageSourceWrite("2027", "other-stream", capabilities=(last,)),
        PackageSourceWrite(
            "creek", "other-target", capabilities=(replace(last, target_id="rva20"),)
        ),
        PackageSourceWrite("creek", "provider", capabilities=(replace(last, relation="provides"),)),
    )
    ids = commit_package_batch(writer, sources=sources, now=120).package_ids
    expected = {ids[("creek", "common")], ids[("creek", "tail")]}
    statements: list[str] = []
    writer.set_trace_callback(statements.append)
    try:
        assert probe_downstream_dependents(writer, changed, 2) == expected
    finally:
        writer.set_trace_callback(None)
    assert len(statements) < len(changed)
    assert probe_downstream_dependents(writer, changed, 1) == expected
    assert len(probe_downstream_dependents(writer, changed, 0)) == 1


def test_provider_change_schedules_downstream_requires_inline_and_via_nonstarving_cursor(
    writer: sqlite3.Connection,
) -> None:
    apps = [f"app-{idx:03d}" for idx in range(70)]
    libc = CapabilitySpec("libc.so.6", "requires_run", "rva23")
    libz = CapabilitySpec("libz.so.1", "requires_run", "rva23")
    sources = [
        PackageSourceWrite("creek", "glibc", capabilities=(replace(libc, relation="provides"),)),
        PackageSourceWrite("creek", "zlib", capabilities=(replace(libz, relation="provides"),)),
    ]
    sources.extend(
        PackageSourceWrite("creek", app, capabilities=(libc, libz) if idx < 3 else (libc,))
        for idx, app in enumerate(apps)
    )
    commit_package_batch(writer, sources=sources, now=200)
    assert read_meta_state(writer).dirty_count == 0
    due = partial(query_due_dependency_checks, writer, stream_id="creek", limit=100)
    assert {name for _, name in due(now=205)} == set(apps)
    commit_package_batch(writer, observations=[_satisfied(n, "req-1", 800) for n in apps], now=210)
    assert due(now=250) == []

    # Invalidation schedules a check. It does not manufacture a new result.
    small = commit_package_batch(writer, sources=[replace(sources[1], capabilities=())], now=300)
    assert small.inline_projected_count == 1
    assert small.invalidated_downstream_count == 3
    assert small.queued_dirty_count == 0
    assert due(now=300) == [("creek", n) for n in apps[:3]]
    unchanged = dict(
        writer.execute("SELECT name,updated_at FROM package_projection WHERE name LIKE 'app-%'")
    )
    assert unchanged == dict.fromkeys(apps, 210)
    commit_package_batch(
        writer, observations=[_satisfied(n, "req-2", 800) for n in apps[:3]], now=310
    )

    lost = ObservationWrite.fresh(
        stream_id="creek",
        name="glibc",
        domain="rpm_spec",
        fact_state="failed",
        fact_json="{}",
        input_fingerprint="g-spec-2",
        stale_after_sec=1800,
        next_due_at=2200,
    )
    queued = commit_package_batch(writer, observations=[lost], now=400)
    assert queued.inline_projected_count == 1
    assert queued.queued_dirty_count == read_meta_state(writer).dirty_count == 1
    drain = partial(drain_dirty_capabilities, writer, batch_size=30)
    assert drain(now=410) == 30
    assert read_meta_state(writer).dirty_count == 1

    # A second change must reach the unvisited tail before replaying the first slice.
    recovered = replace(
        lost, fact_state="ok", input_fingerprint="g-spec-3", stale_after_sec=3600, next_due_at=4000
    )
    commit_package_batch(writer, observations=[recovered], now=415)
    assert [drain(now=t) for t in (420, 425)] == [30, 10]
    assert {name for _, name in due(now=425)} == set(apps)
    assert read_meta_state(writer).dirty_count == 1
    assert [drain(now=t) for t in (430, 435, 440)] == [30, 30, 10]
    state = read_meta_state(writer)
    assert state.dirty_count == 0
    assert drain(now=450) == 0
    assert read_meta_state(writer) == state


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        ("[1,2,3]", "JSON object"),
        ('{"v": 1e999}', "finite float range"),
        ('{"v": -1e999}', "finite float range"),
    ],
)
def test_observation_payload_requires_finite_json_object(payload: str, reason: str) -> None:
    with pytest.raises(StorageError, match=reason):
        ObservationWrite.fresh(
            stream_id="creek",
            name="openssl",
            domain="security",
            fact_state="clean",
            fact_json=payload,
            input_fingerprint="fp",
            stale_after_sec=60,
            next_due_at=120,
        )


def test_upstream_payload_rejects_nan() -> None:
    with pytest.raises(StorageError, match="NaN"):
        UpstreamEvidenceWrite.fresh(
            domain="upstream_version",
            subject_key="k",
            input_fingerprint="fp",
            evidence_json='{"score": NaN}',
            stale_after_sec=60,
            next_due_at=120,
        )


def test_failed_batch_leaves_zero_persistent_side_effects(writer: sqlite3.Connection) -> None:
    # A rejected observation must also undo writes already accepted for other subjects.
    def snapshot() -> dict[str, list[sqlite3.Row]]:
        return {
            table: writer.execute(f"SELECT * FROM {table}").fetchall()
            for table in (
                "meta_state",
                "packages",
                "package_capabilities",
                "package_builds",
                "upstream_evidence",
                "observations",
                "package_projection",
                "package_fts",
                "dirty_capabilities",
            )
        }

    initial = snapshot()
    assert read_meta_state(writer).revision == 1
    assert commit_package_batch(writer, now=115).inline_projected_count == 0
    assert snapshot() == initial
    source = PackageSourceWrite(
        "creek", "valid-pkg", capabilities=(CapabilitySpec("x", "provides", "rva23"),)
    )
    evidence = UpstreamEvidenceWrite.fresh(
        domain="upstream_version",
        subject_key="upstream",
        input_fingerprint="fp",
        evidence_json="{}",
        stale_after_sec=60,
        next_due_at=200,
    )
    invalid = ObservationWrite.fresh(
        stream_id="creek",
        name="missing-pkg",
        domain="security",
        fact_state="clean",
        fact_json="{}",
        input_fingerprint="fp",
        stale_after_sec=60,
        next_due_at=200,
    )
    with pytest.raises(StorageError, match="unknown package"):
        commit_package_batch(
            writer,
            sources=[source],
            upstream_evidence=[evidence],
            builds=[PackageBuildWrite("creek", "valid-pkg", {"rva23": "succeeded"})],
            observations=[invalid],
            now=120,
        )
    assert not writer.in_transaction
    assert snapshot() == initial


_HUB = PackageSourceWrite(
    "creek", "hub", spec_commit="v1", capabilities=(CapabilitySpec("x", "provides", "rva23"),)
)


def _consumer(name: str) -> PackageSourceWrite:
    return PackageSourceWrite(
        "creek",
        name,
        spec_commit="v1",
        capabilities=(CapabilitySpec("x", "requires_run", "rva23"),),
    )


@pytest.mark.parametrize("fanout_limit", [64, 0], ids=["inline", "queued"])
def test_mixed_batch_consumer_self_edits_and_unchanged_capability_resubmit(
    writer: sqlite3.Connection,
    fanout_limit: int,
) -> None:
    publish = partial(commit_package_batch, writer, fanout_limit=fanout_limit)
    publish(sources=[_HUB, _consumer("b"), _consumer("c")], now=140)
    assert read_meta_state(writer).dirty_count == 0
    unrelated = ObservationWrite.fresh(
        stream_id="creek",
        name="b",
        domain="security",
        fact_state="clean",
        fact_json="{}",
        input_fingerprint="sec-b",
        stale_after_sec=1800,
        next_due_at=999,
    )

    # A different SPEC commit invalidates dependents even with the same named provides.
    for ts, commit, caps, degree, other in (
        (160, "v2", _HUB.capabilities, 2, ()),
        (200, "v3", (), 0, (unrelated,)),
        (205, "v4", _HUB.capabilities, 2, ()),
        (210, "v5", (CapabilitySpec("unused-y", "provides", "rva23"),), 0, ()),
    ):
        publish(observations=[_satisfied(n, f"req-{n}-{ts}") for n in ("b", "c")], now=ts - 1)
        assert _requires_due(writer) == {"b": 999, "c": 999}
        publish(
            sources=[replace(_HUB, spec_commit=commit, capabilities=caps)],
            observations=other,
            now=ts,
        )
        assert _degrees(writer)["hub"] == degree
        if fanout_limit == 0:
            drain_dirty_capabilities(writer, now=ts)
        assert _requires_due(writer) == {"b": ts, "c": ts}

    # A consumer changing or removing its last edge is due itself, never its sibling.
    for ts, edges in ((220, (CapabilitySpec("missing", "requires_run", "rva23"),)), (240, ())):
        publish(observations=[_satisfied(n, f"req-{n}-{ts}") for n in ("b", "c")], now=ts - 5)
        publish(
            sources=[
                PackageSourceWrite("creek", "b", spec_commit=f"self-{ts}", capabilities=edges)
            ],
            now=ts,
        )
        assert _requires_due(writer) == {"b": ts, "c": 999}


def exercise_fanout(
    writer: sqlite3.Connection, consumer_count: int, *, multi_relation: bool, batch_size: int,
) -> tuple[int, int, int]:
    names = [f"p{idx:03d}" for idx in range(consumer_count)]
    edges = tuple(CapabilitySpec("x", "requires_run", "rva23", op) for op in (">= 1.0", "< 3.0"))
    build = (CapabilitySpec("x", "requires_build", "rva23"),)
    consumers = [
        PackageSourceWrite(
            "creek", name, capabilities=edges + build if multi_relation and idx == 0 else edges
        )
        for idx, name in enumerate(names)
    ]
    commit_package_batch(writer, sources=[_HUB, *consumers], now=111)
    assert _degrees(writer)["hub"] == consumer_count
    commit_package_batch(writer, observations=[_satisfied(n, "fp-1", 500) for n in names], now=115)
    result = commit_package_batch(writer, sources=[replace(_HUB, capabilities=())], now=120)
    drain = partial(drain_dirty_capabilities, writer, batch_size=batch_size, now=121)
    visits = sum(iter(drain, 0))
    assert read_meta_state(writer).dirty_count == 0
    due = query_due_dependency_checks(writer, stream_id="creek", now=122, limit=consumer_count + 1)
    assert {name for _, name in due} == set(names)
    return result.invalidated_downstream_count, result.queued_dirty_count, visits


@pytest.mark.parametrize("multi_relation", [False, True])
@pytest.mark.parametrize(("count", "expected"), [(64, (64, 0, 0)), (65, (0, 1, 65))])
def test_multi_constraint_consumers_never_truncate_distinct_package_fanout(
    writer: sqlite3.Connection, multi_relation: bool, count: int, expected: tuple[int, int, int],
) -> None:
    assert exercise_fanout(writer, count, multi_relation=multi_relation, batch_size=20) == expected


@pytest.fixture
def supernode(writer: sqlite3.Connection) -> list[str]:
    names = [f"app-{i:02d}" for i in range(65)]
    commit_package_batch(writer, sources=[_HUB, *map(_consumer, names)], now=112)
    return names


def test_obs_build_changes_never_invalidate_static_dependencies(
    writer: sqlite3.Connection,
    supernode: list[str],
) -> None:
    build = PackageBuildWrite("creek", "hub", {"rva23": "succeeded", "rva20": "succeeded"})
    fresh = ObservationWrite.fresh(
        stream_id="creek",
        name="hub",
        domain="obs_build",
        fact_state="succeeded",
        fact_json="{}",
        input_fingerprint="obs-1",
        stale_after_sec=600,
        next_due_at=700,
    )
    heartbeat = ObservationWrite.revalidated(
        stream_id="creek",
        name="hub",
        domain="obs_build",
        input_fingerprint="obs-1",
        stale_after_sec=600,
        next_due_at=850,
    )
    commit_package_batch(writer, builds=[build], observations=[fresh], now=113)
    commit_package_batch(
        writer, observations=[_satisfied(n, "req-1", 600) for n in supernode], now=114
    )
    assert read_meta_state(writer).dirty_count == 0
    assert query_due_dependency_checks(writer, stream_id="creek", now=115, limit=100) == []

    # Even removal of the referenced target changes only the OBS summary.
    rv23 = PackageBuildWrite("creek", "hub", {"rva23": "succeeded"}, replace_all_targets=True)
    rv20 = replace(rv23, target_builds={"rva20": "succeeded"})
    for ts, builds, obs, projected, stale in (
        (120, build, (), 0, 713),
        (150, build, (heartbeat,), 1, 750),
        (158, rv23, (), 1, 750),
        (160, rv20, (), 1, 750),
    ):
        result = commit_package_batch(writer, builds=[builds], observations=obs, now=ts)
        assert result.inline_projected_count == projected
        assert result.invalidated_downstream_count == result.queued_dirty_count == 0
        assert drain_dirty_capabilities(writer, batch_size=100, now=ts + 1) == 0
        assert query_due_dependency_checks(writer, stream_id="creek", now=ts + 2, limit=100) == []
        deadline, summary = writer.execute(
            "SELECT min_stale_at, summary_json FROM package_projection WHERE name='hub'"
        ).fetchone()
        assert deadline == stale
        assert json.loads(summary)["targets"] == builds.target_builds


def test_live_in_flight_batch_accepts_matching_commits(
    writer: sqlite3.Connection,
    supernode: list[str],
) -> None:
    result = commit_package_batch(
        writer,
        observations=[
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
            for name in supernode
        ],
        now=170,
    )
    assert result.dropped_stale_count == 0
    assert result.inline_projected_count == len(supernode)


def test_backoff_starts_over_for_new_security_inputs(writer: sqlite3.Connection) -> None:
    commit_package_batch(writer, sources=[_HUB], now=120)
    for ts, fp, expected in ((180, "a", 1), (181, "a", 2), (182, "b", 1)):
        fail = ObservationWrite.failed(
            stream_id="creek",
            name="hub",
            domain="security",
            input_fingerprint=fp,
            stale_after_sec=60,
            next_due_at=ts + 60,
            error="timeout",
        )
        commit_package_batch(writer, observations=[fail], now=ts)
        assert (
            writer.execute(
                "SELECT failure_count FROM observations JOIN packages USING (pkg_id) "
                "WHERE name='hub' AND domain='security'"
            ).fetchone()[0]
            == expected
        )


def test_new_edges_reactivate_only_inapplicable_not_policy_disabled_checks(
    writer: sqlite3.Connection,
) -> None:
    empty = PackageSourceWrite("creek", "zero-edge-pkg")
    disabled = _consumer("disabled-pkg")
    commit_package_batch(
        writer,
        sources=[_HUB, empty, disabled],
        observations=[
            ObservationWrite.inactive(
                stream_id="creek",
                name=empty.name,
                domain="requires",
                state="not_applicable",
                input_fingerprint="zero-edges",
                next_due_at=999,
            ),
            ObservationWrite.inactive(
                stream_id="creek",
                name=disabled.name,
                domain="requires",
                state="untracked",
                input_fingerprint="policy-off",
                next_due_at=0,
            ),
        ],
        now=190,
    )
    assert query_due_dependency_checks(writer, stream_id="creek", now=196, limit=100) == []
    active = replace(empty, capabilities=disabled.capabilities)
    result = commit_package_batch(writer, sources=[active, disabled], now=200)
    assert result.invalidated_downstream_count == 0
    assert query_due_dependency_checks(writer, stream_id="creek", now=205, limit=100) == [
        ("creek", empty.name)
    ]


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
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    def fact(domain: str, state: str, **fields: str | dict[str, str]) -> ObservationWrite:
        return ObservationWrite.fresh(
            stream_id="creek",
            name="demo",
            domain=domain,
            fact_state=state,
            fact_json=json.dumps({"spec_commit": "c1", **fields}),
            input_fingerprint=str(fields),
            stale_after_sec=600,
            next_due_at=500,
        )

    with closing(open_writer(tmp_path / "identity.db")) as db:
        sync_catalog_streams(db, shipped_catalog)
        commit_package_batch(
            db,
            sources=[PackageSourceWrite("creek", "demo", spec_commit="c1")],
            observations=[
                fact(
                    "upstream_requirements",
                    "blocked",
                    ecosystem="PyPI",
                    upstream_name="first",
                    upgrade={"version": "2.0"},
                )
            ],
        )
        # A version poll may finish before the dependency check for the new project.
        cases = (("first", "blocked"), ("second", "unknown"), ("first", "blocked"))
        for project, expected in cases:
            commit_package_batch(
                db,
                observations=[
                    fact(
                        "upstream_version",
                        "outdated",
                        latest_version="2.0",
                        upstream_id=f"PyPI:{project}",
                    )
                ],
            )
            state, raw = db.execute(
                "SELECT upstream_requirements_state, summary_json FROM package_projection"
            ).fetchone()
            assert state == expected
            assert json.loads(raw)["domains"]["upstream_requirements"]["fact_state"] == state


def test_drain_bounds_empty_pages_and_counts_each_cursor_visit(writer: sqlite3.Connection) -> None:
    caps = tuple(CapabilitySpec(x, "requires_run", "rva23") for x in ("x", "y"))
    commit_package_batch(
        writer,
        sources=[PackageSourceWrite("creek", n, capabilities=caps) for n in ("a", "b")],
        now=120,
    )
    commit_package_batch(writer, observations=[_satisfied(n, "req") for n in ("a", "b")], now=121)
    edges = {("creek", f"absent{i}", "rva23") for i in range(500)}
    edges.update(("creek", x, "rva23") for x in ("x", "y"))
    enqueue_dirty_capabilities(writer, edges, 130)
    before = read_meta_state(writer)
    drain = partial(drain_dirty_capabilities, writer, batch_size=3, now=135)
    # Empty pages must yield the lock but must not falsely signal end of work.
    assert drain() == 3
    assert read_meta_state(writer).revision == before.revision + 2
    assert read_meta_state(writer).dirty_count == 1
    assert _requires_due(writer) == {"a": 135, "b": 135}
    assert drain() == 1
    assert drain() == read_meta_state(writer).dirty_count == 0


def test_wide_inventory_supersedes_only_its_own_cursors(
    writer: sqlite3.Connection, shipped_catalog: ResolvedCatalog
) -> None:
    def inventory(start: str | None, end: str) -> SpecInventory:
        return SpecInventory("creek", shipped_catalog, start, end, frozenset({"active", "off"}))

    def sources(tag: str) -> list[PackageSourceWrite]:
        caps = tuple(CapabilitySpec(str(i), "provides", "rva23") for i in range(510))
        return [PackageSourceWrite("creek", n, spec_commit=tag, capabilities=caps)
                for n in ("active", "off")]

    commit_package_batch(writer, sources=sources("v1"), publication=inventory(None, "v1"), now=110)
    inactive = ObservationWrite.inactive(
        stream_id="creek", name="off", domain="requires", state="untracked",
        input_fingerprint="disabled", next_due_at=900,
    )
    commit_package_batch(
        writer, sources=[PackageSourceWrite("2027", "old")],
        observations=[
            _satisfied("active", "fp"), inactive,
            replace(_satisfied("old", "fp"), stream_id="2027"),
        ],
        now=120,
    )
    enqueue_dirty_capabilities(writer, {(s, "cap", "rva23") for s in ("creek", "2027")}, 125)
    result = commit_package_batch(
        writer, sources=sources("v2"), publication=inventory("v1", "v2"), now=130
    )
    assert result.invalidated_downstream_count == 1
    assert result.queued_dirty_count == 0
    assert read_meta_state(writer).dirty_count == 1
    assert writer.execute("SELECT stream_id FROM dirty_capabilities").fetchone()[0] == "2027"
    assert _requires_due(writer) == {"active": 130, "off": 900, "old": 999}
