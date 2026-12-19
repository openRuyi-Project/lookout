# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for SPEC source vs OBS build ownership isolation and target updates."""

import json
import sqlite3
from dataclasses import dataclass, replace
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
    read_meta_state,
    sync_catalog_streams,
)

_CONSUMERS = (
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
)


@dataclass(frozen=True, slots=True)
class _DualTargetGraph:
    writer: sqlite3.Connection

    def reset_due(self, ts: int, ttl: int = 600) -> None:
        commit_package_batch(
            self.writer,
            observations=[
                ObservationWrite.fresh(
                    stream_id=p.stream_id,
                    name=p.name,
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint=f"fp-{p.name}",
                    stale_after_sec=ttl,
                    next_due_at=900,
                )
                for p in _CONSUMERS
            ],
            now=ts,
        )

    def due_map(self) -> dict[str, int]:
        return dict(
            self.writer.execute(
                "SELECT name,next_due_at FROM observations JOIN packages USING (pkg_id) "
                "WHERE domain='requires'"
            )
        )


@pytest.fixture
def dual_target_graph(writer: sqlite3.Connection) -> _DualTargetGraph:
    hub = PackageSourceWrite(
        "creek",
        "hub",
        spec_commit="A",
        capabilities=(
            CapabilitySpec("lib", "provides", "rva23"),
            CapabilitySpec("lib", "provides", "x86_64"),
            *(CapabilitySpec(f"build-dep-{idx}", "requires_build", "rva23") for idx in range(20)),
        ),
    )
    commit_package_batch(writer, sources=[hub, *_CONSUMERS], now=112)
    graph = _DualTargetGraph(writer)
    graph.reset_due(115)
    return graph


def test_obs_build_writes_preserve_spec_metadata_capabilities_and_sibling_targets(
    writer: sqlite3.Connection,
) -> None:
    source = PackageSourceWrite(
        "creek",
        "openssl",
        has_bundled_vendor=True,
        buildsystem="cmake",
        spec_commit="abc1234",
        packaged_version="3.5.1",
        packaged_release="2.ruyi",
        capabilities=(CapabilitySpec("libcrypto.so.3", "provides", "rva23"),),
    )
    seeded = commit_package_batch(writer, sources=[source], now=200)
    pkg_id = seeded.package_ids[("creek", "openssl")]
    matrix = {"rva20": "succeeded", "rva23": "succeeded", "x86_64": "succeeded"}
    rv_only = {"rva20": "succeeded", "rva23": "succeeded"}
    for ts, update, complete, expected in (
        (210, matrix, False, matrix),
        (220, {"rva23": "failed"}, False, {**matrix, "rva23": "failed"}),
        (230, rv_only, True, rv_only),
    ):
        build = PackageBuildWrite("creek", "openssl", update, replace_all_targets=complete)
        commit_package_batch(writer, builds=[build], now=ts)
        row = writer.execute(
            "SELECT has_bundled_vendor,buildsystem,spec_commit,packaged_version,packaged_release "
            "FROM packages WHERE pkg_id=?",
            (pkg_id,),
        ).fetchone()
        assert tuple(row) == (1, "cmake", "abc1234", "3.5.1", "2.ruyi")
        caps = writer.execute(
            "SELECT target_id,capability_name,relation FROM package_capabilities WHERE pkg_id=?",
            (pkg_id,),
        )
        assert [tuple(r) for r in caps] == [("rva23", "libcrypto.so.3", "provides")]
        system, raw = writer.execute(
            "SELECT buildsystem,summary_json FROM package_projection WHERE pkg_id=?", (pkg_id,)
        ).fetchone()
        assert system == "cmake"
        summary = json.loads(raw)
        assert summary["packaged_version"] == "3.5.1"
        assert summary["has_bundled_vendor"] is True
        assert summary["targets"] == expected
        assert dict(writer.execute("SELECT target_id,build_state FROM package_builds")) == expected


def test_unknown_package_drops_only_in_flight_builds(writer: sqlite3.Connection) -> None:
    before = read_meta_state(writer)
    unknown = PackageBuildWrite("creek", "deleted-pkg", {"rva23": "failed"})
    dropped = commit_package_batch(writer, builds=[replace(unknown, in_flight=True)], now=240)
    assert dropped.dropped_stale_count == 1
    assert read_meta_state(writer) == before
    with pytest.raises(StorageError, match="unknown package"):
        commit_package_batch(writer, builds=[unknown], now=245)
    assert read_meta_state(writer) == before
    assert not writer.execute("SELECT 1 FROM package_builds").fetchall()


@pytest.mark.parametrize(
    ("build_anchor", "fact_anchor"),
    [
        pytest.param(None, "v1", id="late-observation"),
        pytest.param("v1", None, id="late-build"),
        pytest.param("v1", "v1", id="late-pair"),
        pytest.param("v1", "v2", id="conflicting-anchors"),
    ],
)
def test_obs_build_and_observation_share_one_publication_gate(
    writer: sqlite3.Connection,
    build_anchor: str | None,
    fact_anchor: str | None,
) -> None:
    source = PackageSourceWrite("creek", "pkg", spec_commit="v2")
    build = PackageBuildWrite("creek", "pkg", {"rva20": "succeeded"}, expected_spec_commit="v2")
    fact = ObservationWrite.fresh(
        stream_id="creek",
        name="pkg",
        domain="obs_build",
        fact_state="succeeded",
        fact_json="{}",
        input_fingerprint="obs-v2",
        stale_after_sec=1800,
        next_due_at=2000,
        expected_spec_commit="v2",
    )
    commit_package_batch(writer, sources=[source], builds=[build], observations=[fact], now=200)

    def snapshot() -> tuple[list[sqlite3.Row], ...]:
        return tuple(
            writer.execute(f"SELECT * FROM {table}").fetchall()
            for table in ("meta_state", "package_builds", "observations", "package_projection")
        )

    before = snapshot()
    _, builds, observations, projected = before
    assert builds[0]["build_state"] == observations[0]["fact_state"] == "succeeded"
    assert projected[0]["build_state"] == "succeeded"
    late_build = replace(
        build,
        target_builds={"rva20": "failed"},
        expected_spec_commit=build_anchor,
        in_flight=build_anchor is None,
    )
    late_fact = replace(
        fact,
        fact_state="failed",
        input_fingerprint=f"obs-{fact_anchor or 'v1'}",
        next_due_at=2100,
        expected_spec_commit=fact_anchor,
        in_flight=fact_anchor is None,
    )
    if build_anchor and fact_anchor and build_anchor != fact_anchor:
        with pytest.raises(StorageError, match="conflicting OBS expected_spec_commit"):
            commit_package_batch(writer, builds=[late_build], observations=[late_fact], now=210)
    else:
        result = commit_package_batch(
            writer, builds=[late_build], observations=[late_fact], now=210
        )
        assert result.dropped_stale_count == 1
        assert result.inline_projected_count == 0
    assert snapshot() == before


def _source_graph(writer: sqlite3.Connection) -> list[tuple[str | None, ...]]:
    rows = writer.execute(
        "SELECT name,spec_commit,target_id,capability_name,relation,version_constraint "
        "FROM packages LEFT JOIN package_capabilities USING (pkg_id) "
        "WHERE packages.stream_id='creek' ORDER BY 1,3,4,5,6"
    )
    return [tuple(r) for r in rows]


def test_partial_target_updates_preserve_failed_siblings_and_clear_zero_dep_targets(
    writer: sqlite3.Connection,
) -> None:
    seed = PackageSourceWrite(
        "creek",
        "sample",
        spec_commit="c1",
        capabilities=(
            CapabilitySpec("old", "requires_build", "rva23"),
            CapabilitySpec("old", "requires_build", "rva20"),
            CapabilitySpec("xdep", "requires_build", "x86_64"),
            CapabilitySpec("legacy", "requires_build", "rv32"),
        ),
    )
    commit_package_batch(writer, sources=[seed], now=200)
    writer.execute(
        "CREATE TEMP TRIGGER preserve_sibling BEFORE DELETE ON package_capabilities "
        "WHEN old.target_id = 'x86_64' BEGIN SELECT RAISE(ABORT, 'sibling rewritten'); END"
    )
    # An empty success clears rva23. Failure preserves x86_64. Retirement prunes rv32.
    partial = replace(
        seed,
        capabilities=(CapabilitySpec("new", "requires_build", "rva20"),),
        evaluated_targets={"rva23", "rva20"},
        active_targets={"rva23", "rva20", "x86_64"},
    )
    no_success = replace(partial, capabilities=(), evaluated_targets=set())
    for ts, change in ((210, partial), (215, no_success)):
        commit_package_batch(writer, sources=[change], now=ts)
        assert _source_graph(writer) == [
            ("sample", "c1", "rva20", "new", "requires_build", None),
            ("sample", "c1", "x86_64", "xdep", "requires_build", None),
        ]


_X86_EDGE = (CapabilitySpec("dep", "requires_build", "x86_64"),)


@pytest.mark.parametrize(
    ("caps", "evaluated", "active", "error"),
    [
        (None, {"rva23"}, None, "require capabilities"),
        ((), None, set[str](), "cannot be empty"),
        ((), {"x86_64"}, {"rva23"}, "subset of active_targets"),
        (_X86_EDGE, {"rva23"}, None, "outside evaluated_targets"),
        (_X86_EDGE, None, {"rva23"}, "outside active_targets"),
    ],
)
def test_bad_capability_scope_rejected_at_construction(
    caps: tuple[CapabilitySpec, ...] | None,
    evaluated: set[str] | None,
    active: set[str] | None,
    error: str,
) -> None:
    with pytest.raises(StorageError, match=error):
        PackageSourceWrite(
            "creek", "bad", capabilities=caps, evaluated_targets=evaluated, active_targets=active
        )


def test_staged_source_updates_converge(writer: sqlite3.Connection) -> None:
    paths = ("direct", "staged", "retried")
    seed_caps = (
        CapabilitySpec("xdep", "requires_build", "x86_64"),
        CapabilitySpec("rdep", "requires_build", "rva23"),
    )
    commit_package_batch(
        writer,
        sources=[
            PackageSourceWrite("creek", name, spec_commit="A", capabilities=seed_caps)
            for name in paths
        ],
        now=200,
    )
    direct = PackageSourceWrite(
        "creek",
        "direct",
        spec_commit="B",
        evaluated_targets={"rva23"},
        capabilities=(CapabilitySpec("rnew", "requires_build", "rva23"),),
    )
    staged = PackageSourceWrite("creek", "staged", spec_commit="B")
    retried = replace(direct, name="retried", capabilities=(), evaluated_targets=set())
    commit_package_batch(writer, sources=[direct, staged, retried], now=210)
    # The new commit must never inherit pre-change evidence, not even between batches.
    success = ("B", "rva23", "rnew", "requires_build", None)
    assert _source_graph(writer) == [
        ("direct", *success),
        ("retried", "B", None, None, None, None),
        ("staged", "B", None, None, None, None),
    ]
    commit_package_batch(
        writer, sources=[replace(direct, name=name) for name in paths[1:]], now=220
    )
    assert _source_graph(writer) == [(name, *success) for name in sorted(paths)]


def test_mixed_version_constraints_coexist(writer: sqlite3.Connection) -> None:
    before = read_meta_state(writer).revision
    mixed = PackageSourceWrite(
        "creek",
        "mixed",
        spec_commit="A",
        capabilities=(
            CapabilitySpec("lib", "requires_run", "rva23"),
            CapabilitySpec("lib", "requires_run", "rva23", ">= 2"),
        ),
    )
    commit_package_batch(
        writer, sources=[PackageSourceWrite("creek", "neighbor", spec_commit="A"), mixed], now=200
    )
    assert read_meta_state(writer).revision == before + 1
    assert _source_graph(writer) == [
        ("mixed", "A", "rva23", "lib", "requires_run", None),
        ("mixed", "A", "rva23", "lib", "requires_run", ">= 2"),
        ("neighbor", "A", None, None, None, None),
    ]


@pytest.mark.parametrize("sync_before_prune", [False, True])
def test_retired_target_only_invalidates_affected_consumers_independently_of_sync_order(
    writer: sqlite3.Connection,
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

    full_targets = tuple(creek.targets)
    hub = PackageSourceWrite(
        "creek",
        "hub",
        spec_commit="A",
        capabilities=tuple(CapabilitySpec("lib", "provides", tid) for tid in full_targets),
    )
    commit_package_batch(writer, sources=[hub, *_CONSUMERS], now=200)
    graph = _DualTargetGraph(writer)
    graph.reset_due(205, ttl=60)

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

    assert graph.due_map() == {"consumer-rv": 900, "consumer-x86": 220}

    # Re-enabling the consumer cannot restore the provider's retired evidence.
    _, x86 = _CONSUMERS
    commit_package_batch(writer, sources=[replace(update, name=x86.name)], now=230)
    sync_catalog_streams(writer, shipped_catalog, now=240)
    restored = replace(x86, evaluated_targets={"x86_64"}, active_targets=set(full_targets))
    commit_package_batch(writer, sources=[restored], now=250)
    assert (
        writer.execute(
            "SELECT reverse_dep_count FROM package_projection WHERE name = 'hub'"
        ).fetchone()[0]
        == 1
    )
    assert {target for name, _, target, *_ in _source_graph(writer) if name == "hub"} == rv_active


def test_obs_updates_keep_all_static_consumers_asleep(
    dual_target_graph: _DualTargetGraph,
) -> None:
    writer = dual_target_graph.writer
    before = dual_target_graph.due_map()
    for ts, state in enumerate(("succeeded", "failed", "succeeded"), start=200):
        build = PackageBuildWrite("creek", "hub", {"rva23": state}, replace_all_targets=True)
        obs = ObservationWrite.fresh(
            stream_id="creek",
            name="hub",
            domain="obs_build",
            fact_state=state,
            fact_json="{}",
            input_fingerprint="fp",
            stale_after_sec=600,
            next_due_at=900,
        )
        for builds, observations in (((build,), (obs,)), ((), (obs,)), ((build,), ())):
            result = commit_package_batch(
                writer, builds=builds, observations=observations, now=ts, fanout_limit=0
            )
            assert result.invalidated_downstream_count == result.queued_dirty_count == 0
            assert dual_target_graph.due_map() == before
        assert (
            writer.execute(
                "SELECT build_state FROM package_projection WHERE name='hub'"
            ).fetchone()[0]
            == state
        )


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

    for ts, write in ((130, fail), (140, reval), (150, fail), (160, good)):
        dual_target_graph.reset_due(ts - 5)
        result = commit_package_batch(writer, observations=(write,), now=ts)
        expected = ts if domain == "rpm_spec" else 900
        assert result.invalidated_downstream_count == (2 if domain == "rpm_spec" else 0)
        assert dual_target_graph.due_map() == {"consumer-rv": expected, "consumer-x86": expected}


def test_repointing_one_repository_expires_its_build_not_spec_consumers(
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
    assert dual_target_graph.due_map() == {"consumer-rv": 900, "consumer-x86": 900}
    assert read_meta_state(writer).dirty_count == 0
