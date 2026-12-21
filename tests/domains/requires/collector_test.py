# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Integration and fanout tests for local direct RPM dependency evaluation."""

from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from lookout.config import PackagePolicy, PackageRules, ResolvedCatalog, StreamConfig
from lookout.config.catalog import assemble_resolved_catalog
from lookout.config.streams import BuildTarget
from lookout.domains.requires import collector
from lookout.domains.requires.collector import (
    RequiresScheduleConfig,
    collect_stream_requires,
)
from lookout.domains.requires.models import REQUIRES_DOMAIN_ID, decode_requires_fact
from lookout.domains.rpm_spec.models import (
    SPEC_DOMAIN_ID,
    SpecFact,
    TargetSpecSummary,
    encode_spec_fact,
)
from lookout.kernel import (
    EMPTY_FILTERS,
    CapabilitySpec,
    FilterQuery,
    ObservationWrite,
    PackageSourceWrite,
    ProjectionCommitResult,
    commit_package_batch,
    open_writer,
    query_packages,
    read_meta_state,
    sync_catalog_streams,
)
from lookout.kernel.inventory import CapabilityRelation


def _make_catalog(*, disabled_requires: frozenset[str] = frozenset()) -> ResolvedCatalog:
    stream = StreamConfig(
        stream_id="creek",
        display_name="openRuyi Creek",
        git_repo_url="https://git.example.org/openruyi/specs.git",
        git_branch="creek",
        obs_api_url="https://obs.example.org",
        obs_project="openRuyi:Creek",
        obs_web_url="https://build.example.org",
        targets={
            "rva23": BuildTarget("rva23", "RVA23", "rva23_repo", "riscv64"),
            "rva20": BuildTarget("rva20", "RVA20", "rva20_repo", "riscv64"),
            "x86_64": BuildTarget("x86_64", "x86_64", "standard", "x86_64"),
        },
    )
    packages = {
        name: PackageRules(
            PackagePolicy(
                package_name=name,
                comparison_track=None,
                disabled_monitors=frozenset({"requires"}),
            )
        )
        for name in disabled_requires
    }
    return assemble_resolved_catalog(
        streams={"creek": stream},
        packages=packages,
        tracks={},
        track_options={},
    )


def _spec_fact(
    name: str,
    commit: str,
    statuses: Mapping[str, tuple[str, str | None]],
    version: str = "1.0",
) -> SpecFact:
    targets = {
        tid: TargetSpecSummary(
            target_id=tid,
            architecture="x86_64" if tid == "x86_64" else "riscv64",
            status=st,  # type: ignore[arg-type]
            version=version if st == "ok" else None,
            release="1" if st == "ok" else None,
            error=err,
        )
        for tid, (st, err) in statuses.items()
    }
    return SpecFact(
        spec_path=f"SPECS/{name}/{name}.spec",
        spec_sha256="a" * 64,
        spec_commit=commit,
        name=name,
        version=version,
        release="1",
        summary=name,
        license="MIT",
        url=None,
        description=None,
        buildsystem=None,
        go_module=None,
        sources=(),
        subpackages=(),
        patch_cves=(),
        changelog_cves=(),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets=targets,
    )


def test_provider_downgrade_and_recovery_update_target_isolated_projections(tmp_path: Path) -> None:
    db_path = tmp_path / "requires.sqlite3"
    catalog = _make_catalog()

    def provider(commit: str, rva20: int) -> PackageSourceWrite:
        # The two targets share a CPU, not a capability set.
        return PackageSourceWrite(
            "creek",
            "liba",
            spec_commit=commit,
            packaged_version=f"{rva20}.0",
            capabilities=(
                CapabilitySpec("cap", "provides", "rva23", "= 2"),
                CapabilitySpec("cap", "provides", "rva20", f"= {rva20}"),
            ),
        )

    def evidence(source: PackageSourceWrite) -> ObservationWrite:
        assert source.spec_commit and source.packaged_version
        targets = {"rva23": ("ok", None), "rva20": ("ok", None), "x86_64": ("not_applicable", None)}
        fact = _spec_fact(source.name, source.spec_commit, targets, source.packaged_version)
        return ObservationWrite.fresh(
            stream_id="creek",
            name=source.name,
            domain=SPEC_DOMAIN_ID,
            fact_state="ok",
            fact_json=encode_spec_fact(fact),
            input_fingerprint=f"spec-{source.name}-{source.spec_commit}",
            stale_after_sec=3600,
            next_due_at=900,
        )

    app = PackageSourceWrite(
        "creek",
        "app",
        spec_commit="a1",
        packaged_version="1.0",
        capabilities=tuple(
            CapabilitySpec("cap", "requires_run", t, ">= 2") for t in ("rva23", "rva20")
        ),
    )
    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)
        initial = (provider("c1", 2), app)
        commit_package_batch(
            writer, sources=initial, observations=tuple(map(evidence, initial)), now=100
        )
        first = collect_stream_requires(writer, catalog, "creek", now=110)
        assert first.satisfied_packages == first.inactive_packages == 1
        assert first.updated_packages == 2
        steady = collect_stream_requires(writer, catalog, "creek", now=115)
        assert steady.skipped_fresh_packages == 2
        assert steady.commit_result is None

    for ts, change, expected in (
        (200, provider("c2", 1), "conflict"),
        (300, provider("c3", 2), "satisfied"),
    ):
        with closing(open_writer(db_path, now=ts)) as writer:
            result = commit_package_batch(
                writer, sources=(change,), observations=(evidence(change),), now=ts
            )
            assert result.invalidated_downstream_count == 1
            report = collect_stream_requires(writer, catalog, "creek", now=ts + 5)
            assert report.unmet_packages == int(expected == "conflict")
            assert report.satisfied_packages == int(expected == "satisfied")
            page = query_packages(
                writer,
                stream_id="creek",
                filters=FilterQuery.from_select_params((f"requires={expected}",)),
                now=ts + 5,
            )
            assert [row.name for row in page.items] == ["app"]
            raw = writer.execute(
                "SELECT f.fact_json FROM observation_facts AS f JOIN packages AS p USING(pkg_id)"
                " WHERE p.stream_id='creek' AND p.name='app' AND f.domain=?",
                (REQUIRES_DOMAIN_ID,),
            ).fetchone()[0]
            fact = decode_requires_fact(raw, expected_name="app")
            assert fact.fact_state == fact.targets["rva20"].status == expected
            assert fact.targets["rva23"].status == "satisfied"
            if expected == "conflict":
                assert fact.targets["rva20"].unmet[0].candidate_providers == ("liba (= 1)",)
            else:
                assert not fact.targets["rva20"].unmet


def test_policy_toggle_zero_edge_reactivation_and_failed_spec_boundaries(tmp_path: Path) -> None:
    db_path = tmp_path / "states.sqlite3"
    disabled_cat = _make_catalog(disabled_requires=frozenset({"muted-pkg"}))
    enabled_cat = _make_catalog()

    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, disabled_cat, now=100)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "liba",
                    capabilities=(CapabilitySpec("cap", "provides", "rva23", "= 2"),),
                ),
                PackageSourceWrite(
                    "creek",
                    "muted-pkg",
                    capabilities=(CapabilitySpec("cap", "requires_run", "rva23", ">= 2"),),
                ),
                PackageSourceWrite("creek", "zero-pkg"),
                PackageSourceWrite("creek", "broken-spec"),
                PackageSourceWrite(
                    "creek",
                    "partial-spec",
                    capabilities=(CapabilitySpec("cap", "requires_run", "rva23", ">= 2"),),
                ),
            ),
            observations=(
                ObservationWrite.failed(
                    stream_id="creek",
                    name="broken-spec",
                    domain=SPEC_DOMAIN_ID,
                    input_fingerprint="fp-broken",
                    stale_after_sec=3600,
                    next_due_at=400,
                    error="SPEC parse error",
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="partial-spec",
                    domain=SPEC_DOMAIN_ID,
                    fact_state="partial",
                    fact_json=encode_spec_fact(
                        _spec_fact(
                            "partial-spec",
                            "p1",
                            {
                                "rva23": ("ok", None),
                                "rva20": ("not_applicable", None),
                                "x86_64": ("error", "missing include"),
                            },
                        )
                    ),
                    input_fingerprint="fp-partial",
                    stale_after_sec=3600,
                    next_due_at=400,
                ),
            ),
            now=100,
        )

        p1 = collect_stream_requires(writer, disabled_cat, "creek", now=110)
        assert p1.inactive_packages == 3
        assert p1.unknown_packages == 2
        assert p1.satisfied_packages == 0

        # Policy-disabled muted-pkg with requires_* edges must NOT spin on repeat pass.
        p2 = collect_stream_requires(writer, disabled_cat, "creek", now=115)
        assert p2.skipped_fresh_packages == 5
        assert p2.commit_result is None

        # Zero-edge package gains a requirement; policy re-enables muted-pkg.
        sync_catalog_streams(writer, enabled_cat, now=200)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "zero-pkg",
                    capabilities=(CapabilitySpec("cap", "requires_run", "rva23", ">= 2"),),
                ),
            ),
            now=200,
        )
        p3 = collect_stream_requires(writer, enabled_cat, "creek", now=205)
        assert p3.satisfied_packages == 2
        assert p3.unknown_packages == 2

        # Removing all requirements transitions zero-pkg back to not_applicable.
        commit_package_batch(
            writer,
            sources=(PackageSourceWrite("creek", "zero-pkg", capabilities=()),),
            now=250,
        )
        p4 = collect_stream_requires(writer, enabled_cat, "creek", now=255)
        assert p4.satisfied_packages == 1
        assert p4.inactive_packages == 2

        history = (
            "SELECT fact_state, checked_at, fact_json FROM observations JOIN packages USING(pkg_id)"
            " WHERE domain='requires' AND name='muted-pkg'"
        )
        prior = writer.execute(history).fetchone()
        assert prior["fact_state"] == "satisfied"
        sync_catalog_streams(writer, disabled_cat, now=260)
        collect_stream_requires(writer, disabled_cat, "creek", now=261)
        muted = writer.execute(history).fetchone()
        assert muted["fact_state"] == "untracked"
        assert muted["fact_json"] == prior["fact_json"] is not None
        assert muted["checked_at"] == prior["checked_at"]
        sync_catalog_streams(writer, enabled_cat, now=270)
        collect_stream_requires(writer, enabled_cat, "creek", now=271)
        assert writer.execute(history).fetchone()["checked_at"] == 271


def test_queued_fanout_micro_batches_reevaluate_and_recover_consumers(tmp_path: Path) -> None:
    catalog = _make_catalog()
    consumer_count = 150
    schedule = RequiresScheduleConfig(batch_size=40)

    def provider(commit: str, version: int) -> PackageSourceWrite:
        return PackageSourceWrite(
            "creek",
            "liba",
            spec_commit=commit,
            packaged_version=f"{version}.0",
            capabilities=(CapabilitySpec("cap", "provides", "rva23", f"= {version}"),),
        )

    def app(index: int) -> PackageSourceWrite:
        # Two constraints on one capability still represent one downstream package.
        constraints = (">= 2", "< 3") if index % 5 == 0 else (">= 2",)
        return PackageSourceWrite(
            "creek",
            f"app-{index:03d}",
            spec_commit="a1",
            packaged_version="1.0",
            capabilities=tuple(
                CapabilitySpec("cap", "requires_run", "rva23", c) for c in constraints
            ),
        )

    with closing(open_writer(tmp_path / "fanout.sqlite3", now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)
        commit_package_batch(
            writer, sources=(provider("v2", 2), *map(app, range(consumer_count))), now=100
        )
        initial = collect_stream_requires(writer, catalog, "creek", schedule=schedule, now=110)
        assert initial.total_packages == consumer_count + 1
        assert initial.satisfied_packages == consumer_count
        assert initial.inactive_packages == 1
        assert initial.unmet_packages == 0

        for ts, change, expected in (
            (200, provider("v1", 1), "conflict"),
            (300, provider("v2-fixed", 2), "satisfied"),
        ):
            result = commit_package_batch(writer, sources=(change,), now=ts)
            assert result.queued_dirty_count == read_meta_state(writer).dirty_count == 1
            report = collect_stream_requires(
                writer, catalog, "creek", schedule=schedule, now=ts + 5
            )
            assert read_meta_state(writer).dirty_count == 0
            count = consumer_count if expected == "satisfied" else 0
            assert report.satisfied_packages == count
            assert report.unmet_packages == consumer_count - count
            page = query_packages(
                writer, stream_id="creek", filters=EMPTY_FILTERS, per_page=1, now=ts + 5
            )
            assert page.facet_counts["requires"] == {"not_applicable": 1, expected: consumer_count}


def test_retained_edges_are_not_current_target_evidence(tmp_path: Path) -> None:
    catalog = _make_catalog()
    targets = ("rva23", "rva20")
    roles: dict[str, CapabilityRelation] = {"lib": "provides", "app": "requires_run"}

    def spec(name: str, failed: str = "") -> ObservationWrite:
        states = {t: ("error", "parse failed") if t == failed else ("ok", None) for t in targets}
        return ObservationWrite.fresh(
            stream_id="creek",
            name=name,
            domain=SPEC_DOMAIN_ID,
            fact_state="partial" if failed else "ok",
            fact_json=encode_spec_fact(_spec_fact(name, "c1", states)),
            input_fingerprint="unchanged",
            stale_after_sec=200 if name == "lib" else 2000,
            next_due_at=400,
        )

    with closing(open_writer(tmp_path / "targets.db", now=100)) as db:
        sync_catalog_streams(db, catalog, now=100)
        commit_package_batch(
            db,
            sources=[
                PackageSourceWrite(
                    "creek",
                    name,
                    spec_commit="c1",
                    capabilities=tuple(CapabilitySpec("cap", relation, t, "= 2") for t in targets),
                )
                for name, relation in roles.items()
            ],
            observations=[spec("lib"), spec("app")],
            now=100,
        )

        def statuses(ts: int) -> list[str]:
            collect_stream_requires(db, catalog, "creek", now=ts)
            raw = db.execute(
                "SELECT fact_json FROM observations JOIN packages USING(pkg_id)"
                " WHERE name='app' AND domain='requires'"
            ).fetchone()[0]
            fact = decode_requires_fact(raw, expected_name="app")
            return [fact.targets[t].status for t in targets]

        assert statuses(110) == ["satisfied", "satisfied"]
        # A stopped collector cannot renew the evidence behind this verdict.
        deadline = db.execute(
            "SELECT stale_at, next_due_at FROM observations JOIN packages USING(pkg_id)"
            " WHERE name='app' AND domain='requires'"
        ).fetchone()
        assert tuple(deadline) == (300, 300)
        commit_package_batch(db, observations=[spec("lib", "rva20")], now=120)
        assert statuses(121) == ["satisfied", "unknown"]
        commit_package_batch(db, observations=[spec("lib")], now=130)
        assert statuses(131) == ["satisfied", "satisfied"]
        assert statuses(330) == ["unknown", "unknown"]
        commit_package_batch(db, observations=[spec("lib"), spec("app", "rva23")], now=340)
        assert statuses(341) == ["unknown", "satisfied"]
        commit_package_batch(db, observations=[spec("app", "rva20")], now=350)
        assert statuses(351) == ["satisfied", "unknown"]


@pytest.mark.parametrize(("renew_lib", "deadline"), [(False, 3700), (True, 5900)])
def test_healthy_spec_renewal_checks_provider_clock_before_previous_lease_expires(
    tmp_path: Path, renew_lib: bool, deadline: int
) -> None:
    catalog = _make_catalog()
    states = {tid: ("ok", None) for tid in catalog.streams["creek"].targets}

    def spec(name: str, *, renew: bool = False) -> ObservationWrite:
        if renew:
            return ObservationWrite.revalidated(
                stream_id="creek", name=name, domain=SPEC_DOMAIN_ID,
                input_fingerprint=name, stale_after_sec=3600, next_due_at=4100,
            )
        return ObservationWrite.fresh(
            stream_id="creek", name=name, domain=SPEC_DOMAIN_ID,
            input_fingerprint=name, stale_after_sec=3600, next_due_at=1900, fact_state="ok",
            fact_json=encode_spec_fact(_spec_fact(name, "v1", states)),
        )

    with closing(open_writer(tmp_path / "renew.db", now=100)) as db:
        sync_catalog_streams(db, catalog, now=100)
        commit_package_batch(
            db,
            sources=[
                PackageSourceWrite("creek", "lib", spec_commit="v1", capabilities=(
                    CapabilitySpec("cap", "provides", "rva23"),
                )),
                PackageSourceWrite("creek", "app", spec_commit="v1", capabilities=(
                    CapabilitySpec("cap", "requires_run", "rva23"),
                )),
            ],
            observations=[spec("lib"), spec("app")],
            now=100,
        )
        collect_stream_requires(db, catalog, "creek", now=101)
        renewed = ["app", "lib"] if renew_lib else ["app"]
        commit_package_batch(db, observations=[spec(n, renew=True) for n in renewed], now=2300)
        assert collect_stream_requires(db, catalog, "creek", now=2301).revalidated_packages == 1
        assert collect_stream_requires(db, catalog, "creek", now=2302).commit_result is None
        clocks = db.execute(
            "SELECT observed_at, checked_at, stale_at FROM observations JOIN packages USING(pkg_id)"
            " WHERE domain='requires' AND name='app'"
        ).fetchone()
        assert tuple(clocks) == (101, 2301, deadline)


def test_provider_changed_between_evaluation_and_publication(tmp_path: Path) -> None:
    catalog = _make_catalog()
    path = tmp_path / "race.db"

    def provider(version: str) -> PackageSourceWrite:
        return PackageSourceWrite(
            "creek", "lib", capabilities=(CapabilitySpec("cap", "provides", "rva23", version),)
        )

    with closing(open_writer(path, now=100)) as db, closing(open_writer(path, now=100)) as other:
        sync_catalog_streams(db, catalog, now=100)
        app = PackageSourceWrite(
            "creek", "app", capabilities=(CapabilitySpec("cap", "requires_run", "rva23", ">= 2"),)
        )
        commit_package_batch(db, sources=[provider("= 2"), app], now=110)

        def downgrade(*args: Any, **kwargs: Any) -> ProjectionCommitResult:
            commit_package_batch(other, sources=[provider("= 1")], now=120)
            return commit_package_batch(*args, **kwargs)

        with (
            patch.object(collector, "commit_package_batch", downgrade),
            pytest.raises(collector.RequiresCollectError, match="database changed"),
        ):
            collect_stream_requires(db, catalog, "creek", now=120)
        query = "SELECT requires_state FROM package_projection WHERE name='app'"
        assert db.execute(query).fetchone()[0] == "untracked"
        assert collect_stream_requires(db, catalog, "creek", now=130).unmet_packages == 1
        assert db.execute(query).fetchone()[0] == "conflict"
