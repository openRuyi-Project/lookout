# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Failure retention, environment-change retry backoff, Git history backfill, and safety tests."""

from dataclasses import replace
from types import MappingProxyType

import pytest

from lookout.config import PackagePolicy
from lookout.domains.rpm_spec import decode_spec_fact
from lookout.domains.rpm_spec.collector import (
    SpecCollectError,
    batch_read_blobs,
    collect_stream_specs,
    fetch_stream_repo,
)
from lookout.kernel import (
    FilterQuery,
    ObservationWrite,
    PackageSourceWrite,
    StorageError,
    commit_package_batch,
    open_writer,
    query_packages,
    read_meta_state,
    sync_catalog_streams,
)
from lookout.kernel.sandbox import MAX_SPEC_BYTES
from tests.domains.rpm_spec.conftest import SpecTestEnv


def test_partial_target_isolation_security_admissions_and_atomic_head_rollback(
    spec_env: SpecTestEnv,
) -> None:
    spec_env.write_spec(
        "archpkg",
        {
            "by_arch": {
                "riscv64": {
                    "name": "archpkg",
                    "version": "2.0.0",
                    "release": "1",
                    "capabilities": [{"name": "libarch", "relation": "provides"}],
                },
                "x86_64": {"fail": True},
            }
        },
    )
    spec_env.write_files({"SPECS/oversized/oversized.spec": b"A" * (MAX_SPEC_BYTES + 64)})
    sym_dir = spec_env.origin / "SPECS" / "sympkg"
    sym_dir.mkdir(parents=True, exist_ok=True)
    (sym_dir / "sympkg.spec").symlink_to("../archpkg/archpkg.spec")
    c1 = spec_env.commit("Seed partial, oversized, and symlink SPEC entries")

    # Oversized blob is rejected at --batch-check without loading >1 MiB content.
    oversized_oid = spec_env.git("rev-parse", f"{c1}:SPECS/oversized/oversized.spec")
    blobs, oversized_set = batch_read_blobs(spec_env.origin, [oversized_oid])
    assert blobs == {}
    assert oversized_set == {oversized_oid}

    init = spec_env.collect("creek", now=100)
    assert init.authoritative_packages == 3
    assert init.partial_packages == 1
    assert init.failed_packages == 2

    partial_hits = query_packages(
        spec_env.writer,
        stream_id="creek",
        filters=FilterQuery.from_select_params(("source=partial",)),
        now=105,
    )
    assert [p.name for p in partial_hits.items] == ["archpkg"]
    assert spec_env.capability_targets("archpkg") == ["rva20", "rva23"]

    # Unreachable remote surfaces sanitized error without leaking URL host or path credentials.
    bad_stream = replace(
        spec_env.catalog.streams["creek"],
        git_repo_url="http://127.0.0.1:1/secret-org/private-repo.git",
    )
    with pytest.raises(SpecCollectError) as exc_info:
        fetch_stream_repo(spec_env.tmp_path / "bad.git", bad_stream, retries=0, timeout=5.0)
    assert "secret-org" not in str(exc_info.value)
    assert "127.0.0.1" not in str(exc_info.value)

    # Colliding or unknown stream_git_heads fail closed and roll back earlier stream updates.
    rev_before = read_meta_state(spec_env.writer).revision
    with pytest.raises(
        StorageError, match="duplicate stream_id after normalization in stream_git_heads"
    ):
        commit_package_batch(
            spec_env.writer,
            stream_git_heads={"creek": c1, " creek": c1},
            now=120,
        )
    with pytest.raises(StorageError, match="unknown stream_id 'missing'"):
        commit_package_batch(
            spec_env.writer,
            stream_git_heads={"creek": "0" * 40, "missing": c1},
            now=121,
        )
    assert read_meta_state(spec_env.writer).revision == rev_before
    head_in_db = spec_env.writer.execute(
        "SELECT git_head_commit FROM streams WHERE stream_id = 'creek'"
    ).fetchone()[0]
    assert head_in_db == c1


def test_failed_attempt_preserves_prior_fact_and_recovery_backfills_git_history(
    spec_env: SpecTestEnv,
) -> None:
    hub_policy = PackagePolicy(
        package_name="hub",
        comparison_track="hub",
        monitors=MappingProxyType(
            {"rpm_spec": MappingProxyType({"local_sources": ("extra.inc",)})}
        ),
    )
    spec_env.configure(extra_policies={"hub": hub_policy}, now=100)
    spec_env.write_spec(
        "hub",
        {
            "default": {
                "name": "hub",
                "version": "1.0.0",
                "release": "1",
                "require_local_sources": ["extra.inc"],
                "capabilities": [{"name": "libhub", "relation": "provides"}],
            }
        },
    )
    spec_env.write_files({"SPECS/hub/extra.inc": b"# helper\n"})
    spec_env.write_spec(
        "consumer",
        {
            "default": {
                "name": "consumer",
                "version": "1.0.0",
                "release": "1",
                "capabilities": [{"name": "libhub", "relation": "requires_run"}],
            }
        },
    )
    c1 = spec_env.commit("Seed hub and consumer")
    spec_env.collect("creek", now=100)

    def _reset_consumer_due(ts: int) -> None:
        commit_package_batch(
            spec_env.writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="consumer",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-fp",
                    stale_after_sec=600,
                    next_due_at=900,
                ),
            ),
            now=ts,
        )

    _reset_consumer_due(110)

    # C2 breaks hub.spec: hub degrades while preserving C1 version, commit, and fact_json.
    spec_env.write_spec("hub", {"default": {"fail": True}})
    c2 = spec_env.commit("Break hub.spec")
    broken = spec_env.collect("creek", now=200)
    assert broken.head_commit == c2
    assert broken.failed_packages == 1

    hub_pkg = spec_env.pkg_row("hub")
    hub_obs = spec_env.obs_row("hub")
    assert hub_pkg["packaged_version"] == "1.0.0"
    assert hub_pkg["spec_commit"] == c1
    assert hub_obs["check_state"] == "degraded"
    assert int(hub_obs["next_due_at"]) == 500
    assert hub_obs["fact_json"] is not None

    # Unchanged failing input before next_due_at=500 skips re-evaluation.
    assert spec_env.collect("creek", now=250).evaluated_packages == 0

    # Reverting C2 at t=300 (< 500 backoff) immediately re-evaluates, backfills [c3, c2, c1],
    # and cascades downstream consumer requires due_at to 300.
    _reset_consumer_due(260)
    spec_env.git("revert", "--no-edit", c2)
    c3 = spec_env.git("rev-parse", "HEAD")

    recovered = spec_env.collect("creek", now=300)
    assert recovered.head_commit == c3
    assert recovered.evaluated_packages == 1
    assert recovered.failed_packages == 0
    assert spec_env.pkg_row("hub")["spec_commit"] == c3
    assert spec_env.obs_row("hub")["check_state"] == "ok"
    hub_log = spec_env.fact("hub").changelog
    assert hub_log is not None
    assert [entry.commit for entry in hub_log] == [c3, c2, c1]
    assert int(spec_env.obs_row("consumer", domain="requires")["next_due_at"]) == 300

    # Force-push rewriting C3 to a divergent commit updates hub.spec_commit cleanly.
    spec_env.git("reset", "--hard", c1)
    c_rewritten = spec_env.commit("Divergent rewritten history")
    assert c_rewritten != c3
    assert spec_env.collect("creek", now=350).evaluated_packages >= 1
    assert spec_env.pkg_row("hub")["spec_commit"] == c_rewritten


def test_changed_environment_retries_once_then_respects_backoff(spec_env: SpecTestEnv) -> None:
    spec_env.write_spec(
        "envpkg",
        {
            "default": {
                "name": "envpkg",
                "version": "1.2.3",
                "release": "1",
                "description": "macros={target_macros}",
            }
        },
    )
    spec_env.commit("Seed envpkg")
    spec_env.collect("creek", now=100)

    # Simultaneously change target_macros to env_b and break envpkg at t=400.
    spec_env.write_spec("envpkg", {"default": {"fail": True}})
    spec_env.commit("Break envpkg under env_b")
    env_b = {"rva23": {"opt_level": "O3"}}

    r400 = spec_env.collect("creek", now=400, target_macros=env_b)
    assert r400.evaluated_packages == 1
    assert r400.failed_packages == 1

    obs_400 = spec_env.obs_row("envpkg")
    assert obs_400["check_state"] == "degraded"
    assert obs_400["input_fingerprint"] != obs_400["attempt_fingerprint"]
    assert int(obs_400["failure_count"]) == 1
    assert int(obs_400["next_due_at"]) == 700
    assert spec_env.fact("envpkg").version == "1.2.3"

    for poll_ts in (401, 402):
        assert spec_env.collect("creek", now=poll_ts, target_macros=env_b).evaluated_packages == 0

    r700 = spec_env.collect("creek", now=700, target_macros=env_b)
    assert r700.evaluated_packages == 1
    obs_700 = spec_env.obs_row("envpkg")
    assert int(obs_700["failure_count"]) == 2
    assert int(obs_700["next_due_at"]) == 1300


def test_skipped_intermediate_revert_converges_with_fresh_rebuild(spec_env: SpecTestEnv) -> None:
    spec_env.write_spec("hub", {"default": {"name": "hub", "version": "1.0", "release": "1"}})
    c1 = spec_env.commit("C1")
    assert spec_env.collect("creek", now=100).evaluated_packages == 1

    # C2 breaks hub and C3 restores C1's exact bytes before the next poll; C3 skips librpm.
    spec_env.write_spec("hub", {"default": {"fail": True}})
    c2 = spec_env.commit("C2")
    spec_env.write_spec("hub", {"default": {"name": "hub", "version": "1.0", "release": "1"}})
    c3 = spec_env.commit("C3")

    assert spec_env.collect("creek", now=200).evaluated_packages == 0
    reval = spec_env.collect("creek", now=1900)
    assert reval.evaluated_packages == 0
    assert reval.revalidated_packages == 1

    # C4 upgrades hub to 2.0: incremental fact must match a fresh database initialized at C4.
    spec_env.write_spec("hub", {"default": {"name": "hub", "version": "2.0", "release": "1"}})
    c4 = spec_env.commit("C4")
    assert spec_env.collect("creek", now=2000).evaluated_packages == 1

    inc_fact = spec_env.fact("hub")
    assert inc_fact.changelog is not None
    assert [entry.commit for entry in inc_fact.changelog] == [c4, c3, c2, c1]

    fresh_writer = open_writer(spec_env.tmp_path / "fresh_c4.sqlite3", now=2000)
    try:
        sync_catalog_streams(fresh_writer, spec_env.catalog, now=2000)
        collect_stream_specs(
            fresh_writer,
            spec_env.catalog,
            "creek",
            spec_env.origin,
            spec_env.pool,
            schedule=spec_env.schedule,
            now=2000,
        )
        raw_fresh = str(
            fresh_writer.execute(
                "SELECT fact_json FROM observations WHERE domain = 'rpm_spec'"
            ).fetchone()[0]
        )
        assert inc_fact == decode_spec_fact(raw_fresh)
    finally:
        fresh_writer.close()


def test_transient_git_log_failure_marks_changelog_unavailable_and_recovers(
    spec_env: SpecTestEnv,
) -> None:
    import shutil

    real_git = shutil.which("git")
    assert real_git is not None
    fail_marker = spec_env.tmp_path / "fail_git_log"
    wrapper = spec_env.tmp_path / "git-wrapper.sh"
    wrapper.write_text(
        f"#!/bin/sh\n"
        f'if [ -f "{fail_marker}" ]; then\n'
        f'  for arg in "$@"; do\n'
        f'    if [ "$arg" = "log" ]; then exit 128; fi\n'
        f"  done\n"
        f"fi\n"
        f'exec "{real_git}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)

    spec_env.write_spec(
        "hub",
        {
            "default": {
                "name": "hub",
                "version": "1.0",
                "release": "1",
                "capabilities": [{"name": "lib", "relation": "provides"}],
            }
        },
    )
    spec_env.write_spec(
        "user",
        {
            "default": {
                "name": "user",
                "version": "1.0",
                "release": "1",
                "capabilities": [{"name": "lib", "relation": "requires_run"}],
            }
        },
    )
    c1 = spec_env.commit("C1")
    spec_env.collect("creek", now=100)

    def _reset_user_due(ts: int) -> None:
        commit_package_batch(
            spec_env.writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="user",
                    domain="requires",
                    fact_state="satisfied",
                    fact_json="{}",
                    input_fingerprint="req-fp",
                    stale_after_sec=5000,
                    next_due_at=5000,
                ),
            ),
            now=ts,
        )

    # Macro-only re-evaluation at t=200 keeps version/commit/caps identical while git log fails:
    # check_state flips ok -> degraded (waking consumer: 1), t=500 repeats degraded -> degraded
    # (waking 0), and t=800 recovers degraded -> ok (waking 1 and restoring changelog).
    macro_b = {"rva23": {"opt": "1"}}
    fail_marker.write_text("1", encoding="utf-8")
    _reset_user_due(150)

    r200 = collect_stream_specs(
        spec_env.writer,
        spec_env.catalog,
        "creek",
        spec_env.origin,
        spec_env.pool,
        git_bin=str(wrapper),
        target_macros=macro_b,
        schedule=spec_env.schedule,
        now=200,
    )
    assert r200.commit_result is not None
    assert r200.commit_result.invalidated_downstream_count == 1
    assert spec_env.fact("hub").changelog is None
    obs_200 = spec_env.obs_row("hub")
    assert obs_200["check_state"] == "degraded"
    assert int(obs_200["next_due_at"]) == 500

    assert spec_env.collect("creek", now=201, target_macros=macro_b).evaluated_packages == 0

    _reset_user_due(450)
    r500 = collect_stream_specs(
        spec_env.writer,
        spec_env.catalog,
        "creek",
        spec_env.origin,
        spec_env.pool,
        git_bin=str(wrapper),
        target_macros=macro_b,
        schedule=spec_env.schedule,
        now=500,
    )
    assert r500.evaluated_packages == 2
    assert r500.commit_result is not None
    assert r500.commit_result.invalidated_downstream_count == 0
    assert int(spec_env.obs_row("hub")["next_due_at"]) == 800

    fail_marker.unlink()
    _reset_user_due(750)
    recovered = spec_env.collect("creek", now=800, target_macros=macro_b)
    assert recovered.evaluated_packages == 2
    assert recovered.commit_result is not None
    assert recovered.commit_result.invalidated_downstream_count == 1
    assert spec_env.obs_row("hub")["check_state"] == "ok"
    rec_log = spec_env.fact("hub").changelog
    assert rec_log is not None
    assert [entry.commit for entry in rec_log] == [c1]

    # Version upgrade C2 under git log failure still advances packaged_version and HEAD=C2.
    spec_env.write_spec("hub", {"default": {"name": "hub", "version": "2.0", "release": "1"}})
    c2 = spec_env.commit("C2")
    fail_marker.write_text("1", encoding="utf-8")
    collect_stream_specs(
        spec_env.writer,
        spec_env.catalog,
        "creek",
        spec_env.origin,
        spec_env.pool,
        git_bin=str(wrapper),
        schedule=spec_env.schedule,
        now=900,
    )
    assert spec_env.pkg_row("hub")["packaged_version"] == "2.0"
    assert spec_env.fact("hub").changelog is None
    head_900 = spec_env.writer.execute(
        "SELECT git_head_commit FROM streams WHERE stream_id = 'creek'"
    ).fetchone()[0]
    assert head_900 == c2


def test_excluded_target_is_not_a_parse_failure(spec_env: SpecTestEnv) -> None:
    spec_env.write_spec(
        "opensbi",
        {
            "by_arch": {
                "riscv64": {
                    "name": "opensbi",
                    "version": "1.5",
                    "release": "1",
                    "capabilities": [{"name": "opensbi-fw", "relation": "provides"}],
                },
                "x86_64": {"not_applicable": True},
            }
        },
    )
    spec_env.commit("Seed riscv64-only opensbi")

    res = spec_env.collect("creek", now=100)
    assert res.partial_packages == 0
    assert res.failed_packages == 0

    opensbi_obs = spec_env.obs_row("opensbi")
    assert opensbi_obs["fact_state"] == "ok"
    assert opensbi_obs["check_state"] == "ok"
    assert int(opensbi_obs["next_due_at"]) == 1900
    opensbi_fact = spec_env.fact("opensbi")
    assert opensbi_fact.version == "1.5"
    assert opensbi_fact.targets["x86_64"].status == "not_applicable"
    assert spec_env.capability_targets("opensbi") == ["rva20", "rva23"]


def test_all_excluded_targets_are_inactive(spec_env: SpecTestEnv) -> None:
    spec_env.write_spec("armonly", {"default": {"not_applicable": True}})
    spec_env.commit("Seed all-targets excluded armonly")

    res = spec_env.collect("creek", now=100)
    assert res.failed_packages == 0
    assert spec_env.obs_row("armonly")["check_state"] == "not_applicable"

    arm_proj = query_packages(
        spec_env.writer,
        stream_id="creek",
        filters=FilterQuery.from_select_params(("source=not_applicable",)),
        now=105,
    )
    assert [p.name for p in arm_proj.items] == ["armonly"]
    assert arm_proj.items[0].has_check_error is False

    refreshed = spec_env.collect("creek", now=1900)
    assert refreshed.evaluated_packages == 0
    assert int(spec_env.obs_row("armonly")["next_due_at"]) == 3700


def test_partial_target_failure_retries_at_fixed_interval(spec_env: SpecTestEnv) -> None:
    spec_env.write_spec(
        "partialpkg",
        {
            "by_arch": {
                "riscv64": {"name": "partialpkg", "version": "1.0", "release": "1"},
                "x86_64": {"fail": True},
            }
        },
    )
    spec_env.commit("Seed partial-failure package")

    res = spec_env.collect("creek", now=100)
    assert res.partial_packages == 1
    assert int(spec_env.obs_row("partialpkg")["next_due_at"]) == 400

    r400 = spec_env.collect("creek", now=400)
    assert r400.evaluated_packages == 1
    assert int(spec_env.obs_row("partialpkg")["next_due_at"]) == 700


def test_exclusion_with_failed_sibling_revokes_only_known_targets(spec_env: SpecTestEnv) -> None:
    spec_env.write_spec(
        "multi",
        {
            "default": {
                "name": "multi",
                "version": "1.8",
                "release": "1",
                "capabilities": [{"name": "libmulti", "relation": "provides"}],
            }
        },
    )
    spec_env.commit("Seed multi on all three targets")
    spec_env.collect("creek", now=100)
    assert spec_env.capability_targets("multi") == ["rva20", "rva23", "x86_64"]

    spec_env.write_spec(
        "multi",
        {
            "by_arch": {
                "riscv64": {"not_applicable": True},
                "x86_64": {"fail": True},
            }
        },
    )
    spec_env.commit("Exclude riscv64 and break x86_64 on multi")
    r200 = spec_env.collect("creek", now=200)
    assert r200.failed_packages == 1
    assert spec_env.pkg_row("multi")["packaged_version"] == "1.8"
    assert spec_env.obs_row("multi")["check_state"] == "degraded"
    assert spec_env.capability_targets("multi") == ["x86_64"]


def test_retired_targets_do_not_survive_total_parse_failure(spec_env: SpecTestEnv) -> None:
    full_creek = replace(spec_env.shipped_catalog.streams["creek"], spec_macro_packages=())
    x86_only = replace(
        full_creek,
        targets=MappingProxyType({"x86_64": full_creek.targets["x86_64"]}),
    )
    spec_env.configure(streams={"creek": full_creek}, now=100)
    spec_env.write_spec(
        "hub",
        {
            "default": {
                "name": "hub",
                "version": "1.0",
                "release": "1",
                "capabilities": [{"name": "libhub", "relation": "provides"}],
            }
        },
    )
    spec_env.commit("Seed hub on all three targets")
    spec_env.collect("creek", now=100)
    assert spec_env.capability_targets("hub") == ["rva20", "rva23", "x86_64"]

    # Retire riscv64 targets in config while x86_64 fails SPEC evaluation: retired edges vanish.
    spec_env.configure(streams={"creek": x86_only}, now=150)
    spec_env.write_spec("hub", {"default": {"fail": True}})
    spec_env.commit("Break hub while only x86_64 is configured")
    assert spec_env.collect("creek", now=200).failed_packages == 1
    assert spec_env.capability_targets("hub") == ["x86_64"]

    # Re-enabling riscv64 targets while hub still fails must not resurrect rva20 or rva23 edges.
    spec_env.configure(streams={"creek": full_creek}, now=250)
    assert spec_env.collect("creek", now=300).failed_packages == 1
    assert spec_env.capability_targets("hub") == ["x86_64"]


def test_revocation_requires_explicit_target_scope() -> None:
    with pytest.raises(StorageError, match="explicit target scope"):
        PackageSourceWrite.revoke_targets(
            stream_id="creek",
            name="missing",
            excluded_targets=frozenset(),
        )


def test_revocation_cannot_create_unknown_package(spec_env: SpecTestEnv) -> None:
    rev_before = read_meta_state(spec_env.writer).revision
    with pytest.raises(StorageError, match="unknown package"):
        commit_package_batch(
            spec_env.writer,
            sources=(
                PackageSourceWrite.revoke_targets(
                    stream_id="creek",
                    name="missing",
                    excluded_targets={"x86_64"},
                ),
            ),
            now=200,
        )
    assert read_meta_state(spec_env.writer).revision == rev_before
    assert spec_env.writer.execute("SELECT COUNT(*) FROM packages").fetchone()[0] == 0
    assert spec_env.writer.execute("SELECT COUNT(*) FROM package_projection").fetchone()[0] == 0
