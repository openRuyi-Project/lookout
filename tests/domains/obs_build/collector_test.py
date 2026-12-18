# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Integration and lifecycle tests for the schedule-driven OBS build stream collector."""

import json
from dataclasses import replace

import pytest

from lookout.config.catalog import assemble_resolved_catalog
from lookout.domains.obs_build.collector import ObsCollectError, collect_stream_obs
from lookout.domains.obs_build.models import decode_obs_build_fact
from lookout.kernel import (
    CapabilitySpec,
    FilterQuery,
    ObservationWrite,
    PackageSourceWrite,
    SpecInventory,
    commit_package_batch,
    query_packages,
    read_meta_state,
    sync_catalog_streams,
)
from tests.domains.obs_build.conftest import (
    ObsTestEnv,
    make_fileinfo_xml,
    make_jobhist_xml,
)


def test_empty_packages_and_status_only_awaiting_metadata_issue_zero_requests(
    obs_env: ObsTestEnv,
) -> None:
    empty_res = obs_env.collect(now=100)
    assert empty_res.total_packages == 0
    assert obs_env.obs.requests == []

    obs_env.seed_spec_packages([("binutils", "c1", "2.43")])
    fast_before_meta = obs_env.collect(now=100, status_only=True)
    assert fast_before_meta.awaiting_metadata is True
    assert fast_before_meta.updated_packages == 0
    assert obs_env.obs.requests == []


def test_status_tick_expires_separately_from_its_inventory(obs_env: ObsTestEnv) -> None:
    obs_env.seed_successful_hub()
    obs_env.collect(now=100)
    assert obs_env.read_obs_row("hub")["stale_at"] == 400
    obs_env.collect(now=300, status_only=True)
    assert obs_env.read_obs_row("hub")["stale_at"] == 600
    obs_env.obs.requests.clear()
    expired = obs_env.collect(now=3700, status_only=True)
    assert expired.awaiting_metadata and expired.commit_result is None
    assert obs_env.obs.requests == []


def _seed_builds(obs_env: ObsTestEnv) -> None:
    obs_env.seed_spec_packages(
        [
            ("hub", "c1", "1.2.0"),
            ("consumer_rv", "c1", "1.0.0"),
            ("consumer_x86", "c1", "1.0.0"),
            ("pending_in_obs", "c1", "0.1.0"),
        ],
        capabilities={
            "hub": (
                CapabilitySpec("libhub", "provides", "rva23"),
                CapabilitySpec("libhub", "provides", "rva20"),
                CapabilitySpec("libhub", "provides", "x86_64"),
            ),
            "consumer_rv": (CapabilitySpec("libhub", "requires_run", "rva23"),),
            "consumer_x86": (CapabilitySpec("libhub", "requires_run", "x86_64"),),
        },
    )
    for name in ("hub", "consumer_rv", "consumer_x86"):
        obs_env.obs.seed_package(name, srcmd5=f"md5-{name}", status="succeeded")
    for tid in obs_env.obs.targets:
        obs_env.obs.histories[tid] = make_jobhist_xml(
            [
                {
                    "package": "hub",
                    "versrel": "1.2.0-1",
                    "srcmd5": "md5-hub",
                    "code": "succeeded",
                    "endtime": "95",
                }
            ]
        )


def _schedule_dependencies(obs_env: ObsTestEnv) -> None:
    commit_package_batch(
        obs_env.writer,
        observations=tuple(
            ObservationWrite.fresh(
                stream_id="creek",
                name=name,
                domain="requires",
                fact_state="satisfied",
                fact_json="{}",
                input_fingerprint=f"req-{name}",
                stale_after_sec=3600,
                next_due_at=5000,
            )
            for name in ("consumer_rv", "consumer_x86")
        ),
        now=150,
    )


@pytest.mark.parametrize("change", ["source", "details"])
def test_evidence_only_change_keeps_dependency_deadlines(obs_env: ObsTestEnv, change: str) -> None:
    _seed_builds(obs_env)
    obs_env.collect(now=100)
    _schedule_dependencies(obs_env)
    if change == "source":
        obs_env.obs.source_index["hub"] = ("2", "md5-hub-v2")
    else:
        obs_env.obs.set_status("x86_64", "hub", "succeeded", "new message")

    result = obs_env.collect(now=410)
    assert result.updated_packages == 1
    rows = obs_env.writer.execute("SELECT next_due_at FROM observations WHERE domain='requires'")
    assert [row[0] for row in rows] == [5000, 5000]


def test_full_sync_heartbeat_and_changed_build_do_not_wake_static_requires(
    obs_env: ObsTestEnv,
) -> None:
    _seed_builds(obs_env)

    # 1. Cold start syncs metadata, _result, and 3 target _jobhistory endpoints.
    first = obs_env.collect(now=100)
    assert first.total_packages == 4
    assert first.updated_packages == 4
    assert first.degraded_packages == 0
    assert sum("_jobhistory" in p for p in obs_env.obs.requests) == 3

    hub_fact = obs_env.read_fact("hub")
    assert hub_fact.fact_state == "succeeded"
    assert hub_fact.source_success is True
    assert hub_fact.last_successful_version == "1.2.0"
    assert obs_env.read_target_builds("hub") == {
        "rva20": "succeeded",
        "rva23": "succeeded",
        "x86_64": "succeeded",
    }

    # Package present in Git SPECS but not yet in OBS directory records unknown without error.
    pending_fact = obs_env.read_fact("pending_in_obs")
    assert pending_fact.in_obs_inventory is False
    assert pending_fact.fact_state == "unknown"
    assert obs_env.read_obs_row("pending_in_obs")["check_state"] == "ok"

    # Read-plane query facets see both aggregate build_state and per-target build:<tid>.
    page = query_packages(
        obs_env.writer,
        stream_id="creek",
        filters=FilterQuery.from_select_params(["build:x86_64=succeeded"]),
        now=105,
    )
    assert [item.name for item in page.items] == ["consumer_rv", "consumer_x86", "hub"]

    # 2. Poll before status_interval_sec (t=120 < 160) with unchanged _result writes nothing.
    obs_env.obs.requests.clear()
    rev_before = read_meta_state(obs_env.writer).revision
    second = obs_env.collect(now=120)
    assert obs_env.obs.requests == ["/build/openruyi/_result"]
    assert second.skipped_fresh_packages == 4
    assert second.updated_packages == 0
    assert read_meta_state(obs_env.writer).revision == rev_before

    # The heartbeat renews status without reloading history or waking consumers.
    _schedule_dependencies(obs_env)
    obs_env.obs.requests.clear()
    third = obs_env.collect(now=160)
    assert obs_env.obs.requests == ["/build/openruyi/_result"]
    assert third.revalidated_packages == 4
    assert third.updated_packages == 0
    assert third.commit_result is not None
    assert third.commit_result.invalidated_downstream_count == 0
    hub_row = obs_env.read_obs_row("hub")
    assert int(hub_row["observed_at"]) == 100
    assert int(hub_row["checked_at"]) == 160

    # A failed build changes the matrix but not SPEC dependencies.
    obs_env.obs.source_index["hub"] = ("2", "md5-hub-v2")
    obs_env.obs.set_status("x86_64", "hub", "failed", "linker error")
    obs_env.obs.requests.clear()
    fourth = obs_env.collect(now=410)
    assert fourth.updated_packages == 1
    assert fourth.revalidated_packages == 3
    assert fourth.commit_result is not None
    assert fourth.commit_result.invalidated_downstream_count == 0

    due_rows = {
        str(r["name"]): int(r["next_due_at"])
        for r in obs_env.writer.execute(
            "SELECT p.name, o.next_due_at FROM observations AS o "
            "JOIN packages AS p USING (pkg_id) WHERE o.domain = 'requires'"
        )
    }
    assert due_rows == {"consumer_rv": 5000, "consumer_x86": 5000}

    failed_hub = obs_env.read_fact("hub")
    assert failed_hub.fact_state == "failed"
    assert failed_hub.source_success is False
    assert failed_hub.last_successful_version == "1.2.0"


def test_multibuild_flavors_preserve_divergent_successes_and_worst_flavor_log(
    obs_env: ObsTestEnv,
) -> None:
    obs_env.seed_spec_packages([("foo3", "c1", "3.10.0")])
    obs_env.obs.seed_package("foo3", flavors=("foo3", "foo3:tools"), srcmd5="md5-foo3")
    obs_env.obs.set_status("rva20", "foo3:tools", "failed", "Failed: subflavor test failure")
    for tid in obs_env.obs.targets:
        obs_env.obs.histories[tid] = make_jobhist_xml(
            [
                {
                    "package": "foo3",
                    "versrel": "3.10.0-1",
                    "srcmd5": "md5-foo3",
                    "code": "succeeded",
                    "endtime": "90",
                },
                {
                    "package": "foo3:tools",
                    "versrel": "3.9.0-1",
                    "srcmd5": "old-tools",
                    "code": "succeeded",
                    "endtime": "80",
                },
            ]
        )

    obs_env.collect(now=100)
    fact = obs_env.read_fact("foo3")
    assert obs_env.read_target_builds("foo3") == {
        "rva20": "failed",
        "rva23": "succeeded",
        "x86_64": "succeeded",
    }
    assert fact.targets["rva20"].log_url is not None
    assert "foo3%3Atools/rva20/riscv64" in fact.targets["rva20"].log_url
    # Divergent flavor versions are not flattened, and sub-flavor does not borrow owner srcmd5.
    assert fact.last_successful_version is None
    assert all(t.last_success is None for t in fact.targets.values())
    assert fact.targets["rva20"].flavors[1].last_success is not None
    assert fact.targets["rva20"].flavors[1].last_success.version == "3.9.0"
    assert fact.targets["rva20"].flavors[1].matches_source_at(history_ok=True) is None


def test_bounded_fair_header_version_backfill_identity_cache_and_rebuild_isolation(
    obs_env: ObsTestEnv,
) -> None:
    creek = obs_env.catalog.streams["creek"]
    obs_env.configure_creek_targets({"x86_64": creek.targets["x86_64"]}, now=30)
    obs_env.seed_spec_packages([("a", "c1", "9.9"), ("b", "c1", "9.9"), ("c", "c1", "9.9")])
    schedule = replace(obs_env.schedule, history_version_batch_size=2)

    def _seed_macro_history(bcnt: str, endtime: str) -> None:
        for name in ("a", "b", "c"):
            obs_env.obs.seed_package(name, srcmd5=f"md5-{name}")
            fname = f"{name}.src.rpm"
            obs_env.obs.binaries[("x86_64", name)] = (fname,)
            obs_env.obs.fileinfos[("x86_64", name, fname)] = make_fileinfo_xml(
                filename=fname,
                version=f"1.0.{name}",
                release=f"6.{bcnt}.or",
                arch="src",
                project="openruyi",
                repository="x86_64",
                srcmd5=f"md5-{name}",
                package=name,
            )
        obs_env.obs.histories["x86_64"] = make_jobhist_xml(
            [
                {
                    "package": name,
                    "rev": "6",
                    "bcnt": bcnt,
                    "srcmd5": f"md5-{name}",
                    "versrel": "0.7+MACRO-6",
                    "code": "succeeded",
                    "endtime": endtime,
                }
                for name in ("a", "b", "c")
            ]
        )

    _seed_macro_history(bcnt="13", endtime="90")

    # Pass 1 (t=100): binaryversions fails for first 2 candidates (a, b); c remains never-attempted.
    obs_env.obs.fail_substrings.add("?view=binaryversions")
    r1 = obs_env.collect(now=100, schedule=schedule)
    assert r1.resolved_header_versions == 0
    assert sum("?view=binaryversions" in p for p in obs_env.obs.requests) == 2

    # Pass 2 (t=160, before 300s retry cooldown): never-attempted 'c' runs immediately and resolves,
    # while 'a' and 'b' wait for their retry cooldown without starving 'c'.
    obs_env.obs.fail_substrings.clear()
    obs_env.obs.requests.clear()
    r2 = obs_env.collect(now=160, schedule=schedule)
    assert r2.resolved_header_versions == 1
    assert obs_env.read_fact("c").last_successful_version == "1.0.c"
    assert obs_env.read_fact("a").last_successful_version is None

    # Pass 3 (t=405, past 300s cooldown): 'a' and 'b' resolve and cache by build identity.
    obs_env.obs.requests.clear()
    r3 = obs_env.collect(now=405, schedule=schedule)
    assert r3.resolved_header_versions == 2
    assert obs_env.read_fact("a").last_successful_version == "1.0.a"
    assert obs_env.read_fact("b").last_successful_version == "1.0.b"

    # Pass 4 (t=710): bulk _jobhistory refreshes with the same MACRO versrel and bcnt=13;
    # cached RPM header versions are preserved with zero binaryversions/fileinfo calls.
    obs_env.obs.fail_substrings.add("?view=binaryversions")
    obs_env.obs.requests.clear()
    r4 = obs_env.collect(now=710, schedule=schedule)
    assert r4.resolved_header_versions == 0
    assert not any("?view=binaryversions" in p for p in obs_env.obs.requests)
    assert obs_env.read_fact("a").last_successful_version == "1.0.a"

    # Pass 5 (t=1020): same srcmd5 rebuilt with bcnt=14 does NOT inherit bcnt=13's RPM version.
    _seed_macro_history(bcnt="14", endtime="1010")
    obs_env.obs.requests.clear()
    obs_env.collect(now=1020, schedule=schedule)
    a_succ = obs_env.read_fact("a").targets["x86_64"].flavors[0].last_success
    assert a_succ is not None
    assert a_succ.version is None
    assert a_succ.build_identity is not None and a_succ.build_identity.bcnt == "14"
    assert a_succ.version_error is not None


def test_repointed_repository_and_unchanged_jobhist_semantics(
    obs_env: ObsTestEnv,
) -> None:
    obs_env.seed_spec_packages([("binutils", "c1", "2.43")])
    obs_env.obs.seed_package("binutils", srcmd5="md5-bin")
    for tid in obs_env.obs.targets:
        obs_env.obs.histories[tid] = make_jobhist_xml(
            [
                {
                    "package": "binutils",
                    "versrel": "2.43-1",
                    "srcmd5": "md5-bin",
                    "code": "succeeded",
                    "endtime": "90",
                }
            ]
        )
    obs_env.collect(now=100)
    first_fact = obs_env.read_fact("binutils")
    assert first_fact.source_success is True

    # Subsequent 'unchanged' reuse record must not overwrite actual completion timestamp 90.
    for tid in obs_env.obs.targets:
        obs_env.obs.histories[tid] = make_jobhist_xml(
            [{"package": "binutils", "code": "unchanged", "endtime": "399"}]
        )
    obs_env.collect(now=405)
    after_reuse = obs_env.read_fact("binutils")
    assert after_reuse.targets["rva23"].last_success == first_fact.targets["rva23"].last_success

    # Repointing rva23 to a new OBS repository (same riscv64 arch) queries _jobhistory ONLY
    # for the repointed repository and clears rva23's old success provenance while keeping rva20.
    creek = obs_env.catalog.streams["creek"]
    new_targets = dict(creek.targets)
    new_targets["rva23"] = replace(creek.targets["rva23"], repository="riscv64_v2")
    obs_env.configure_creek_targets(new_targets, now=420)
    obs_env.obs.histories["rva23"] = make_jobhist_xml(
        [{"package": "binutils", "code": "unchanged", "endtime": "415"}]
    )
    obs_env.obs.set_status("rva23", "binutils", "failed")
    obs_env.obs.requests.clear()

    obs_env.collect(now=430)
    hist_reqs = [p for p in obs_env.obs.requests if "_jobhistory" in p]
    assert hist_reqs == ["/build/openruyi/riscv64_v2/riscv64/_jobhistory?code=lastfailures"]
    repointed_fact = obs_env.read_fact("binutils")
    assert repointed_fact.targets["rva23"].last_success is None
    assert repointed_fact.targets["rva23"].flavors[0].history_unresolved is True
    assert repointed_fact.targets["rva20"].last_success is not None
    # Initial unchanged reuse followed by failure stays unknown (None), never false negative.
    assert repointed_fact.source_success is None


def test_fault_recovery_retired_target_cleanup_and_inflight_safety(
    obs_env: ObsTestEnv,
) -> None:
    obs_env.seed_spec_packages([("hub", "c1", "1.0"), ("ephemeral", "c1", "1.0")])
    obs_env.obs.seed_package("hub", srcmd5="md5-hub")
    obs_env.obs.seed_package("ephemeral", srcmd5="md5-eph")
    for tid in obs_env.obs.targets:
        obs_env.obs.histories[tid] = make_jobhist_xml(
            [
                {
                    "package": "hub",
                    "versrel": "1.0-1",
                    "srcmd5": "md5-hub",
                    "code": "succeeded",
                    "endtime": "90",
                }
            ]
        )
    obs_env.collect(now=100)

    # 1. Partial _result omitting rva20 marks degraded while retaining rva20's prior state.
    obs_env.obs.omit_result_targets.add("rva20")
    obs_env.obs.set_status("x86_64", "hub", "failed")
    partial = obs_env.collect(now=170)
    assert partial.degraded_packages == 2
    assert obs_env.read_obs_row("hub")["check_state"] == "degraded"
    assert obs_env.read_target_builds("hub") == {
        "rva20": "succeeded",
        "rva23": "succeeded",
        "x86_64": "failed",
    }

    # Restoring full _result recovers check_state back to ok.
    obs_env.obs.omit_result_targets.clear()
    obs_env.collect(now=240)
    assert obs_env.read_obs_row("hub")["check_state"] == "ok"

    # 2. Retiring rva20 and rva23 while OBS _result fails with 503 still prunes retired rows
    #    from package_builds while retaining x86_64 state and prior ObsBuildFact, allowing
    #    clean target re-enablement in sync_catalog_streams!
    full_targets = dict(obs_env.catalog.streams["creek"].targets)
    obs_env.configure_creek_targets({"x86_64": full_targets["x86_64"]}, now=260)
    obs_env.obs.fail_substrings.add("/_result")
    failed_res = obs_env.collect(now=270)
    assert failed_res.failed_packages == 2
    assert obs_env.read_target_builds("hub") == {"x86_64": "failed"}
    assert obs_env.read_obs_row("hub")["check_state"] == "degraded"
    assert obs_env.read_fact("hub").last_successful_version == "1.0"

    # Re-enabling rva20 and rva23 succeeds because retired package_builds rows were cleaned!
    obs_env.configure_creek_targets(full_targets, now=280)
    obs_env.obs.fail_substrings.clear()
    obs_env.collect(now=400)
    assert obs_env.read_obs_row("hub")["check_state"] == "ok"

    # 3. Concurrent package deletion and SPEC commit advancement during in-flight HTTP calls
    #    are dropped cleanly without reintroducing deleted packages or overwriting new commits.
    def _mutate_during_result(path: str) -> None:
        if path.endswith("/_result"):
            commit_package_batch(
                obs_env.writer,
                sources=(
                    PackageSourceWrite("creek", "hub", spec_commit="c2", packaged_version="2.0"),
                ),
                publication=SpecInventory("creek", obs_env.catalog, None, "c2", frozenset({"hub"})),
                now=505,
            )

    obs_env.obs.on_get = _mutate_during_result
    obs_env.obs.set_status("rva23", "hub", "broken")
    inflight_res = obs_env.collect(now=510)
    assert inflight_res.commit_result is not None
    assert inflight_res.commit_result.dropped_stale_count == 2
    assert (
        obs_env.writer.execute("SELECT COUNT(*) FROM packages WHERE name = 'ephemeral'").fetchone()[
            0
        ]
        == 0
    )
    assert obs_env.read_target_builds("hub")["rva23"] == "succeeded"
    obs_env.obs.on_get = None

    # 4. Concurrent stream target change while HTTP requests are in flight aborts before commit.
    stale_catalog = obs_env.catalog

    def _repoint_stream_midflight(path: str) -> None:
        if path.endswith("/_result"):
            obs_env.configure_creek_targets({"x86_64": full_targets["x86_64"]}, now=605)

    obs_env.obs.on_get = _repoint_stream_midflight
    with pytest.raises(ObsCollectError, match="changed while requests were in flight"):
        collect_stream_obs(obs_env.writer, stale_catalog, "creek", obs_env.obs, now=610)


@pytest.mark.parametrize("outage", [False, True])
def test_missing_service_is_not_an_origin_change(obs_env: ObsTestEnv, outage: bool) -> None:
    obs_env.seed_successful_hub()
    obs_env.collect(now=100)
    raw = json.loads(obs_env.read_obs_row("hub")["fact_json"])
    del raw["obs_api_url"]
    obs_env.writer.execute(
        "UPDATE observation_facts SET fact_json = ? WHERE domain = 'obs_build'", (json.dumps(raw),)
    )
    prior = read_meta_state(obs_env.writer)
    builds = obs_env.read_target_builds("hub")
    obs_env.obs.histories.clear()
    if outage:
        obs_env.obs.fail_substrings.add("/_result")
    with pytest.raises(ValueError, match="ObsBuildFact.obs_api_url"):
        obs_env.collect(now=410)
    assert read_meta_state(obs_env.writer) == prior
    assert obs_env.read_target_builds("hub") == builds
    assert json.loads(obs_env.read_obs_row("hub")["fact_json"]) == raw


@pytest.mark.parametrize(
    "origin_change",
    [
        "same_origin",
        "changed_web_url",
        "changed_api_url",
        "repointed_target_repo",
    ],
)
@pytest.mark.parametrize("outcome", ["empty_history", "result_unavailable"])
def test_provenance_and_failure_matrix_guards_facts_and_facets(
    obs_env: ObsTestEnv,
    origin_change: str,
    outcome: str,
) -> None:
    obs_env.seed_successful_hub()
    obs_env.collect(now=100)
    assert obs_env.read_fact("hub").source_success is True

    if origin_change == "changed_web_url":
        obs_env.reconfigure_creek(obs_web_url="https://mirror-web.openruyi.cn", now=150)
    elif origin_change == "changed_api_url":
        obs_env.reconfigure_creek(obs_api_url="https://other-obs.invalid", now=150)
    elif origin_change == "repointed_target_repo":
        targets = dict(obs_env.catalog.streams["creek"].targets)
        targets["rva23"] = replace(targets["rva23"], repository="new_repo")
        obs_env.reconfigure_creek(targets=targets, now=150)

    obs_env.obs.histories.clear()
    if outcome == "result_unavailable":
        obs_env.obs.fail_substrings.add("/_result")

    obs_env.collect(now=410)
    row = obs_env.read_obs_row("hub")
    rva23_hits = obs_env.query_facet_names("build:rva23=succeeded", now=411)
    x86_hits = obs_env.query_facet_names("build:x86_64=succeeded", now=411)

    if outcome == "empty_history":
        assert row["check_state"] == "ok"
        fact = obs_env.read_fact("hub")
        assert rva23_hits == ["hub"]
        assert x86_hits == ["hub"]
        if origin_change in ("same_origin", "changed_web_url"):
            assert fact.last_successful_version == "1.0"
            assert fact.source_success is True
            if origin_change == "changed_web_url":
                assert fact.targets["rva23"].log_url is not None
                assert fact.targets["rva23"].log_url.startswith("https://mirror-web.openruyi.cn/")
        elif origin_change == "changed_api_url":
            assert fact.last_successful_version is None
            assert fact.source_success is None
        else:
            assert fact.last_successful_version is None
            assert fact.source_success is None
            assert fact.targets["rva23"].last_success is None
            assert fact.targets["x86_64"].last_success is not None
            assert fact.targets["x86_64"].last_success.version == "1.0"
        return

    if origin_change == "changed_api_url":
        assert row["check_state"] == "error"
        assert row["fact_json"] is None
        assert rva23_hits == []
        assert x86_hits == []
    elif origin_change == "repointed_target_repo":
        assert row["check_state"] == "degraded"
        assert obs_env.read_fact("hub").last_successful_version == "1.0"
        assert rva23_hits == []
        assert x86_hits == ["hub"]
    else:
        assert row["check_state"] == "degraded"
        assert obs_env.read_fact("hub").last_successful_version == "1.0"
        assert rva23_hits == ["hub"]
        assert x86_hits == ["hub"]


@pytest.mark.parametrize(
    "prior_meta_state",
    [
        "verified_ok",
        "project_mismatch",
        "project_mismatch_then_outage",
        "transport_outage",
    ],
)
@pytest.mark.parametrize("status_only", [False, True])
def test_poll_mode_respects_prior_metadata_checkpoint_health(
    obs_env: ObsTestEnv,
    prior_meta_state: str,
    status_only: bool,
) -> None:
    obs_env.seed_successful_hub()
    obs_env.collect(now=100)

    if prior_meta_state in ("project_mismatch", "project_mismatch_then_outage"):
        obs_env.obs.raw_overrides["/source/openruyi/_meta"] = b'<project name="other"/>'
    elif prior_meta_state == "transport_outage":
        obs_env.obs.fail_substrings.add("/_meta")
    obs_env.collect(now=500)

    probe_ts = 505
    if prior_meta_state == "project_mismatch_then_outage":
        obs_env.obs.raw_overrides.clear()
        obs_env.obs.fail_substrings.add("/_meta")
        obs_env.collect(now=700)
        probe_ts = 705

    obs_env.obs.set_status("x86_64", "hub", "failed", "compile error")
    follow_up = obs_env.collect(now=probe_ts, status_only=status_only)
    check_state = obs_env.read_obs_row("hub")["check_state"]
    failed_x86 = obs_env.query_facet_names("build:x86_64=failed", now=probe_ts + 1)

    if prior_meta_state == "verified_ok":
        assert check_state == "ok"
        assert failed_x86 == ["hub"]
    elif prior_meta_state in ("project_mismatch", "project_mismatch_then_outage"):
        assert check_state == "degraded"
        assert failed_x86 == []
        assert obs_env.read_fact("hub").last_successful_version == "1.0"
        if status_only:
            assert follow_up.awaiting_metadata is True
        else:
            assert follow_up.retry_pending_packages == 1
            assert follow_up.skipped_fresh_packages == follow_up.failed_packages == 0
    else:
        assert check_state == "degraded"
        assert failed_x86 == ["hub"]

    # Once metadata verification genuinely succeeds again, live build states commit and recover ok.
    obs_env.obs.raw_overrides.clear()
    obs_env.obs.fail_substrings.clear()
    obs_env.collect(now=1200)
    assert obs_env.read_obs_row("hub")["check_state"] == "ok"
    assert obs_env.query_facet_names("build:x86_64=failed", now=1201) == ["hub"]


@pytest.mark.parametrize(
    "conflict_mode",
    ["dup_failed_last", "dup_broken_first", "dup_result_block"],
)
def test_conflicting_target_result_isolated_without_blocking_healthy_targets(
    obs_env: ObsTestEnv,
    conflict_mode: str,
) -> None:
    obs_env.seed_spec_packages([("hub", "c1", "1.0")])
    obs_env.obs.seed_package("hub", srcmd5="abc", status="succeeded")
    obs_env.collect(now=100)

    obs_env.obs.set_status("x86_64", "hub", "failed")
    if conflict_mode == "dup_failed_last":
        rva23_xml = (
            b'<result project="openruyi" repository="riscv64" arch="riscv64">'
            b'<status package="hub" code="succeeded"/>'
            b'<status package="hub" code="broken"/>'
            b"</result>"
        )
    elif conflict_mode == "dup_broken_first":
        rva23_xml = (
            b'<result project="openruyi" repository="riscv64" arch="riscv64">'
            b'<status package="hub" code="broken"/>'
            b'<status package="hub" code="unresolvable"/>'
            b"</result>"
        )
    else:
        rva23_xml = (
            b'<result project="openruyi" repository="riscv64" arch="riscv64">'
            b'<status package="hub" code="broken"/></result>'
            b'<result project="openruyi" repository="riscv64" arch="riscv64">'
            b'<status package="hub" code="failed"/></result>'
        )

    obs_env.obs.raw_overrides["/build/openruyi/_result"] = (
        b"<resultlist>"
        + rva23_xml
        + b'<result project="openruyi" repository="rva20" arch="riscv64">'
        b'<status package="hub" code="succeeded"/></result>'
        b'<result project="openruyi" repository="x86_64" arch="x86_64">'
        b'<status package="hub" code="failed"/></result>'
        b"</resultlist>"
    )

    obs_env.collect(now=200)
    assert obs_env.read_obs_row("hub")["check_state"] == "degraded"
    # Conflicting rva23 rejects both duplicate entries and retains t=100 succeeded,
    # while healthy x86_64 commits its transition to failed.
    assert obs_env.read_target_builds("hub") == {
        "rva20": "succeeded",
        "rva23": "succeeded",
        "x86_64": "failed",
    }
    assert obs_env.query_facet_names("build:x86_64=failed", now=201) == ["hub"]
    assert obs_env.query_facet_names("build:rva23=broken", now=201) == []
    assert obs_env.read_fact("hub").targets["rva23"].status_error is not None


@pytest.mark.parametrize("stream_order", [("creek", "2027"), ("2027", "creek")])
def test_shared_obs_project_streams_obtain_identical_history_independent_of_order(
    obs_env: ObsTestEnv,
    stream_order: tuple[str, str],
) -> None:
    obs_env.seed_successful_hub()

    shared_2027 = replace(obs_env.catalog.streams["creek"], stream_id="2027")
    both_catalog = assemble_resolved_catalog(
        {**obs_env.catalog.streams, "2027": shared_2027},
        obs_env.catalog.packages,
        obs_env.catalog.tracks,
        obs_env.catalog.track_options,
    )
    sync_catalog_streams(obs_env.writer, both_catalog, now=60)
    commit_package_batch(
        obs_env.writer,
        sources=(PackageSourceWrite("2027", "hub", spec_commit="c1", packaged_version="1.0"),),
        now=70,
    )

    for base_ts in (100, 405):
        for offset, sid in enumerate(stream_order):
            collect_stream_obs(
                obs_env.writer,
                both_catalog,
                sid,
                obs_env.obs,
                schedule=obs_env.schedule,
                now=base_ts + offset,
            )

    for sid in ("creek", "2027"):
        row = obs_env.writer.execute(
            "SELECT o.check_state, o.fact_json FROM observations AS o "
            "JOIN packages AS p USING (pkg_id) "
            "WHERE p.stream_id = ? AND p.name = 'hub' AND o.domain = 'obs_build'",
            (sid,),
        ).fetchone()
        assert row is not None and row["check_state"] == "ok"
        fact = decode_obs_build_fact(str(row["fact_json"]))
        assert fact.last_successful_version == "1.0"
        assert fact.source_success is True


def test_heartbeat_repairs_a_missing_projection_even_when_obs_is_unchanged(
    obs_env: ObsTestEnv,
) -> None:
    obs_env.seed_successful_hub()
    obs_env.collect(now=100)
    with obs_env.writer:
        obs_env.writer.execute("DELETE FROM package_builds WHERE target_id = 'rva23'")
    assert "rva23" not in obs_env.read_target_builds("hub")

    result = obs_env.collect(now=110, status_only=True)
    assert result.updated_packages == 1
    assert obs_env.read_target_builds("hub")["rva23"] == "succeeded"
    assert obs_env.collect(now=111, status_only=True).commit_result is None


def test_retired_stream_cannot_publish_or_start_poll(obs_env: ObsTestEnv) -> None:
    obs_env.seed_successful_hub()
    catalog = obs_env.catalog
    retired = assemble_resolved_catalog(
        {"2027": catalog.streams["2027"]}, catalog.packages, catalog.tracks, catalog.track_options
    )

    def retire(path: str) -> None:
        if path.endswith("/_result"):
            sync_catalog_streams(obs_env.writer, retired, now=101)

    before = read_meta_state(obs_env.writer).revision
    obs_env.obs.on_get = retire
    with pytest.raises(ObsCollectError, match="changed"):
        obs_env.collect(now=100)
    assert read_meta_state(obs_env.writer).revision == before + 1
    assert not obs_env.writer.execute("SELECT 1 FROM upstream_evidence").fetchone()
    assert not obs_env.writer.execute("SELECT 1 FROM package_builds").fetchone()

    obs_env.obs.requests.clear()
    with pytest.raises(ObsCollectError, match="not synced"):
        obs_env.collect(now=102)
    assert not obs_env.obs.requests
