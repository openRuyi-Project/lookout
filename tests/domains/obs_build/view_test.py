# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Current source answers require independent status, source and history evidence."""

import json
from dataclasses import replace

import pytest

from lookout.domains.obs_build._evidence import decode_metadata, encode_metadata
from lookout.domains.obs_build.view import read_source_matches
from lookout.kernel import (
    ObservationWrite,
    PackageSourceWrite,
    commit_package_batch,
    read_meta_state,
    read_tx,
)
from tests.domains.obs_build.conftest import ObsTestEnv


def _seed(env: ObsTestEnv) -> None:
    env.seed_successful_hub()
    env.collect(now=100)


def _match(env: ObsTestEnv, now: int) -> bool | None:
    return read_source_matches(env.writer, env.catalog.streams["creek"], ["hub"], now=now)["hub"]


def test_decoded_project_can_be_shared_without_mutation() -> None:
    meta = decode_metadata(
        '{"inventory":{"hub":["hub"]},"source_index":{"hub":["1","abc"]},'
        '"source_index_checked_at":100,"source_index_error":null}'
    )
    assert meta is not None
    with pytest.raises(TypeError):
        meta.inventory["hub"] = ()  # type: ignore[index]
    with pytest.raises(TypeError):
        del meta.source_index["hub"]  # type: ignore[index]
    assert decode_metadata(encode_metadata(meta)) == meta


@pytest.mark.parametrize(
    "change",
    [
        {"inventory": {"hub": [1]}},
        {"inventory": {"hub": ["hub", "hub"]}},
        {"source_index": {"hub": ["1", False]}},
        {"source_index": {"hub": ["1"]}},
        {"source_index_checked_at": True},
        {"source_index_checked_at": None},
        {"source_index_error": []},
    ],
)
def test_bad_checkpoint_is_not_absent_or_fresh(
    obs_env: ObsTestEnv, change: dict[str, object]
) -> None:
    _seed(obs_env)
    conn = obs_env.writer
    checkpoint = "domain = 'obs_build' AND subject_key LIKE 'meta:%'"
    row = conn.execute(f"SELECT evidence_json FROM upstream_evidence WHERE {checkpoint}").fetchone()
    corrupt = json.loads(row["evidence_json"]) | change
    conn.execute(
        f"UPDATE upstream_evidence SET evidence_json = ? WHERE {checkpoint}", (json.dumps(corrupt),)
    )
    revision = read_meta_state(conn).revision
    with pytest.raises(ValueError, match="OBS"):
        _match(obs_env, 110)
    with pytest.raises(ValueError, match="OBS"):
        obs_env.collect(now=110, status_only=True)
    assert read_meta_state(conn).revision == revision


def test_absence_is_not_a_truncated_or_legacy_checkpoint() -> None:
    assert decode_metadata(None) is None
    with pytest.raises(ValueError):
        decode_metadata("{")
    with pytest.raises(ValueError, match="OBS project metadata"):
        decode_metadata('{"inventory":{},"source_index":{}}')


@pytest.mark.parametrize("change", [{"name": "other"}, {"targets": {}}])
def test_invalid_saved_fact_cannot_erase_builds_during_outage(
    obs_env: ObsTestEnv, change: dict[str, object]
) -> None:
    _seed(obs_env)
    conn = obs_env.writer
    fact = json.loads(obs_env.read_obs_row("hub")["fact_json"]) | change
    bad = ObservationWrite.fresh(
        stream_id="creek",
        name="hub",
        domain="obs_build",
        fact_state="succeeded",
        fact_json=json.dumps(fact),
        input_fingerprint="wrong",
        stale_after_sec=3600,
        next_due_at=110,
    )
    commit_package_batch(conn, observations=(bad,), now=105)
    revision = read_meta_state(conn).revision
    builds = obs_env.read_target_builds("hub")
    with pytest.raises(ValueError, match="ObsBuildFact"):
        _match(obs_env, 110)
    obs_env.obs.fail_substrings.add("/_result")
    with pytest.raises(ValueError, match="ObsBuildFact"):
        obs_env.collect(now=110)
    assert read_meta_state(conn).revision == revision
    assert obs_env.read_target_builds("hub") == builds


def test_fast_status_poll_does_not_renew_source_clock(obs_env: ObsTestEnv) -> None:
    _seed(obs_env)
    obs_env.obs.source_index["hub"] = ("2", "new")
    obs_env.collect(now=3699, status_only=True)
    assert int(obs_env.read_obs_row("hub")["checked_at"]) == 3699
    assert obs_env.read_fact("hub").source_success is True
    assert _match(obs_env, 3699) is True
    assert _match(obs_env, 3700) is None
    obs_env.collect(now=3701)
    assert _match(obs_env, 3701) is None


def test_history_expiry_is_per_target_and_does_not_erase_a_success(obs_env: ObsTestEnv) -> None:
    _seed(obs_env)
    schedule = replace(obs_env.schedule, history_interval_sec=7200, metadata_interval_sec=1)
    obs_env.collect(now=400, schedule=schedule)
    targets = dict(obs_env.obs.targets)
    targets["rva23"] = replace(targets["rva23"], repository="other")
    obs_env.configure_creek_targets(targets, now=450)
    obs_env.collect(now=500, schedule=schedule)
    obs_env.collect(now=3999, schedule=schedule)
    # Only rva23 has a fresh history at t=4000. Prior matching hashes remain positive.
    assert _match(obs_env, 4000) is True
    obs_env.obs.source_index["hub"] = ("2", "new")
    obs_env.obs.set_status("x86_64", "hub", "failed")
    obs_env.collect(now=4001, schedule=schedule)
    assert _match(obs_env, 4001) is None
    obs_env.obs.set_status("rva23", "hub", "failed")
    obs_env.collect(now=4002, status_only=True)
    assert _match(obs_env, 4002) is False
    assert _match(obs_env, 4100) is None


def test_missing_target_cannot_reuse_an_exclusion_to_confirm_its_siblings(
    obs_env: ObsTestEnv,
) -> None:
    obs_env.seed_successful_hub()
    obs_env.obs.set_status("rva20", "hub", "excluded")
    obs_env.collect(now=100)
    assert _match(obs_env, 100) is True

    obs_env.obs.omit_result_targets.add("rva20")
    obs_env.collect(now=110, status_only=True)
    assert obs_env.read_fact("hub").targets["rva20"].raw_status == "excluded"
    assert _match(obs_env, 110) is None

    obs_env.obs.omit_result_targets.clear()
    obs_env.collect(now=120, status_only=True)
    assert _match(obs_env, 120) is True


def test_status_outage_retains_history_not_current_answer(obs_env: ObsTestEnv) -> None:
    _seed(obs_env)
    obs_env.obs.fail_substrings.add("/_result")
    obs_env.collect(now=405)
    assert obs_env.read_fact("hub").last_successful_version == "1.0"
    assert _match(obs_env, 405) is None
    obs_env.obs.fail_substrings.clear()
    obs_env.collect(now=410)
    assert _match(obs_env, 410) is True


def test_new_package_does_not_inherit_a_stream_history_check(obs_env: ObsTestEnv) -> None:
    obs_env.obs.seed_package("late", status="failed")
    _seed(obs_env)
    obs_env.seed_spec_packages([("late", "c2", "1.0")], now=110)
    obs_env.collect(now=120, status_only=True)
    fact = obs_env.read_fact("late")
    assert not any(target.history_confirmed for target in fact.targets.values())
    assert fact.source_success is None
    conn = obs_env.writer
    stream = obs_env.catalog.streams["creek"]
    revision = read_meta_state(conn).revision
    with read_tx(conn):
        assert read_source_matches(conn, stream, ["hub", "late", "absent"], now=120) == {
            "hub": True,
            "late": None,
            "absent": None,
        }
        assert conn.in_transaction
    assert read_meta_state(conn).revision == revision
    obs_env.collect(now=400)
    assert read_source_matches(conn, stream, ["late"], now=400) == {"late": False}


def test_refreshed_project_cannot_certify_a_dropped_package_write(obs_env: ObsTestEnv) -> None:
    _seed(obs_env)
    assert _match(obs_env, 110) is True
    obs_env.obs.source_index["hub"] = ("2", "new")

    def update_spec(path: str) -> None:
        if path.endswith("/_result"):
            commit_package_batch(
                obs_env.writer,
                sources=(PackageSourceWrite("creek", "hub", spec_commit="c2"),),
                now=405,
            )

    obs_env.obs.on_get = update_spec
    result = obs_env.collect(now=410)
    assert result.commit_result is not None
    assert result.commit_result.dropped_stale_count > 0
    assert obs_env.read_fact("hub").source_success is True
    assert _match(obs_env, 410) is None
