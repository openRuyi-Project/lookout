# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for the `lookout collect` CLI subcommand and stage isolation."""

import json
from collections.abc import Callable, Mapping
from contextlib import closing, nullcontext
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from lookout.cli import collect, main
from lookout.cli.collect import collect_once
from lookout.config import CatalogManager, ResolvedCatalog, ScalarValue, SecretToken, VersionTrack
from lookout.domains.upstream_version.collector import TrackProbeOutcome
from lookout.domains.upstream_version.models import TrackProbeEvidence
from lookout.kernel import (
    EMPTY_FILTERS,
    CapabilitySpec,
    ObservationWrite,
    PackageSourceWrite,
    StorageError,
    commit_package_batch,
    open_reader,
    open_writer,
    query_packages,
    read_meta_state,
)
from lookout.kernel.dependency import enqueue_dirty_capabilities
from lookout.kernel.sandbox import SandboxConfig, SandboxPool
from tests.domains.obs_build.conftest import FakeObsServer
from tests.domains.rpm_spec.conftest import (
    fixture_spec_bytes,
    init_origin_repo,
    run_git,
    write_repo_files,
)


def _write_test_overlay(
    overlay_path: Path,
    *,
    db_path: Path,
    data_dir: Path,
    git_origin: Path,
    obs_url: str = "http://127.0.0.1:9",
) -> None:
    overlay_path.write_text(
        "[runtime]\n"
        f'db_path = "{db_path.as_posix()}"\n'
        f'data_dir = "{data_dir.as_posix()}"\n'
        'enabled_streams = ["creek"]\n\n'
        "[streams.creek]\n"
        f'git_repo_url = "{git_origin.resolve().as_uri()}"\n'
        'git_branch = "main"\n'
        f'obs_api_url = "{obs_url}"\n'
        "spec_macro_packages = []\n",
        encoding="utf-8",
    )


class _StubVersionRunner:
    def __init__(self) -> None:
        self.versions: dict[str, str] = {"openssl": "3.4.0", "openssl@3.0": "3.0.15"}
        self.fail_all = False
        self.calls: list[tuple[str, ...]] = []
        self.on_probe: Callable[[], None] | None = None

    def probe_tracks(
        self,
        tracks: Mapping[str, VersionTrack],
        *,
        track_options: Mapping[str, ScalarValue],
        github_token: SecretToken | None = None,
    ) -> dict[str, TrackProbeOutcome]:
        del track_options, github_token
        self.calls.append(tuple(tracks))
        if self.on_probe is not None:
            self.on_probe()
        if self.fail_all:
            return {tid: TrackProbeOutcome(error="nvchecker HTTP 503") for tid in tracks}
        return {
            tid: (
                TrackProbeOutcome(
                    evidence=TrackProbeEvidence(tid, t.source, t.fingerprint, self.versions[tid])
                )
                if tid in self.versions
                else TrackProbeOutcome(error="nvchecker no matching version")
            )
            for tid, t in tracks.items()
        }


def _fixture_sandbox() -> SandboxPool:
    return SandboxPool(
        SandboxConfig(max_workers=1, strict_confinement=False, backend="fixture_test")
    )


def test_collect_rejects_invalid_config_or_unknown_stream_before_touching_db(
    fixture_catalog_dir: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "untouched.sqlite3"
    overlay_path = tmp_path / "overlay.toml"
    _write_test_overlay(
        overlay_path,
        db_path=db_path,
        data_dir=tmp_path / "data",
        git_origin=tmp_path / "origin",
    )

    code_missing_cat = main(["collect", "--catalog-dir", str(tmp_path / "no-such-dir")])
    err_cat = capsys.readouterr()
    assert code_missing_cat == 2
    assert err_cat.out == ""
    assert err_cat.err.startswith("error:")

    code_bad_stream = main(
        [
            "collect",
            "--catalog-dir",
            str(fixture_catalog_dir),
            "--overlay",
            str(overlay_path),
            "--stream",
            "nonexistent",
        ]
    )
    err_stream = capsys.readouterr()
    assert code_bad_stream == 2
    assert err_stream.out == ""
    assert "unknown stream 'nonexistent'" in err_stream.err
    assert not db_path.exists()


def _seed_origin(origin: Path) -> None:
    init_origin_repo(origin, "main")
    spec = fixture_spec_bytes({"default": {"name": "openssl", "version": "3.3.2", "release": "1"}})
    write_repo_files(origin, {"SPECS/openssl/openssl.spec": spec})
    run_git(origin, "add", "-A")
    run_git(origin, "commit", "-q", "-m", "Seed openssl")


@pytest.fixture
def obs(fixture_catalog: ResolvedCatalog) -> FakeObsServer:
    fake = FakeObsServer("openruyi", dict(fixture_catalog.streams["creek"].targets))
    fake.seed_package("openssl", srcmd5="md5-1", status="failed")
    return fake


def test_collect_once_isolates_git_outage_and_drains_dirty_capabilities(
    fixture_catalog_dir: Path, tmp_path: Path, obs: FakeObsServer
) -> None:
    origin = tmp_path / "origin"
    _seed_origin(origin)
    db_path = tmp_path / "lookout.sqlite3"
    overlay = tmp_path / "overlay.toml"
    _write_test_overlay(overlay, db_path=db_path, data_dir=tmp_path / "data", git_origin=origin)
    ver_runner = _StubVersionRunner()
    run = partial(
        collect_once,
        streams=["creek", "creek"],
        sandbox_factory=_fixture_sandbox,
        obs_client_factory=lambda _url: nullcontext(obs),
        version_runner_factory=lambda: ver_runner,
    )
    manager = CatalogManager(fixture_catalog_dir, overlay)
    obs.set_status("x86_64", "openssl", "succeeded")
    first = run(manager)
    assert len(first.streams) == 1 and not first.has_stage_error
    stage = first.streams[0]
    assert stage.rpm_spec and stage.rpm_spec.evaluated_packages == 1
    assert stage.rpm_spec.commit_result is not None
    assert stage.obs_build and stage.obs_build.updated_packages == 1
    assert stage.upstream_version and stage.upstream_version.updated_packages == 1
    assert stage.requires and stage.requires.updated_packages == 1

    obs.requests.clear()
    ver_runner.calls.clear()
    second = run(manager)
    assert not second.has_stage_error and second.revision == first.revision
    stage = second.streams[0]
    assert stage.rpm_spec and stage.rpm_spec.evaluated_packages == 0
    assert stage.rpm_spec.commit_result is None
    assert stage.obs_build and stage.obs_build.commit_result is None
    assert stage.upstream_version and stage.upstream_version.commit_result is None
    assert stage.requires and stage.requires.commit_result is None
    assert obs.requests == ["/build/openruyi/_result"]
    assert ver_runner.calls == []

    origin.rename(tmp_path / "origin-offline")
    obs.set_status("x86_64", "openssl", "failed")
    with closing(open_writer(db_path)) as writer:
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "curl",
                    capabilities=(CapabilitySpec("libssl.so.3", "requires_run", "rva23"),),
                ),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="curl",
                    domain="requires",
                    fact_state="ok",
                    fact_json="{}",
                    input_fingerprint="fp-req",
                    stale_after_sec=3600,
                    next_due_at=4_000_000_000,
                ),
            ),
        )
        enqueue_dirty_capabilities(writer, {("creek", "libssl.so.3", "rva23")}, 200)

    third = run(manager)
    assert third.has_stage_error and third.drained_dirty_packages == 1
    stage = third.streams[0]
    assert stage.rpm_spec is None and stage.rpm_spec_error
    assert stage.obs_build and stage.obs_build.updated_packages == 2
    assert stage.obs_build.commit_result is not None
    with closing(open_reader(db_path)) as reader:
        assert read_meta_state(reader).dirty_count == 0
        page = query_packages(reader, stream_id="creek", q="openssl", filters=EMPTY_FILTERS)
        assert page.items[0].source_state == "ok"
        assert page.items[0].build_state == "failed"
        curl_page = query_packages(reader, stream_id="creek", q="curl", filters=EMPTY_FILTERS)
        assert curl_page.items[0].requires_state == "unmet"

    with closing(open_writer(db_path)) as writer:
        enqueue_dirty_capabilities(writer, {("creek", "libssl.so.3", "rva23")}, 201)
    tick = run(manager, obs_status_only=True)
    assert not tick.has_stage_error and tick.drained_dirty_packages == 0
    assert tick.streams[0].requires is None
    with closing(open_reader(db_path)) as reader:
        assert reader.execute("SELECT COUNT(*) FROM dirty_capabilities").fetchone()[0] == 1

    # Matching Git HEAD is not a successful SPEC publication under new macros.
    obs.requests.clear()
    ver_runner.calls.clear()
    overlay.write_text(
        overlay.read_text(encoding="utf-8").replace(
            "spec_macro_packages = []", 'spec_macro_packages = ["macros"]'
        ),
        encoding="utf-8",
    )
    changed = CatalogManager(fixture_catalog_dir, overlay)
    stage = run(changed).streams[0]
    assert stage.rpm_spec_error and stage.obs_build is None and stage.obs_build_error
    assert stage.upstream_version is None and stage.upstream_version_error
    assert stage.requires is None and stage.requires_error
    with pytest.raises(StorageError, match="no published SPEC inventory"):
        run(changed, obs_status_only=True)
    assert obs.requests == [] and ver_runner.calls == []


def test_obs_tick_uses_published_inventory_and_skips_a_busy_writer(
    fixture_catalog_dir: Path,
    tmp_path: Path,
    obs: FakeObsServer,
    capsys: pytest.CaptureFixture[str],
) -> None:
    origin = tmp_path / "origin"
    _seed_origin(origin)
    db = tmp_path / "creek.db"
    overlay = tmp_path / "cli.toml"
    _write_test_overlay(overlay, db_path=db, data_dir=tmp_path / "data", git_origin=origin)
    manager = CatalogManager(fixture_catalog_dir, overlay)
    tick = partial(
        collect_once, obs_status_only=True, obs_client_factory=lambda _: nullcontext(obs)
    )
    with pytest.raises(StorageError, match="full collection first"):
        tick(manager)
    assert not db.exists() and not list(tmp_path.glob("*.collect.lock"))

    args = ["collect", "--catalog-dir", str(fixture_catalog_dir), "--overlay", str(overlay)]

    def during_full_pass(_path: str) -> None:
        obs.on_get = None
        assert main([*args, "--obs-status-only"]) == 75
        assert "collection in progress" in capsys.readouterr().err

    obs.on_get = during_full_pass
    first = collect_once(
        manager,
        sandbox_factory=_fixture_sandbox,
        obs_client_factory=lambda _: nullcontext(obs),
        version_runner_factory=_StubVersionRunner,
    )
    assert not first.has_stage_error and obs.on_get is None
    origin.rename(tmp_path / "offline")
    obs.requests.clear()
    obs.set_status("rva23", "openssl", "succeeded")
    stage = tick(manager).streams[0]
    assert not stage.has_stage_error
    assert stage.obs_build and stage.obs_build.updated_packages == 1
    assert stage.requires is None
    assert stage.rpm_spec is stage.upstream_version is stage.upstream_requirements is None
    assert obs.requests == ["/build/openruyi/_result"]

    with closing(open_reader(db)) as reader:
        before = read_meta_state(reader)
        overlay.write_text(
            overlay.read_text(encoding="utf-8").replace('"main"', '"other"'), encoding="utf-8"
        )
        with pytest.raises(StorageError):
            tick(CatalogManager(fixture_catalog_dir, overlay))
        assert read_meta_state(reader) == before
        assert len(obs.requests) == 1


def test_cli_distinguishes_build_failure_from_collection_failure(
    fixture_catalog_dir: Path,
    tmp_path: Path,
    obs: FakeObsServer,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    origin = tmp_path / "origin"
    overlay = tmp_path / "overlay.toml"
    _write_test_overlay(
        overlay, db_path=tmp_path / "cli.db", data_dir=tmp_path / "data", git_origin=origin
    )
    ver_runner = _StubVersionRunner()
    monkeypatch.setattr(
        collect,
        "collect_once",
        partial(
            collect_once,
            sandbox_factory=_fixture_sandbox,
            obs_client_factory=lambda _url: nullcontext(obs),
            version_runner_factory=lambda: ver_runner,
        ),
    )

    def invoke(code: int) -> dict[str, Any]:
        assert (
            main(["collect", "--catalog-dir", str(fixture_catalog_dir), "--overlay", str(overlay)])
            == code
        )
        captured = capsys.readouterr()
        assert "package_ids" not in captured.out and "commit_result" not in captured.out
        assert captured.err.startswith("error: [creek/") if code else not captured.err
        return json.loads(captured.out)["streams"][0]

    cold = invoke(1)
    assert cold["stream_id"] == "creek" and cold["rpm_spec_error"]
    assert cold["rpm_spec"] is None and cold["obs_build"] is None
    assert cold["upstream_version"] is None and cold["upstream_version_error"].startswith(
        "skipped:"
    )
    assert cold["requires"] is None and cold["requires_error"].startswith("skipped:")
    assert cold["obs_build_error"].startswith("skipped:") and obs.requests == []

    _seed_origin(origin)
    reported = invoke(0)
    assert reported["rpm_spec"]["committed"]
    assert reported["obs_build"]["updated_packages"] == 1
    assert reported["obs_build"]["failed_packages"] == 0
    assert reported["upstream_version"]["updated_packages"] == 1
    obs.fail_substrings.add("/_result")
    unavailable = invoke(1)
    assert unavailable["obs_build"]["failed_packages"] == 1
    assert unavailable["obs_build_error"] and not unavailable["rpm_spec_error"]

    obs.fail_substrings.clear()
    write_repo_files(origin, {"SPECS/openssl/openssl.spec": b"broken"})
    run_git(origin, "commit", "-qam", "Break SPEC")
    obs.requests.clear()
    broken = invoke(1)
    assert broken["rpm_spec"]["failed_packages"] == 1
    assert broken["obs_build"] is broken["upstream_version"] is broken["requires"] is None
    with pytest.raises(StorageError):
        collect_once(CatalogManager(fixture_catalog_dir, overlay), obs_status_only=True)
    assert not obs.requests
    pending = invoke(1)["rpm_spec"]
    assert pending["evaluated_packages"] == pending["skipped_fresh_packages"] == 0
    assert pending["retry_pending_packages"] == 1

    # A usable sibling keeps the stage available. Do not retry openssl ahead of its deadline.
    curl = fixture_spec_bytes({"default": {"name": "curl", "version": "8", "release": "1"}})
    write_repo_files(origin, {"SPECS/curl/curl.spec": curl})
    run_git(origin, "add", "-A")
    run_git(origin, "commit", "-qm", "Add curl")
    mixed = invoke(0)["rpm_spec"]
    assert mixed["evaluated_packages"] == mixed["retry_pending_packages"] == 1


def test_same_repo_shares_objects_not_branch_heads(
    fixture_catalog_dir: Path,
    tmp_path: Path,
    obs: FakeObsServer,
) -> None:
    origin = tmp_path / "origin"
    _seed_origin(origin)
    main_head = run_git(origin, "rev-parse", "HEAD")
    run_git(origin, "checkout", "-qb", "2027-lts")
    run_git(origin, "commit", "--allow-empty", "-qm", "LTS")
    lts = run_git(origin, "rev-parse", "HEAD")
    db = tmp_path / "multi.db"
    overlay = tmp_path / "overlay.toml"
    overlay.write_text(
        f'[runtime]\ndb_path="{db}"\ndata_dir="{tmp_path}"\n'
        + "".join(
            f'[streams.{sid}]\ngit_repo_url="{origin.as_uri()}"\n'
            'spec_macro_packages=[]\nobs_project="openruyi"\n'
            for sid in ("creek", "2027")
        ),
        encoding="utf-8",
    )
    ver_runner = _StubVersionRunner()
    report = collect_once(
        CatalogManager(fixture_catalog_dir, overlay),
        streams=["2027", "creek", "2027"],
        sandbox_factory=_fixture_sandbox,
        obs_client_factory=lambda _: nullcontext(obs),
        version_runner_factory=lambda: ver_runner,
    )
    assert not report.has_stage_error
    assert [r.stream_id for r in report.streams] == ["2027", "creek"]
    # Both streams' version tracks (openssl@3.0 and openssl) probed in one deduplicated batch.
    assert len(ver_runner.calls) == 1
    assert set(ver_runner.calls[0]) == {"openssl@3.0", "openssl"}
    assert len(list((tmp_path / "git").glob("*.git"))) == 1
    with closing(open_reader(db)) as reader:
        assert dict(reader.execute("SELECT stream_id, git_head_commit FROM streams")) == {
            "2027": lts,
            "creek": main_head,
        }


def test_obs_tick_runs_during_upstream_version_probe_and_both_publish(
    fixture_catalog_dir: Path,
    tmp_path: Path,
    obs: FakeObsServer,
) -> None:
    origin = tmp_path / "origin"
    _seed_origin(origin)
    db = tmp_path / "concurrent.db"
    overlay = tmp_path / "overlay.toml"
    _write_test_overlay(overlay, db_path=db, data_dir=tmp_path / "data", git_origin=origin)
    manager = CatalogManager(fixture_catalog_dir, overlay)

    tick_reports: list[Any] = []
    ver_runner = _StubVersionRunner()

    def run_obs_tick() -> None:
        ver_runner.on_probe = None
        obs.set_status("rva23", "openssl", "succeeded")
        tick_reports.append(
            collect_once(
                manager, obs_status_only=True, obs_client_factory=lambda _: nullcontext(obs)
            )
        )

    ver_runner.on_probe = run_obs_tick
    full = collect_once(
        manager,
        sandbox_factory=_fixture_sandbox,
        obs_client_factory=lambda _: nullcontext(obs),
        version_runner_factory=lambda: ver_runner,
    )
    assert not full.has_stage_error
    assert len(tick_reports) == 1 and not tick_reports[0].has_stage_error
    assert tick_reports[0].streams[0].obs_build.updated_packages == 1
    ver = full.streams[0].upstream_version
    assert ver is not None and ver.updated_packages == 1
    with closing(open_reader(db)) as reader:
        page = query_packages(reader, stream_id="creek", filters=EMPTY_FILTERS)
        row = page.items[0]
        rva23 = reader.execute(
            "SELECT build_state FROM package_builds WHERE pkg_id = ? AND target_id = 'rva23'",
            (row.pkg_id,),
        ).fetchone()[0]
        assert rva23 == "succeeded"
        assert row.version_state == "outdated"

    # Mutating version inputs during a probe still aborts stale publication cleanly.
    ver_runner.versions["openssl"] = "3.5.0"

    def mutate_version_input() -> None:
        ver_runner.on_probe = None
        with closing(open_writer(db)) as writer:
            commit_package_batch(
                writer,
                sources=(PackageSourceWrite("creek", "openssl", packaged_version="3.4.0"),),
            )

    ver_runner.on_probe = mutate_version_input
    with closing(open_writer(db)) as writer:
        writer.execute(
            "UPDATE upstream_evidence SET next_due_at = 0 WHERE domain = 'upstream_version'"
        )
    stale = collect_once(
        manager,
        sandbox_factory=_fixture_sandbox,
        obs_client_factory=lambda _: nullcontext(obs),
        version_runner_factory=lambda: ver_runner,
    )
    assert stale.streams[0].upstream_version_error
    assert "changed during collection" in stale.streams[0].upstream_version_error
