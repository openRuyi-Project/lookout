# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Integration tests for upstream_version track deduplication, backoff, and NvcheckerRunner."""

import json
import sqlite3
import sys
from collections.abc import Mapping
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from unittest.mock import patch

import pytest

from lookout.config import (
    CatalogManager,
    ResolvedCatalog,
    ScalarValue,
    SecretToken,
    VersionTrack,
    atomic_write_bytes,
)
from lookout.config.versions import parse_versions
from lookout.domains.monitoring import advisory
from lookout.domains.monitoring.inventory import load_inventory
from lookout.domains.monitoring.models import resource_key
from lookout.domains.rpm_spec.models import SPEC_DOMAIN_ID, SpecFact, SpecFileRef, encode_spec_fact
from lookout.domains.upstream_version.collector import (
    NvcheckerRunner,
    TrackProbeOutcome,
    VersionCollectError,
    VersionScheduleConfig,
    collect_upstream_versions,
)
from lookout.domains.upstream_version.models import (
    VERSION_DOMAIN_ID,
    TrackProbeEvidence,
    UpstreamVersionFact,
    decode_upstream_version_fact,
    encode_track_probe_evidence,
)
from lookout.kernel import (
    EMPTY_FILTERS,
    FilterQuery,
    ObservationWrite,
    PackageSourceWrite,
    SpecInventory,
    UpstreamEvidenceWrite,
    commit_package_batch,
    commit_upstream_evidence,
    open_writer,
    query_packages,
    read_meta_state,
    sync_catalog_streams,
)
from tests.domains.advisory_test import Replay

_SCHEDULE = VersionScheduleConfig(
    stale_after_sec=3600,
    poll_interval_sec=1800,
    retry_base_sec=120,
    retry_max_sec=1200,
)


class FakeTrackRunner:
    """In-memory deterministic TrackRunner recording probed track batches."""

    def __init__(self) -> None:
        self.responses: dict[str, str | tuple[str, str]] = {}
        self.errors: dict[str, str] = {}
        self.calls: list[tuple[str, ...]] = []

    def probe_tracks(
        self,
        tracks: Mapping[str, VersionTrack],
        *,
        track_options: Mapping[str, ScalarValue],
        github_token: SecretToken | None = None,
    ) -> dict[str, TrackProbeOutcome]:
        del track_options, github_token
        self.calls.append(tuple(tracks))
        out: dict[str, TrackProbeOutcome] = {}
        for tid, track in tracks.items():
            if tid in self.errors:
                out[tid] = TrackProbeOutcome(error=self.errors[tid])
            elif tid in self.responses:
                val = self.responses[tid]
                ver, rev = val if isinstance(val, tuple) else (val, None)
                out[tid] = TrackProbeOutcome(
                    evidence=TrackProbeEvidence(tid, track.source, track.fingerprint, ver, rev)
                )
            else:
                out[tid] = TrackProbeOutcome(error="nvchecker no matching version")
        return out


def _seed_stream_specs(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream_id: str,
    head: str,
    packages: list[tuple[str, str, str | None]],
    *,
    now: int,
) -> None:
    sources: list[PackageSourceWrite] = []
    obs: list[ObservationWrite] = []
    for idx, (name, ver, src0) in enumerate(packages, start=1):
        sources.append(
            PackageSourceWrite(
                stream_id,
                name,
                spec_commit=head,
                packaged_version=ver,
                packaged_release="1",
                capabilities=(),
            )
        )
        spec_fact = SpecFact(
            spec_path=f"SPECS/{name}/{name}.spec",
            spec_sha256=f"{idx:064x}",
            spec_commit=head,
            name=name,
            version=ver,
            release="1",
            summary=name,
            license="MulanPSL-2.0",
            url=None,
            description=None,
            buildsystem="cmake",
            go_module=None,
            sources=(SpecFileRef(0, src0),) if src0 else (),
            subpackages=(),
            patch_cves=(),
            changelog_cves=(),
            lockfiles=(),
            vendor_artifacts=(),
            bundled_provides=(),
            targets=MappingProxyType({}),
        )
        obs.append(
            ObservationWrite.fresh(
                stream_id=stream_id,
                name=name,
                domain=SPEC_DOMAIN_ID,
                fact_state="ok",
                fact_json=encode_spec_fact(spec_fact),
                input_fingerprint=f"spec-fp-{stream_id}-{name}-{ver}",
                stale_after_sec=86400,
                next_due_at=now + 3600,
            )
        )
    commit_package_batch(
        conn,
        sources=sources,
        observations=obs,
        publication=SpecInventory(
            stream_id=stream_id,
            catalog=catalog,
            previous_head=None,
            head=head,
            names=frozenset(name for name, _, _ in packages),
        ),
        now=now,
    )


def _read_version_fact(
    conn: sqlite3.Connection, stream_id: str, name: str
) -> UpstreamVersionFact | None:
    row = conn.execute(
        """
        SELECT f.fact_json FROM observation_facts AS f
        JOIN packages AS p ON p.pkg_id = f.pkg_id
        WHERE p.stream_id = ? AND p.name = ? AND f.domain = ?
        """,
        (stream_id, name, VERSION_DOMAIN_ID),
    ).fetchone()
    return decode_upstream_version_fact(row[0], expected_name=name) if row else None


def test_multi_branch_dedup_explicit_series_tracks_and_zero_cost_second_pass(
    fixture_catalog: ResolvedCatalog,
    tmp_path: Path,
) -> None:
    runner = FakeTrackRunner()
    runner.responses.update(
        {
            "openssl": "3.4.0",
            "openssl@3.0": "3.0.15",
            "python-msgspec": "0.19.0",
            "avahi": "0.8",
        }
    )

    with closing(open_writer(tmp_path / "versions.sqlite3", now=100)) as writer:
        sync_catalog_streams(writer, fixture_catalog, now=100)
        _seed_stream_specs(
            writer,
            fixture_catalog,
            "creek",
            "a" * 40,
            [
                ("openssl", "3.3.2", None),
                ("python-msgspec", "0.18.6", None),
                ("avahi", "0.8", None),
                ("opensbi", "1.5", None),
            ],
            now=105,
        )
        _seed_stream_specs(
            writer,
            fixture_catalog,
            "2027",
            "b" * 40,
            [
                ("openssl", "3.0.15", None),
                ("python-msgspec", "0.18.6", None),
            ],
            now=106,
        )

        summaries = collect_upstream_versions(
            writer, fixture_catalog, runner, schedule=_SCHEDULE, now=110
        )
        assert len(runner.calls) == 1
        # Shared python-msgspec track is probed once across creek and 2027.
        assert set(runner.calls[0]) == {"openssl", "openssl@3.0", "python-msgspec", "avahi"}
        assert summaries["creek"].probed_tracks == 3
        assert summaries["2027"].probed_tracks == 2
        assert summaries["creek"].updated_packages == 3
        assert summaries["creek"].inactive_packages == 1
        assert summaries["2027"].updated_packages == 2

        creek_outdated = query_packages(
            writer,
            stream_id="creek",
            filters=FilterQuery.from_select_params(("version=outdated",)),
            now=110,
        )
        assert {r.name for r in creek_outdated.items} == {"openssl", "python-msgspec"}
        lts_current = query_packages(
            writer,
            stream_id="2027",
            filters=FilterQuery.from_select_params(("version=current",)),
            now=110,
        )
        assert [r.name for r in lts_current.items] == ["openssl"]

        # FTS5 upstream_id indexing matches upstream repository coordinate.
        fts_ssl = query_packages(
            writer, stream_id="creek", q="openssl/openssl", filters=EMPTY_FILTERS, now=110
        )
        assert [r.name for r in fts_ssl.items] == ["openssl"]

        avahi_fact = _read_version_fact(writer, "creek", "avahi")
        assert avahi_fact is not None
        assert avahi_fact.fact_state == "not_applicable"
        assert avahi_fact.watches[0].version == "0.8"

        # Immediate second pass makes 0 probes and 0 database commits.
        rev_before = read_meta_state(writer).revision
        runner.calls.clear()
        second = collect_upstream_versions(
            writer, fixture_catalog, runner, schedule=_SCHEDULE, now=120
        )
        assert runner.calls == []
        assert second["creek"].probed_tracks == 0
        assert second["creek"].skipped_fresh_packages == 3
        assert second["creek"].inactive_packages == 1
        assert second["creek"].commit_result is None
        assert read_meta_state(writer).revision == rev_before


def test_release_watch_never_rebinds_packaged_git_tag(
    shipped_catalog: ResolvedCatalog, tmp_path: Path,
) -> None:
    name = "go-github-pion-stun"
    repo = "https://github.com/pion/stun"
    assert not shipped_catalog.policy_for(name, "2027").watch
    runner = FakeTrackRunner()
    runner.responses[name + "@release"] = "0.6.2"
    with closing(open_writer(tmp_path / "watch.sqlite3", now=100)) as db:
        sync_catalog_streams(db, shipped_catalog, now=100)
        _seed_stream_specs(
            db, shipped_catalog, "creek", "a" * 40,
            [(name, "0.6.1", f"{repo}/archive/v0.6.1.tar.gz")], now=100,
        )
        collect_upstream_versions(db, shipped_catalog, runner, stream_ids=("creek",), now=110)
        fact = _read_version_fact(db, "creek", name)
        assert fact and fact.watches[0].version == "0.6.2" and fact.latest_version is None
        subject = load_inventory(db, shipped_catalog, "creek", 111).entries[name].subject
        assert subject.candidate is None
        finding = dict(advisory.scan([subject], Replay({"results": [{}]})))[name]
        assert finding.query == ("GIT", repo, "v0.6.1")


def test_backoff_retains_same_source_clears_rebound_source_and_handles_track_deletion(
    fixture_catalog_dir: Path,
    tmp_path: Path,
) -> None:
    overlay = tmp_path / "overlay.toml"
    atomic_write_bytes(overlay, b"")
    manager = CatalogManager(fixture_catalog_dir, overlay)
    runner = FakeTrackRunner()
    runner.responses.update({"openssl": "3.4.0", "glibc": "2.40"})
    runner.errors["glibc@commits"] = "nvchecker HTTP 503"

    with closing(open_writer(tmp_path / "lifecycle.sqlite3", now=100)) as writer:
        sync_catalog_streams(writer, manager.current, now=100)
        _seed_stream_specs(
            writer,
            manager.current,
            "creek",
            "c" * 40,
            [("openssl", "3.3.2", None), ("glibc", "2.39", None)],
            now=105,
        )

        # Changing only __config__.http_timeout later must not re-probe fresh openssl.
        r1 = collect_upstream_versions(
            writer, manager.current, runner, stream_ids=("creek",), schedule=_SCHEDULE, now=110
        )["creek"]
        assert r1.updated_packages == 2 and r1.failed_packages == 0 and r1.degraded_packages == 1
        release = _read_version_fact(writer, "creek", "glibc")
        assert release and release.fact_state == "unknown" and release.watches[0].version == "2.40"

        # The commit is in backoff, but the independent release is still usable.
        runner.calls.clear()
        r2 = collect_upstream_versions(
            writer, manager.current, runner, stream_ids=("creek",), schedule=_SCHEDULE, now=150
        )["creek"]
        assert runner.calls == []
        assert r2.degraded_packages == 1 and r2.skipped_fresh_packages == 1
        assert r2.commit_result is None

        # Editing only __config__.http_timeout does not invalidate fresh openssl track evidence.
        atomic_write_bytes(overlay, b"[versions.__config__]\nhttp_timeout = 120\n")
        manager.reload_if_changed()
        sync_catalog_streams(writer, manager.current, now=160)
        r_cfg = collect_upstream_versions(
            writer, manager.current, runner, stream_ids=("creek",), schedule=_SCHEDULE, now=160
        )["creek"]
        assert runner.calls == []
        assert r_cfg.skipped_fresh_packages == 1 and r_cfg.degraded_packages == 1

        # Same-source transient failure on openssl retains last-known-good 3.4.0 fact.
        runner.errors["openssl"] = "nvchecker rate limited"
        r3 = collect_upstream_versions(
            writer, manager.current, runner, stream_ids=("creek",), schedule=_SCHEDULE, now=2000
        )["creek"]
        assert r3.failed_packages == 1 and r3.degraded_packages == 1
        retained_ssl = _read_version_fact(writer, "creek", "openssl")
        assert retained_ssl is not None and retained_ssl.latest_version == "3.4.0"

        # Rebinding openssl to a different GitHub repo while failing must NOT retain old 3.4.0.
        atomic_write_bytes(
            overlay,
            b'[versions]\n"glibc@commits" = false\n'
            b'openssl = { source = "github", github = "fork/openssl", prefix = "openssl-" }\n',
        )
        manager.reload_if_changed()
        sync_catalog_streams(writer, manager.current, now=2010)
        r4 = collect_upstream_versions(
            writer, manager.current, runner, stream_ids=("creek",), schedule=_SCHEDULE, now=2010
        )["creek"]
        assert r4.failed_packages == 1 and r4.updated_packages == 1
        assert _read_version_fact(writer, "creek", "openssl") is None
        # Deleting glibc@commits moves glibc to untracked while watch=["glibc"] stays live.
        glibc_fact = _read_version_fact(writer, "creek", "glibc")
        assert glibc_fact is not None
        assert glibc_fact.fact_state == "untracked"
        assert glibc_fact.watches[0].version == "2.40"


def test_nvchecker_subprocess_runner_scrubs_secrets_blocks_cmd_and_ignores_up_to_date_verdict(
    tmp_path: Path,
) -> None:
    canary = "ghp_SUPER_SECRET_CANARY_TOKEN_777"
    fake_bin = tmp_path / "fake-nvchecker"
    dump_seen = tmp_path / "seen.json"
    fake_bin.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, sys, tomllib\n"
        "cfg_path = pathlib.Path(sys.argv[sys.argv.index('-c') + 1])\n"
        "cfg = tomllib.loads(cfg_path.read_text('utf-8'))\n"
        "keyfile = cfg.get('__config__', {}).get('keyfile')\n"
        "keys = tomllib.loads(pathlib.Path(keyfile).read_text('utf-8')) if keyfile else None\n"
        "seen = {'tracks': [k for k in cfg if k != '__config__'], 'keys': keys}\n"
        f"pathlib.Path({str(dump_seen)!r}).write_text(json.dumps(seen), 'utf-8')\n"
        # Emit 'up-to-date' to prove Lookout still compares 3.3.2 < 3.4.0 independently.
        "print(json.dumps({'name': 'openssl', 'event': 'up-to-date', 'version': '3.4.0'}))\n"
        "err = {'name': 'broken', 'level': 'error', "
        f"'error': 'rate limited with {canary}'}}\n"
        "print(json.dumps(err))\n"
        "raise SystemExit(3)\n",
        encoding="utf-8",
    )
    fake_bin.chmod(0o755)

    tracks = {
        "openssl": VersionTrack(
            "openssl", "github", MappingProxyType({"github": "openssl/openssl"})
        ),
        "broken": VersionTrack("broken", "pypi", MappingProxyType({"pypi": "broken"})),
        "evil": VersionTrack("evil", "cmd", MappingProxyType({"cmd": "id"})),
    }
    runner = NvcheckerRunner(nvchecker_bin=str(fake_bin), timeout_sec=15.0)
    outcomes = runner.probe_tracks(
        tracks,
        track_options={"max_concurrency": 4, "oldver": "leak.json"},
        github_token=SecretToken(canary),
    )

    assert outcomes["evil"].error == "unsupported nvchecker track source"
    assert outcomes["openssl"].evidence is not None
    assert outcomes["openssl"].evidence.version == "3.4.0"
    assert outcomes["broken"].error == "nvchecker rate limited"
    assert canary not in (outcomes["broken"].error or "")

    recorded = json.loads(dump_seen.read_text(encoding="utf-8"))
    assert recorded["tracks"] == ["openssl", "broken"]
    assert recorded["keys"] == {"keys": {"github.com": canary}}
    assert list(tmp_path.glob("lookout-nv-*")) == []


def test_watch_renewal_outage_and_recovery(
    fixture_catalog: ResolvedCatalog, tmp_path: Path
) -> None:
    runner = FakeTrackRunner()
    runner.responses["avahi"] = "0.8"
    with closing(open_writer(tmp_path / "watch.sqlite3")) as db:
        sync_catalog_streams(db, fixture_catalog)
        _seed_stream_specs(db, fixture_catalog, "creek", "a" * 40, [("avahi", "0.7", None)], now=10)

        def run(ts: int) -> tuple[int, int, int]:
            r = collect_upstream_versions(db, fixture_catalog, runner, schedule=_SCHEDULE, now=ts)[
                "creek"
            ]
            return r.failed_packages, r.retry_pending_packages, r.degraded_packages

        assert run(100) == run(1900) == (0, 0, 0)
        fact = _read_version_fact(db, "creek", "avahi")
        assert fact and fact.watches[0].observed_at == 100 and fact.watches[0].stale_at == 5500
        runner.errors["avahi"] = "offline"
        assert run(3700) == (1, 0, 0)
        rev = read_meta_state(db).revision
        assert run(3701) == (0, 1, 0)
        assert read_meta_state(db).revision == rev
        row = db.execute(
            "SELECT observed_at,stale_at FROM observation_checks WHERE domain = ?",
            (VERSION_DOMAIN_ID,),
        ).fetchone()
        assert tuple(row) == (1900, 5500)
        runner.errors.clear()
        assert run(3820) == (0, 0, 0)
        recovered = _read_version_fact(db, "creek", "avahi")
        assert recovered and recovered.watches[0].stale_at == 7420


def test_catalog_change_during_probe_cannot_publish_old_results(
    fixture_catalog_dir: Path, tmp_path: Path
) -> None:
    overlay = tmp_path / "lookout.toml"
    overlay.write_text("", encoding="utf-8")
    manager = CatalogManager(fixture_catalog_dir, overlay)
    catalog = manager.current
    runner = FakeTrackRunner()
    with closing(open_writer(tmp_path / "source.sqlite3")) as db:
        sync_catalog_streams(db, catalog)
        _seed_stream_specs(db, catalog, "creek", "a" * 40, [("openssl", "3.0", None)], now=10)
        track = catalog.tracks["openssl"]
        ev = TrackProbeEvidence("openssl", track.source, track.fingerprint, "3.1")

        def rebind(*args: object, **kwargs: object) -> dict[str, TrackProbeOutcome]:
            assert not db.in_transaction
            overlay.write_text('[streams.creek]\ndisplay_name="replacement"\n', encoding="utf-8")
            manager.reload_if_changed()
            sync_catalog_streams(db, manager.current)
            return {"openssl": TrackProbeOutcome(evidence=ev)}

        with (
            patch.object(runner, "probe_tracks", side_effect=rebind),
            pytest.raises(VersionCollectError, match="changed"),
        ):
            collect_upstream_versions(db, catalog, runner, now=20)
        assert not db.execute("SELECT 1 FROM upstream_evidence").fetchone()
        assert _read_version_fact(db, "creek", "openssl") is None
        assert not runner.calls


def test_same_commit_inventory_change_invalidates_comparison_not_probe(
    fixture_catalog: ResolvedCatalog, tmp_path: Path
) -> None:
    runner = FakeTrackRunner()
    runner.responses["openssl"] = "3.1"
    head = "a" * 40
    with closing(open_writer(tmp_path / "inventory.db")) as db:
        sync_catalog_streams(db, fixture_catalog)
        _seed_stream_specs(db, fixture_catalog, "creek", head, [("openssl", "3.0", None)], now=10)
        collect_upstream_versions(db, fixture_catalog, runner, now=20)
        first = _read_version_fact(db, "creek", "openssl")
        assert first and first.fact_state == "outdated"
        # The same Git head does not authorize comparing against the previous RPM version.
        for ts, version, expected in [(21, "3.2", "unknown"), (23, "3.0", "outdated")]:
            source = PackageSourceWrite(
                "creek", "openssl", spec_commit=head, packaged_version=version
            )
            commit_package_batch(db, sources=[source], now=ts)
            collect_upstream_versions(db, fixture_catalog, runner, now=ts + 1)
            fact = _read_version_fact(db, "creek", "openssl")
            assert fact and fact.fact_state == expected and fact.latest_version == "3.1"
            assert len(runner.calls) == 1


@pytest.mark.parametrize("field", ["name", "spec_commit", "version"])
def test_mismatched_spec_preserves_upstream_version_without_comparing(
    fixture_catalog: ResolvedCatalog, tmp_path: Path, field: str
) -> None:
    runner = FakeTrackRunner()
    runner.responses["openssl"] = "3.1"
    with closing(open_writer(tmp_path / "stale.db")) as db:
        sync_catalog_streams(db, fixture_catalog)
        _seed_stream_specs(
            db, fixture_catalog, "creek", "a" * 40, [("openssl", "3.0", None)], now=10
        )
        db.execute(
            "UPDATE observation_facts SET fact_json=json_set(fact_json, ?, 'other') "
            "WHERE domain='rpm_spec'",
            (f"$.{field}",),
        )
        collect_upstream_versions(db, fixture_catalog, runner, now=20)
        fact = _read_version_fact(db, "creek", "openssl")
        assert fact and fact.fact_state == "unknown" and fact.latest_version == "3.1"
        assert fact.spec_commit is None and fact.packaged_version is None


def test_invalid_track_results_are_isolated(
    fixture_catalog: ResolvedCatalog, tmp_path: Path
) -> None:
    runner = FakeTrackRunner()
    with closing(open_writer(tmp_path / "invalid.sqlite3")) as db:
        sync_catalog_streams(db, fixture_catalog)
        _seed_stream_specs(
            db,
            fixture_catalog,
            "creek",
            "a" * 40,
            [("openssl", "3.0", None), ("avahi", "0.8", None), ("python-msgspec", "1", None)],
            now=10,
        )
        track = fixture_catalog.tracks["openssl"]
        ev = TrackProbeEvidence("openssl", track.source, track.fingerprint, "3.1")
        outcomes = {
            "openssl": TrackProbeOutcome(evidence=ev),
            "avahi": TrackProbeOutcome(evidence=replace(ev, track_id="avahi")),
        }
        with patch.object(runner, "probe_tracks", return_value=outcomes):
            r = collect_upstream_versions(db, fixture_catalog, runner, now=20)["creek"]
        assert r.updated_packages == 1 and r.failed_packages == 2
        fact = _read_version_fact(db, "creek", "openssl")
        assert fact and fact.latest_version == "3.1"
        assert _read_version_fact(db, "creek", "avahi") is None
        assert _read_version_fact(db, "creek", "python-msgspec") is None


def test_failed_retry_does_not_erase_a_successful_watch(
    fixture_catalog: ResolvedCatalog, tmp_path: Path
) -> None:
    runner = FakeTrackRunner()
    runner.responses["glibc"] = "2.40"
    runner.errors["glibc@commits"] = "offline"
    with closing(open_writer(tmp_path / "partial.sqlite3")) as db:
        sync_catalog_streams(db, fixture_catalog)
        _seed_stream_specs(
            db, fixture_catalog, "creek", "a" * 40, [("glibc", "2.39", None)], now=105
        )
        collect_upstream_versions(db, fixture_catalog, runner, schedule=_SCHEDULE, now=110)
        runner.errors["glibc"] = "offline"
        report = collect_upstream_versions(
            db, fixture_catalog, runner, schedule=_SCHEDULE, now=2000
        )
        assert report["creek"].failed_packages == 1
        fact = _read_version_fact(db, "creek", "glibc")
        assert fact and fact.watches[0].version == "2.40"
        assert fact.watches[0].stale_at == 3710
        runner.errors.clear()
        runner.responses["glibc@commits"] = ("2026-12-01", "d" * 40)
        recovered = collect_upstream_versions(
            db, fixture_catalog, runner, schedule=_SCHEDULE, now=2300
        )
        assert recovered["creek"].updated_packages == 1
        assert recovered["creek"].degraded_packages == 0


def test_spec_heartbeat_extends_only_the_joint_comparison_deadline(
    fixture_catalog: ResolvedCatalog, tmp_path: Path
) -> None:
    runner = FakeTrackRunner()
    runner.responses["openssl"] = "3.5"
    with closing(open_writer(tmp_path / "renewal.sqlite3")) as db:
        sync_catalog_streams(db, fixture_catalog)
        _seed_stream_specs(
            db, fixture_catalog, "creek", "a" * 40, [("openssl", "3.5", None)], now=105
        )
        collect_upstream_versions(db, fixture_catalog, runner, schedule=_SCHEDULE, now=86495)
        deadline = "SELECT stale_at FROM observation_checks WHERE domain = ?"
        assert db.execute(deadline, (VERSION_DOMAIN_ID,)).fetchone()[0] == 86505
        renewal = ObservationWrite.revalidated(
            stream_id="creek",
            name="openssl",
            domain=SPEC_DOMAIN_ID,
            input_fingerprint="spec-fp-creek-openssl-3.5",
            stale_after_sec=86400,
            next_due_at=90099,
        )
        commit_package_batch(db, observations=[renewal], now=86499)
        report = collect_upstream_versions(
            db, fixture_catalog, runner, schedule=_SCHEDULE, now=86499
        )
        assert len(runner.calls) == 1
        assert report["creek"].revalidated_packages == 1
        assert db.execute(deadline, (VERSION_DOMAIN_ID,)).fetchone()[0] == 90095


def _cargo_inventory(db: sqlite3.Connection, catalog: ResolvedCatalog) -> ResolvedCatalog:
    tracks, _ = parse_versions(
        {f"rust-syn-{n}": {"source": "crates_index", "cratesio": "syn", "series": n}
         for n in ("1", "2")},
        "versions.toml",
    )
    catalog = replace(catalog, tracks=tracks)
    sync_catalog_streams(db, catalog, now=100)
    _seed_stream_specs(
        db, catalog, "creek", "a" * 40,
        [(f"rust-syn-{n}", f"{n}.0.0", f"https://static.crates.io/crates/syn/{n}.0.0/download")
         for n in (1, 2)],
        now=105,
    )
    return catalog


def _cargo_index(*, extra: str = "", fingerprint: str | None = None) -> UpstreamEvidenceWrite:
    key = resource_key("index.crates.io", "https://index.crates.io/3/s/syn")
    document = "\n".join(
        json.dumps({"name": "syn", "vers": version, "yanked": version == "2.1.0"})
        for version in ("1.10.0+meta", "1.9.0", "2.0.0", "2.1.0", "2.2.0-rc.1")
    )
    return UpstreamEvidenceWrite.fresh(
        domain="monitor_http", subject_key=key, input_fingerprint=fingerprint or key,
        evidence_json=json.dumps(document + extra), stale_after_sec=90, next_due_at=200,
    )


def test_cargo_lines_share_only_the_original_registry_lease(
    fixture_catalog: ResolvedCatalog, tmp_path: Path
) -> None:
    runner = FakeTrackRunner()
    with closing(open_writer(tmp_path / "index.sqlite3")) as db:
        catalog = _cargo_inventory(db, fixture_catalog)
        commit_upstream_evidence(db, [_cargo_index()], now=110)
        report = collect_upstream_versions(db, catalog, runner, now=150)["creek"]
        assert report.probed_tracks == 0 and not runner.calls
        one = _read_version_fact(db, "creek", "rust-syn-1")
        two = _read_version_fact(db, "creek", "rust-syn-2")
        assert one and (one.latest_version, one.fact_state) == ("1.10.0", "outdated")
        assert two and (two.latest_version, two.fact_state) == ("2.0.0", "current")
        assert [tuple(r) for r in db.execute(
            "SELECT domain, checked_at FROM upstream_evidence"
        )] == [("monitor_http", 110)]
        assert {r[0] for r in db.execute(
            "SELECT stale_at FROM observation_checks WHERE domain=?", (VERSION_DOMAIN_ID,)
        )} == {200}

        # Failure at expiry starts track backoff. A new registry document cannot cancel it.
        assert collect_upstream_versions(db, catalog, runner, now=200)["creek"].failed_packages == 2
        renewal = replace(_cargo_index(), stale_after_sec=600, next_due_at=850)
        commit_upstream_evidence(db, [renewal], now=210)
        retry = collect_upstream_versions(db, catalog, runner, now=220)["creek"]
        assert retry.retry_pending_packages == 2 and len(runner.calls) == 1
        recovered = collect_upstream_versions(db, catalog, runner, now=500)["creek"]
        assert recovered.updated_packages == 2 and len(runner.calls) == 1
        repeat = collect_upstream_versions(db, catalog, runner, now=501)["creek"]
        assert repeat.commit_result is None


@pytest.mark.parametrize("index", [
    _cargo_index(fingerprint="different"),
    _cargo_index(extra='\n{"name":"syn","vers":"2.0.0+other","yanked":0}'),
    _cargo_index(extra='\n{"name":"syn","vers":"invalid","yanked":false}'),
    _cargo_index(extra='\n{"name":"other","vers":"1.99.0","yanked":false}'),
    _cargo_index(extra='\n{"name":"syn","vers":"2.0.0","yanked":true}'),
])
def test_untrusted_index_falls_back_to_track_probes(
    fixture_catalog: ResolvedCatalog, tmp_path: Path, index: UpstreamEvidenceWrite
) -> None:
    runner = FakeTrackRunner()
    runner.responses.update({"rust-syn-1": "1.0.0", "rust-syn-2": "2.0.1"})
    with closing(open_writer(tmp_path / "index.sqlite3")) as db:
        catalog = _cargo_inventory(db, fixture_catalog)
        commit_upstream_evidence(db, [index], now=110)
        report = collect_upstream_versions(db, catalog, runner, now=150)["creek"]
        assert report.probed_tracks == report.updated_packages == 2
        assert runner.calls == [("rust-syn-1", "rust-syn-2")]


@pytest.mark.parametrize(("sibling", "withdrawn", "retry"), [
    ("2.0.1+other", True, False),
    ("1.9.0+other", False, False),  # Older than 1.10.0 in the same line.
    ("2.0.1+other", False, True),   # A tied head cannot fall back to an older release.
])
def test_only_an_ambiguous_cargo_winner_needs_an_independent_probe(
    fixture_catalog: ResolvedCatalog, tmp_path: Path, sibling: str, withdrawn: bool, retry: bool,
) -> None:
    runner = FakeTrackRunner()
    extra = '\n{"name":"syn","vers":"2.0.1","yanked":false}'
    extra += "\n" + json.dumps({"name": "syn", "vers": sibling, "yanked": withdrawn})
    with closing(open_writer(tmp_path / "index.sqlite3")) as db:
        catalog = _cargo_inventory(db, fixture_catalog)
        commit_upstream_evidence(db, [_cargo_index(extra=extra)], now=110)
        report = collect_upstream_versions(db, catalog, runner, now=150)["creek"]
        assert runner.calls == ([("rust-syn-2",)] if retry else [])
        assert report.failed_packages == int(retry)
        one = _read_version_fact(db, "creek", "rust-syn-1")
        assert one and one.latest_version == "1.10.0"


def test_cross_series_cache_is_refetched_and_cross_series_response_is_rejected(
    fixture_catalog: ResolvedCatalog, tmp_path: Path
) -> None:
    runner = FakeTrackRunner()
    runner.responses.update({"rust-syn-1": "1.2.0", "rust-syn-2": "1.8.0"})
    with closing(open_writer(tmp_path / "lines.db")) as db:
        catalog = _cargo_inventory(db, fixture_catalog)
        track = catalog.tracks["rust-syn-1"]
        wrong = TrackProbeEvidence(track.track_id, track.source, track.fingerprint, "2.1.0")
        cached = UpstreamEvidenceWrite.fresh(
            domain=VERSION_DOMAIN_ID, subject_key=track.track_id,
            input_fingerprint=track.fingerprint, evidence_json=encode_track_probe_evidence(wrong),
            stale_after_sec=3600, next_due_at=1000,
        )
        commit_upstream_evidence(db, [cached], now=110)
        report = collect_upstream_versions(db, catalog, runner, now=115)["creek"]
        assert report.probed_tracks == 2 and report.failed_packages == 1
        good = _read_version_fact(db, "creek", "rust-syn-1")
        assert good and good.latest_version == "1.2.0"
        assert _read_version_fact(db, "creek", "rust-syn-2") is None


def test_watch_backoff_does_not_freeze_comparison_deadline(
    fixture_catalog: ResolvedCatalog, tmp_path: Path
) -> None:
    runner = FakeTrackRunner()
    runner.responses["glibc@commits"] = ("2026-12-01", "d" * 40)
    runner.errors["glibc"] = "offline"
    with closing(open_writer(tmp_path / "lease.db")) as db:
        sync_catalog_streams(db, fixture_catalog)
        _seed_stream_specs(
            db, fixture_catalog, "creek", "a" * 40, [("glibc", "2.39", None)], now=105
        )
        collect_upstream_versions(db, fixture_catalog, runner, now=110)
        shorter = ObservationWrite.revalidated(
            stream_id="creek", name="glibc", domain=SPEC_DOMAIN_ID,
            input_fingerprint="spec-fp-creek-glibc-2.39", stale_after_sec=20, next_due_at=140,
        )
        commit_package_batch(db, observations=[shorter], now=120)
        report = collect_upstream_versions(db, fixture_catalog, runner, now=121)["creek"]
        assert report.degraded_packages == 1 and report.probed_tracks == 0
        assert db.execute(
            "SELECT stale_at FROM observation_checks WHERE domain=?", (VERSION_DOMAIN_ID,)
        ).fetchone()[0] == 140
