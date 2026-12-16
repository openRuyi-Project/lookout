# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""End-to-end HTTP, SSR/htmx, OpenAPI, RFC 9457, and staleness-aware ETag contract tests."""

import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from djlint.lint import linter as djlint_linter
from djlint.settings import Config as DjlintConfig
from fastapi.testclient import TestClient

from lookout.config import CatalogManager, ResolvedCatalog, StreamConfig, atomic_write_bytes
from lookout.config.catalog import assemble_resolved_catalog
from lookout.config.streams import BuildTarget
from lookout.domains.obs_build._evidence import (
    ObsSourceEntry,
    ProjectMetadataSnapshot,
    compute_history_fingerprint,
    compute_meta_fingerprint,
    encode_metadata,
    history_subject_key,
    meta_subject_key,
)
from lookout.domains.obs_build.models import (
    ObsBuildFact,
    ObsFlavorBuild,
    ObsLastSuccess,
    ObsTargetBuild,
    encode_obs_build_fact,
)
from lookout.domains.requires.models import (
    REQUIRES_DOMAIN_ID,
    RequiresFact,
    TargetRequiresSummary,
    UnknownRequirement,
    UnmetRequirement,
    encode_requires_fact,
)
from lookout.domains.rpm_spec.models import (
    SpecFact,
    SpecFileRef,
    TargetSpecSummary,
    encode_spec_fact,
)
from lookout.domains.upstream_version.models import (
    VERSION_DOMAIN_ID,
    SourceRevisionEvidence,
    UpstreamVersionFact,
    WatchedTrackFact,
    encode_upstream_version_fact,
)
from lookout.kernel import (
    CapabilitySpec,
    ObservationWrite,
    PackageBuildWrite,
    PackageSourceWrite,
    UpstreamEvidenceWrite,
    commit_package_batch,
    commit_upstream_evidence,
    open_writer,
    read_meta_state,
    sync_catalog_streams,
)
from lookout.web.app import PROBLEM_MEDIA_TYPE, create_app


def _make_catalog(*, display_name: str = "openRuyi Creek") -> ResolvedCatalog:
    stream = StreamConfig(
        stream_id="creek",
        display_name=display_name,
        git_repo_url="https://git.example.org/openruyi/specs.git",
        git_branch="creek",
        obs_api_url="https://obs.example.org",
        obs_project="openRuyi:Creek",
        obs_web_url="https://build.example.org",
        targets={
            "rva23": BuildTarget("rva23", "RVA23", "rva23_repo", "riscv64"),
            "x86_64": BuildTarget("x86_64", "x86_64", "standard", "x86_64"),
        },
    )
    return assemble_resolved_catalog(
        streams={"creek": stream},
        packages={},
        tracks={},
        track_options={},
    )


def _assert_valid_html(html: str) -> None:
    cfg = DjlintConfig("rendered.html", profile="html")
    errors = djlint_linter(cfg, html, "rendered.html", "rendered.html")
    assert errors == {"rendered.html": []}


def _seed_obs_checkpoints(
    conn: sqlite3.Connection,
    stream: StreamConfig,
    *,
    inventory: dict[str, tuple[str, ...]],
    source_index: dict[str, ObsSourceEntry],
    now: int,
    stale_after_sec: int = 3600,
) -> None:
    snapshot = ProjectMetadataSnapshot(
        inventory=inventory,
        source_index=source_index,
        source_index_checked_at=now,
        source_index_error=None,
        targets_verified=True,
    )
    writes = [
        UpstreamEvidenceWrite.fresh(
            domain="obs_build",
            subject_key=meta_subject_key(stream),
            input_fingerprint=compute_meta_fingerprint(stream),
            evidence_json=encode_metadata(snapshot),
            stale_after_sec=stale_after_sec,
            next_due_at=now + 300,
        )
    ]
    for target in stream.targets.values():
        writes.append(
            UpstreamEvidenceWrite.fresh(
                domain="obs_build",
                subject_key=history_subject_key(stream, target),
                input_fingerprint=compute_history_fingerprint(stream, target),
                evidence_json="{}",
                stale_after_sec=stale_after_sec,
                next_due_at=now + 300,
            )
        )
    commit_upstream_evidence(conn, writes, now=now)


def test_liveness_and_readiness_lifecycle(tmp_path: Path) -> None:
    db_path = tmp_path / "missing.sqlite3"
    catalog = _make_catalog()

    with TestClient(create_app(db_path=db_path, catalog=catalog)) as client:
        live = client.get("/healthz")
        assert live.status_code == 200
        assert live.json() == {"status": "ok"}

        unready = client.get("/readyz")
        assert unready.status_code == 503
        assert unready.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        body = unready.json()
        assert body["status"] == 503
        assert body["instance"] == "/readyz"
        assert str(db_path) not in body["detail"]

        html_err = client.get("/", headers={"Accept": "text/html"})
        assert html_err.status_code == 503
        assert "text/html" in html_err.headers["content-type"]
        _assert_valid_html(html_err.text)

        with closing(open_writer(db_path, now=100)) as writer:
            sync_catalog_streams(writer, catalog, now=100)

        ready = client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json() == {
            "status": "ready",
            "revision": 1,
            "catalog_digest": catalog.catalog_digest,
        }
        assert client.get("/").status_code == 200


def test_listing_html_json_and_htmx_share_single_query_contract(tmp_path: Path) -> None:
    db_path = tmp_path / "lookout.sqlite3"
    catalog = _make_catalog()
    openssl_spec = SpecFact(
        spec_path="SPECS/openssl/openssl.spec",
        spec_sha256="a" * 64,
        spec_commit="11111111",
        name="openssl",
        version="3.3.2",
        release="1",
        summary="TLS toolkit",
        license="Apache-2.0",
        url="https://www.openssl.org",
        description="OpenSSL toolkit",
        buildsystem="cmake",
        go_module=None,
        sources=(SpecFileRef(0, "openssl-3.3.2.tar.gz"),),
        subpackages=("openssl-devel",),
        patch_cves=("CVE-2026-1000",),
        changelog_cves=(),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets={
            "rva23": TargetSpecSummary("rva23", "riscv64", "ok", "3.3.2", "1", provides_count=1),
            "x86_64": TargetSpecSummary("x86_64", "x86_64", "ok", "3.3.2", "1", provides_count=1),
        },
    )

    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    "creek",
                    "openssl",
                    spec_commit="11111111",
                    packaged_version="3.3.2",
                    packaged_release="1",
                    buildsystem="cmake",
                    capabilities=(
                        CapabilitySpec("rva23", "provides", "libssl.so.3"),
                        CapabilitySpec("x86_64", "provides", "libssl.so.3"),
                    ),
                ),
                PackageSourceWrite(
                    "creek",
                    "gcc-c++",
                    spec_commit="22222222",
                    packaged_version="14.2.0",
                    packaged_release="2",
                    buildsystem="autotools",
                    has_bundled_vendor=True,
                    capabilities=(CapabilitySpec("rva23", "requires_run", "libssl.so.3"),),
                ),
                PackageSourceWrite("creek", "unprobed"),
            ),
            builds=(
                PackageBuildWrite(
                    "creek",
                    "openssl",
                    {"rva23": "succeeded", "x86_64": "succeeded"},
                    replace_all_targets=True,
                ),
                PackageBuildWrite(
                    "creek",
                    "gcc-c++",
                    {"rva23": "succeeded", "x86_64": "failed"},
                    replace_all_targets=True,
                ),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="openssl",
                    domain="rpm_spec",
                    fact_state="ok",
                    fact_json=encode_spec_fact(openssl_spec),
                    input_fingerprint="fp-openssl-spec",
                    stale_after_sec=300,
                    next_due_at=400,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="gcc-c++",
                    domain="obs_build",
                    fact_state="failed",
                    fact_json="{}",
                    input_fingerprint="fp-gcc-obs",
                    stale_after_sec=300,
                    next_due_at=400,
                ),
            ),
            now=100,
        )

    with TestClient(create_app(db_path=db_path, catalog=catalog, clock=lambda: 120)) as client:
        api_all = client.get("/api/v1/packages", params={"sort": "impact"})
        assert api_all.status_code == 200
        payload = api_all.json()
        assert [item["name"] for item in payload["items"]] == ["openssl", "gcc-c++", "unprobed"]
        assert payload["items"][0]["reverse_dep_count"] == 1
        assert "pkg_id" not in payload["items"][0]
        assert "summary_json" not in payload["items"][0]
        assert payload["facet_counts"]["check"] == {"ok": 2, "stale": 0, "error": 0}

        full_html = client.get("/", params={"q": "gcc"})
        assert full_html.status_code == 200
        assert 'id="package-search"' in full_html.text
        assert "/packages/gcc-c%2B%2B?stream=creek" in full_html.text
        assert full_html.text.index('id="package-search"') < full_html.text.index(
            'id="package-results"'
        )
        _assert_valid_html(full_html.text)

        partial = client.get("/", params={"q": "gcc"}, headers={"HX-Request": "true"})
        assert partial.status_code == 200
        assert "HX-History-Restore-Request" in partial.headers["vary"]
        assert "<!DOCTYPE html>" not in partial.text
        assert 'id="package-search"' not in partial.text
        assert "/packages/gcc-c%2B%2B?stream=creek" in partial.text

        restored = client.get(
            "/",
            params={"q": "gcc"},
            headers={"HX-Request": "true", "HX-History-Restore-Request": "true"},
        )
        assert restored.status_code == 200
        assert restored.headers["etag"] == full_html.headers["etag"] != partial.headers["etag"]
        assert "<!DOCTYPE html>" in restored.text
        assert 'id="package-search"' in restored.text

        fts_hit = client.get("/api/v1/packages", params={"q": "devel"})
        assert [item["name"] for item in fts_hit.json()["items"]] == ["openssl"]

        filtered_html = client.get("/", params={"select": "build:x86_64=failed", "page": 99})
        assert filtered_html.status_code == 200
        assert "build:x86_64=failed (remove)" in filtered_html.text
        _assert_valid_html(filtered_html.text)

        empty_html = client.get("/", params={"q": "nonexistent-pkg"})
        assert empty_html.status_code == 200
        assert "No matching packages." in empty_html.text
        _assert_valid_html(empty_html.text)


def test_detail_dossier_exposes_four_distinct_facts_and_divergent_targets(tmp_path: Path) -> None:
    db_path = tmp_path / "lookout.sqlite3"
    catalog = _make_catalog()
    stream = catalog.streams["creek"]

    spec_fact = SpecFact(
        spec_path="SPECS/gcc-c++/gcc-c++.spec",
        spec_sha256="b" * 64,
        spec_commit="deadbeef",
        name="gcc-c++",
        version=None,
        release="1",
        summary="C++ compiler",
        license="GPL-3.0-or-later",
        url=None,
        description=None,
        buildsystem="autotools",
        go_module=None,
        sources=(),
        subpackages=(),
        patch_cves=(),
        changelog_cves=(),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets={
            "rva23": TargetSpecSummary("rva23", "riscv64", "ok", "14.2.0", "1"),
            "x86_64": TargetSpecSummary("x86_64", "x86_64", "ok", "14.1.0", "1"),
        },
    )
    prior_win = ObsLastSuccess(completed_at=90, version="14.1.0", srcmd5="md5-old")
    obs_fact = ObsBuildFact(
        name="gcc-c++",
        obs_api_url=stream.obs_api_url,
        obs_project=stream.obs_project,
        in_obs_inventory=True,
        source_index_confirmed=True,
        targets={
            "rva23": ObsTargetBuild(
                target_id="rva23",
                label="RVA23",
                repository="rva23_repo",
                architecture="riscv64",
                flavors=(
                    ObsFlavorBuild(
                        package="gcc-c++",
                        raw_status="failed",
                        srcmd5="md5-new",
                        last_success=prior_win,
                    ),
                ),
                history_confirmed=True,
            ),
            "x86_64": ObsTargetBuild(
                target_id="x86_64",
                label="x86_64",
                repository="standard",
                architecture="x86_64",
                flavors=(
                    ObsFlavorBuild(
                        package="gcc-c++",
                        raw_status="succeeded",
                        srcmd5="md5-new",
                        last_success=ObsLastSuccess(
                            completed_at=95, version="14.1.0", srcmd5="md5-new"
                        ),
                    ),
                ),
                history_confirmed=True,
            ),
        },
    )

    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)
        _seed_obs_checkpoints(
            writer,
            stream,
            inventory={"gcc-c++": ("gcc-c++",)},
            source_index={"gcc-c++": ObsSourceEntry("2", "md5-new")},
            now=100,
        )
        commit_package_batch(
            writer,
            sources=(PackageSourceWrite("creek", "gcc-c++", spec_commit="deadbeef"),),
            builds=(
                PackageBuildWrite(
                    "creek",
                    "gcc-c++",
                    {"rva23": "failed", "x86_64": "succeeded"},
                    replace_all_targets=True,
                ),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="gcc-c++",
                    domain="rpm_spec",
                    fact_state="ok",
                    fact_json=encode_spec_fact(spec_fact),
                    input_fingerprint="fp-spec",
                    stale_after_sec=3600,
                    next_due_at=3700,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="gcc-c++",
                    domain="obs_build",
                    fact_state=obs_fact.fact_state,
                    fact_json=encode_obs_build_fact(obs_fact),
                    input_fingerprint="fp-obs",
                    stale_after_sec=3600,
                    next_due_at=3700,
                ),
            ),
            now=100,
        )

    with TestClient(create_app(db_path=db_path, catalog=catalog, clock=lambda: 120)) as client:
        detail_res = client.get("/api/v1/packages/gcc-c%2B%2B")
        assert detail_res.status_code == 200
        dossier = detail_res.json()
        assert dossier["spec"]["spec_commit"] == "deadbeef"
        assert dossier["spec"]["version"] is None
        assert dossier["spec"]["targets"]["rva23"]["version"] == "14.2.0"
        assert dossier["spec"]["targets"]["x86_64"]["version"] == "14.1.0"
        assert dossier["obs_build"]["fact_state"] == "failed"
        assert dossier["obs_build"]["current_source_match"] is False
        assert dossier["obs_build"]["last_successful_version"] == "14.1.0"

        html_res = client.get("/packages/gcc-c%2B%2B")
        assert html_res.status_code == 200
        assert "Divergent across targets" in html_res.text
        assert "Mismatch / Failing" in html_res.text
        assert "14.1.0" in html_res.text
        _assert_valid_html(html_res.text)


def test_openapi_schema_and_rfc9457_problem_details(tmp_path: Path) -> None:
    db_path = tmp_path / "lookout.sqlite3"
    catalog = _make_catalog()
    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)

    with TestClient(create_app(db_path=db_path, catalog=catalog, clock=lambda: 100)) as client:
        openapi_res = client.get("/openapi.json")
        assert openapi_res.status_code == 200
        schemas = openapi_res.json()["components"]["schemas"]
        assert "PackageListView" in schemas
        assert "PackageDetailView" in schemas
        assert "ProblemDetails" in schemas
        dumped_schemas = json.dumps(schemas)
        assert '"pkg_id"' not in dumped_schemas
        assert '"summary_json"' not in dumped_schemas

        bad_cases: list[tuple[str, dict[str, str], int]] = [
            ("/api/v1/packages", {"select": "unknown_facet=1"}, 422),
            ("/api/v1/packages", {"page": "0"}, 422),
            ("/api/v1/packages", {"per_page": "999"}, 422),
            ("/api/v1/packages", {"q": "x" * 101}, 422),
            ("/api/v1/packages", {"page": "not-an-int"}, 422),
            ("/api/v1/packages", {"sort": "random"}, 422),
            ("/api/v1/packages/%20", {}, 422),
            ("/api/v1/packages", {"stream": "missing"}, 404),
            ("/api/v1/packages", {"stream": ""}, 422),
            ("/api/v1/packages", {"select": "build:retired=failed"}, 422),
            ("/api/v1/packages/missing", {}, 404),
        ]
        for path, params, expected_status in bad_cases:
            res = client.get(path, params=params, headers={"If-None-Match": "*"})
            assert res.status_code == expected_status
            assert res.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
            problem = res.json()
            assert problem["status"] == expected_status
            assert problem["type"] == "about:blank"
            assert problem["title"]
            assert problem["detail"]
            assert problem["instance"]

        missing_html = client.get("/packages/missing", headers={"Accept": "text/html"})
        assert missing_html.status_code == 404
        assert "text/html" in missing_html.headers["content-type"]
        _assert_valid_html(missing_html.text)


def test_listing_etag_tracks_sequential_staleness_deadlines_without_db_writes(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "lookout.sqlite3"
    catalog = _make_catalog()
    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite("creek", "openssl"),
                PackageSourceWrite("creek", "curl"),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="openssl",
                    domain="security",
                    fact_state="clean",
                    fact_json="{}",
                    input_fingerprint="fp1",
                    stale_after_sec=60,
                    next_due_at=200,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="curl",
                    domain="security",
                    fact_state="clean",
                    fact_json="{}",
                    input_fingerprint="fp2",
                    stale_after_sec=100,
                    next_due_at=250,
                ),
            ),
            now=100,
        )
        initial_meta = read_meta_state(writer)
        assert initial_meta.next_stale_at == 160

    clock = [159]
    with TestClient(create_app(db_path=db_path, catalog=catalog, clock=lambda: clock[0])) as client:
        r159 = client.get("/api/v1/packages")
        assert r159.status_code == 200
        etag_159 = r159.headers["etag"]
        assert r159.json()["facet_counts"]["check"]["stale"] == 0

        assert (
            client.get("/api/v1/packages", headers={"If-None-Match": etag_159}).status_code == 304
        )
        assert (
            client.get("/api/v1/packages", headers={"If-None-Match": f"W/{etag_159}"}).status_code
            == 304
        )

        # Cross first package deadline (t=160) with zero DB writes.
        clock[0] = 160
        r160 = client.get("/api/v1/packages", headers={"If-None-Match": etag_159})
        assert r160.status_code == 200
        etag_160 = r160.headers["etag"]
        assert etag_160 != etag_159
        assert r160.json()["facet_counts"]["check"] == {"ok": 1, "stale": 1, "error": 0}

        # Between deadlines (t=170), 304 matches and unconditional 200 body is byte-identical.
        clock[0] = 170
        assert (
            client.get("/api/v1/packages", headers={"If-None-Match": etag_160}).status_code == 304
        )
        assert client.get("/api/v1/packages").content == r160.content

        # Cross second package deadline (t=200) while meta_state.next_stale_at is still 160.
        clock[0] = 200
        r200 = client.get("/api/v1/packages", headers={"If-None-Match": etag_160})
        assert r200.status_code == 200
        etag_200 = r200.headers["etag"]
        assert etag_200 not in (etag_159, etag_160)
        assert r200.json()["facet_counts"]["check"] == {"ok": 0, "stale": 2, "error": 0}

        # HTML full vs htmx partial vs dark theme cookie never collide on ETag.
        html_auto = client.get("/").headers["etag"]
        html_partial = client.get("/", headers={"HX-Request": "true"}).headers["etag"]
        client.cookies.set("__Host-theme", "dark")
        html_dark = client.get("/").headers["etag"]
        assert len({html_auto, html_partial, html_dark, etag_200}) == 4


def test_detail_etag_tracks_obs_source_expiry_and_catalog_hot_reload(tmp_path: Path) -> None:
    builtin_dir = tmp_path / "builtin"
    builtin_dir.mkdir()
    db_path = tmp_path / "lookout.sqlite3"
    atomic_write_bytes(
        builtin_dir / "streams.toml",
        (
            b"[creek]\n"
            b'display_name = "openRuyi Creek"\n'
            b'git_repo_url = "https://git.example.org/openruyi/specs.git"\n'
            b'git_branch = "creek"\n'
            b'obs_api_url = "https://obs.example.org"\n'
            b'obs_project = "openRuyi:Creek"\n'
            b"[creek.targets.rva23]\n"
            b'label = "RVA23"\n'
            b'repository = "rva23_repo"\n'
            b'architecture = "riscv64"\n'
        ),
    )
    atomic_write_bytes(builtin_dir / "versions.toml", b"")
    atomic_write_bytes(builtin_dir / "packages.toml", b"")

    overlay_path = tmp_path / "overlay.toml"
    atomic_write_bytes(
        overlay_path,
        f'[runtime]\ndb_path = "{db_path.as_posix()}"\n'.encode(),
    )
    manager = CatalogManager(builtin_dir, overlay_path)
    stream = manager.current.streams["creek"]

    obs_fact = ObsBuildFact(
        name="openssl",
        obs_api_url=stream.obs_api_url,
        obs_project=stream.obs_project,
        in_obs_inventory=True,
        source_index_confirmed=True,
        targets={
            "rva23": ObsTargetBuild(
                target_id="rva23",
                label="RVA23",
                repository="rva23_repo",
                architecture="riscv64",
                flavors=(
                    ObsFlavorBuild(
                        package="openssl",
                        raw_status="succeeded",
                        srcmd5="md5-ok",
                        last_success=ObsLastSuccess(
                            completed_at=90, version="3.3.2", srcmd5="md5-ok"
                        ),
                    ),
                ),
                history_confirmed=True,
            )
        },
    )

    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, manager.current, now=100)
        _seed_obs_checkpoints(
            writer,
            stream,
            inventory={"openssl": ("openssl",)},
            source_index={"openssl": ObsSourceEntry("1", "md5-ok")},
            now=100,
            stale_after_sec=3600,
        )
        commit_package_batch(
            writer,
            sources=(PackageSourceWrite("creek", "openssl"),),
            builds=(PackageBuildWrite("creek", "openssl", {"rva23": "succeeded"}),),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="openssl",
                    domain="obs_build",
                    fact_state="succeeded",
                    fact_json=encode_obs_build_fact(obs_fact),
                    input_fingerprint="fp-obs",
                    stale_after_sec=3600,
                    next_due_at=200,
                ),
            ),
            now=100,
        )
        # Status heartbeat extends observation deadline to 7250 without renewing source_index.
        commit_package_batch(
            writer,
            observations=(
                ObservationWrite.revalidated(
                    stream_id="creek",
                    name="openssl",
                    domain="obs_build",
                    input_fingerprint="fp-obs",
                    stale_after_sec=3600,
                    next_due_at=3800,
                ),
            ),
            now=3650,
        )

    clock = [3699]
    with TestClient(create_app(manager=manager, clock=lambda: clock[0])) as client:
        r3699 = client.get("/api/v1/packages/openssl")
        assert r3699.status_code == 200
        assert r3699.json()["obs_build"]["current_source_match"] is True
        etag_3699 = r3699.headers["etag"]
        assert (
            client.get("/api/v1/packages/openssl", headers={"If-None-Match": etag_3699}).status_code
            == 304
        )

        # At t=3700, upstream source_index expires while observation check (stale_at=7250) is fresh.
        clock[0] = 3700
        r3700 = client.get("/api/v1/packages/openssl", headers={"If-None-Match": etag_3699})
        assert r3700.status_code == 200
        assert r3700.json()["obs_build"]["current_source_match"] is None
        etag_3700 = r3700.headers["etag"]
        assert etag_3700 != etag_3699

        # Hot-reloading catalog overlay invalidates ETag without restarting FastAPI.
        atomic_write_bytes(
            overlay_path,
            (
                f'[runtime]\ndb_path = "{db_path.as_posix()}"\n'
                '[streams.creek]\ndisplay_name = "Creek Next"\n'
                '[streams.creek.targets.rva23]\nrepository = "new_repo"\n'
            ).encode(),
        )
        changed, _ = manager.reload_if_changed()
        assert changed is True

        reloaded = client.get("/api/v1/packages/openssl", headers={"If-None-Match": etag_3700})
        assert reloaded.status_code == 200
        assert reloaded.json()["stream_display_name"] == "Creek Next"
        assert reloaded.headers["etag"] != etag_3700
        assert reloaded.json()["item"]["target_builds"]["rva23"] == "unknown"
        with closing(open_writer(db_path)) as writer:
            sync_catalog_streams(writer, manager.current, now=3701)
        matrix = client.get("/api/v1/packages").json()
        assert matrix["items"][0]["target_builds"]["rva23"] == "unknown"
        assert matrix["facet_counts"].get("build:rva23", {}).get("succeeded", 0) == 0
        html = client.get("/packages/openssl").text
        assert "rva23_repo/riscv64" in html and "new_repo/riscv64" not in html


def test_openapi_matches_conditional_get_and_problem_media(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "missing.db", catalog=_make_catalog())
    with TestClient(app) as client:
        paths = client.get("/openapi.json").json()["paths"]
        assert "/" not in paths and "/packages/{name}" not in paths
        assert set(paths["/healthz"]["get"]["responses"]) == {"200"}
        assert set(paths["/readyz"]["get"]["responses"]) == {"200", "503"}
        ref = {"$ref": "#/components/schemas/ProblemDetails"}
        problem = {PROBLEM_MEDIA_TYPE: {"schema": ref}}
        assert paths["/readyz"]["get"]["responses"]["503"]["content"] == problem
        for path in ("/api/v1/packages", "/api/v1/packages/{name}"):
            responses = paths[path]["get"]["responses"]
            assert "content" not in responses["304"]
            for status in ("404", "422", "503"):
                assert responses[status]["content"] == problem

        rejected = client.post("/api/v1/packages")
        assert rejected.status_code == 405
        assert "GET" in rejected.headers["allow"]
        assert rejected.headers["content-type"] == PROBLEM_MEDIA_TYPE


def test_reenter_app_and_redact_reader_failure(tmp_path: Path) -> None:
    db = tmp_path / "lookout.db"
    catalog = _make_catalog()
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
    app = create_app(db_path=db, catalog=catalog)
    with TestClient(app) as client:
        assert client.get("/readyz").status_code == 200
    with TestClient(app) as client:
        assert client.get("/api/v1/packages").status_code == 200
        error = sqlite3.OperationalError(str(db))
        with patch("lookout.web.app.read_meta_state", side_effect=error):
            unavailable = client.get("/readyz")
            assert unavailable.status_code == 503
            assert unavailable.headers["content-type"] == PROBLEM_MEDIA_TYPE
            assert str(db) not in unavailable.text
            assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 200


def test_listing_form_keeps_page_size_and_fragment_owns_active_filters(tmp_path: Path) -> None:
    db_path = tmp_path / "lookout.sqlite3"
    catalog = _make_catalog()
    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite("creek", "foo", buildsystem="cmake"),
                PackageSourceWrite("creek", "bar", buildsystem="meson"),
            ),
            now=101,
        )
    with TestClient(create_app(db_path=db_path, catalog=catalog, clock=lambda: 120)) as client:
        page = client.get("/", params={"per_page": 1})
        assert 'name="per_page" value="1"' in page.text
        assert "matching packages: 2" in page.text

        fragment = client.get(
            "/",
            params={"select": "buildsystem=cmake", "per_page": 1},
            headers={"HX-Request": "true"},
        )
        collapsed = " ".join(fragment.text.split())
        assert 'form="package-filter-form" name="select" value="buildsystem=cmake"' in collapsed
        assert "matching packages: 1" in fragment.text
        assert 'id="package-search"' not in fragment.text


def test_exact_package_key_is_not_limited_by_search_length_and_tabs_vary_etag(
    tmp_path: Path,
) -> None:
    db = tmp_path / "lookout.db"
    creek = _make_catalog().streams["creek"]
    other = replace(creek, stream_id="2027", display_name="2027")
    before = assemble_resolved_catalog({"creek": creek, "2027": other}, {}, {}, {})
    after = assemble_resolved_catalog({"2027": other, "creek": creek}, {}, {}, {})
    name = "a" * 128
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, before)
        commit_package_batch(writer, sources=[PackageSourceWrite("creek", name)])
    urls = ["/api/v1/packages?stream=creek", f"/api/v1/packages/{name}?stream=creek"]
    with TestClient(create_app(db_path=db, catalog=before)) as client:
        etags = {url: client.get(url).headers["etag"] for url in urls}
        assert client.get("/packages/" + name).status_code == 200
        assert (
            client.get("/", params={"q": name}, headers={"If-None-Match": "*"}).status_code == 422
        )
    assert before.catalog_digest == after.catalog_digest
    with TestClient(create_app(db_path=db, catalog=after)) as client:
        for url, tag in etags.items():
            response = client.get(url, headers={"If-None-Match": tag})
            assert response.status_code == 200
            assert response.json()["streams"][0]["stream_id"] == "2027"


def test_filter_budget_limits_only_new_links_not_the_current_page(tmp_path: Path) -> None:
    db = tmp_path / "lookout.db"
    catalog = _make_catalog()
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer, sources=[PackageSourceWrite("creek", "gcc", buildsystem="cmake")]
        )
    with TestClient(create_app(db_path=db, catalog=catalog)) as client:
        choices = [f"buildsystem={n}" for n in range(127)] + ["buildsystem=cmake"]
        for url in ("/", "/api/v1/packages"):
            result = client.get(url, params={"select": choices})
            assert result.status_code == 200
            if url == "/":
                assert "buildsystem=cmake (remove)" in result.text
                assert "Remove a filter before adding another" in result.text
            assert (
                client.get(
                    url,
                    params={"select": [*choices, "build=failed"]},
                    headers={"If-None-Match": "*"},
                ).status_code
                == 422
            )


def test_malformed_projection_is_not_a_valid_vendoring_claim(tmp_path: Path) -> None:
    db = tmp_path / "lookout.db"
    catalog = _make_catalog()
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(writer, sources=[PackageSourceWrite("creek", "gcc")])
        writer.execute(
            """UPDATE package_projection SET summary_json =
                json_set(summary_json, '$.has_bundled_vendor', 'false')"""
        )
    with TestClient(create_app(db_path=db, catalog=catalog)) as client:
        for route in ("/", "/api/v1/packages", "/packages/gcc", "/api/v1/packages/gcc"):
            result = client.get(route)
            assert result.status_code == 503
            assert "has_bundled_vendor" not in result.text


def _seed_upstream_comparison(db: Path, catalog: ResolvedCatalog) -> None:
    cmp_track = catalog.tracks.get("glibc@commits")
    watch_track = catalog.tracks.get("glibc")
    policy = catalog.policy_for("glibc", "creek")
    ver_fact = UpstreamVersionFact(
        name="glibc",
        fact_state="changed",
        packaged_version="2.39+git20260101.123456a",
        spec_commit="a" * 40,
        comparison_track="glibc@commits",
        comparison_source="gitea",
        comparison_track_fingerprint=cmp_track.fingerprint if cmp_track else "fp-track",
        track_label=policy.track_label if "glibc" in catalog.packages else "2.39-branch",
        latest_version=None,
        upstream_id="forge.sourceware.org/glibc/glibc-mirror",
        revision=SourceRevisionEvidence(
            repository="https://forge.sourceware.org/glibc/glibc-mirror",
            branch="master",
            current_commit="123456" + "a" * 34,
            latest_commit="abcdef" + "b" * 34,
            packaged_date="2026-01-01",
            latest_committed_at="2026-02-01T00:00:00+00:00",
            forge="gitea",
        ),
        watches=(
            WatchedTrackFact(
                track_id="glibc",
                source="anitya_stable",
                track_fingerprint=watch_track.fingerprint if watch_track else "fp-watch",
                version="2.40",
                observed_at=100,
                stale_at=3700,
            ),
        ),
    )
    with closing(open_writer(db, now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite(
                    "creek",
                    "glibc",
                    spec_commit=ver_fact.spec_commit,
                    packaged_version=ver_fact.packaged_version,
                    packaged_release="1",
                )
            ],
            observations=[
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="glibc",
                    domain=VERSION_DOMAIN_ID,
                    fact_state=ver_fact.fact_state,
                    fact_json=encode_upstream_version_fact(ver_fact),
                    input_fingerprint="fp-ver",
                    stale_after_sec=3600,
                    next_due_at=3700,
                )
            ],
            now=100,
        )


def test_web_renders_upstream_version_commit_and_watch_evidence(tmp_path: Path) -> None:
    db = tmp_path / "lookout.db"
    catalog = _make_catalog()
    _seed_upstream_comparison(db, catalog)
    now = 120
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: now)) as client:
        api_detail = client.get("/api/v1/packages/glibc").raise_for_status().json()
        assert api_detail["item"]["version_state"] == "changed"
        assert api_detail["upstream_version"]["comparison_track"] == "glibc@commits"
        assert api_detail["upstream_version"]["watches"][0]["version"] == "2.40"

        page = client.get("/packages/glibc").raise_for_status()
        _assert_valid_html(client.get("/").raise_for_status().text)
        _assert_valid_html(page.text)
        assert "Commit changed" in page.text and "glibc@commits" in page.text
        assert "2.40" in page.text and "Stale evidence" not in page.text

        now = 3700
        stale = client.get("/packages/glibc", headers={"If-None-Match": page.headers["etag"]})
        assert stale.status_code == 200
        assert "Stale evidence" in stale.text and "2.40" in stale.text


def test_previous_spec_comparison_is_history_not_a_current_facet(tmp_path: Path) -> None:
    db = tmp_path / "lookout.db"
    catalog = _make_catalog()
    _seed_upstream_comparison(db, catalog)
    with closing(open_writer(db)) as writer:
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", "glibc", spec_commit="b" * 40)],
            now=110,
        )
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: 120)) as client:
        assert client.get("/api/v1/packages?select=version=changed").json()["total"] == 0
        detail = client.get("/api/v1/packages/glibc").raise_for_status().json()
        assert detail["item"]["version_state"] == "unknown"
        assert detail["upstream_version"]["fact_state"] == "changed"
        page = client.get("/packages/glibc").raise_for_status().text
        assert "Historical evidence" in page and "2.40" in page
        assert "Commit changed" not in page and "Commit changed" not in client.get("/").text


def test_web_hot_reloads_rules_invalidates_etag_and_recovers_from_faults(
    fixture_catalog_dir: Path,
    fixture_catalog: ResolvedCatalog,
    tmp_path: Path,
) -> None:
    import tomllib

    from lookout.config import CatalogManager

    db = tmp_path / "hot-web.db"
    _seed_upstream_comparison(db, fixture_catalog)
    overlay = tmp_path / "lookout.toml"
    overlay.write_text(f'[runtime]\ndb_path = "{db.as_posix()}"\n', encoding="utf-8")
    manager = CatalogManager(fixture_catalog_dir, overlay)

    with TestClient(create_app(manager=manager, clock=lambda: 120)) as client:
        first = client.get("/packages/glibc").raise_for_status()
        _assert_valid_html(first.text)
        etag1 = first.headers["etag"]
        assert client.get("/packages/glibc", headers={"If-None-Match": etag1}).status_code == 304

        api1 = client.get("/api/v1/packages/glibc").raise_for_status().json()
        prop1 = api1["rule_proposal"]
        assert prop1["target_file"] == "packages.toml"
        assert prop1["pending_collection"] is False
        assert prop1["edit_url"].endswith("/edit/main/catalog/openruyi/packages.toml")
        assert "/issues/new?" in prop1["prefilled_url"]
        assert "glibc" in tomllib.loads(prop1["toml_snippet"])

        # Commentary and rule_repo_url keep catalog_digest unchanged yet invalidate detail ETag.
        overlay.write_text(
            f'[runtime]\ndb_path = "{db.as_posix()}"\n'
            'rule_repo_url = "https://forge.example.org/openruyi/rules"\n\n'
            '[packages.glibc]\nnotes = "Pinned upstream master branch."\n',
            encoding="utf-8",
        )
        second = client.get("/packages/glibc", headers={"If-None-Match": etag1})
        assert second.status_code == 200
        assert "Pinned upstream master branch." in second.text
        assert "https://forge.example.org/openruyi/rules/edit/main/" in second.text

        # Policy edit before next collect pass flags pending_collection without server restart.
        overlay.write_text(
            f'[runtime]\ndb_path = "{db.as_posix()}"\nrule_repo_url = false\n\n'
            "[packages.glibc]\ncompare = false\n",
            encoding="utf-8",
        )
        api3 = client.get("/api/v1/packages/glibc").raise_for_status().json()
        assert api3["rule_proposal"]["comparison_track"] is None
        assert api3["rule_proposal"]["pending_collection"] is True
        assert api3["rule_proposal"]["edit_url"] is None
        assert api3["rule_proposal"]["prefilled_url"] is None
        page3 = client.get("/packages/glibc").raise_for_status().text
        _assert_valid_html(page3)
        assert "Catalog rule updated." in page3 and "Previous comparison:" in page3

        # Corrupt overlay retains last known-good snapshot instead of returning 500.
        overlay.write_text("[runtime\nbroken =", encoding="utf-8")
        assert client.get("/packages/glibc").status_code == 200

        # Corrupt hot_catalog_dir falls back to built-in catalog while keeping valid overlay rules.
        hot_dir = tmp_path / "hot"
        hot_dir.mkdir()
        for fname in ("streams.toml", "versions.toml", "packages.toml"):
            (hot_dir / fname).write_bytes((fixture_catalog_dir / fname).read_bytes())
        (hot_dir / "packages.toml").write_text(
            (fixture_catalog_dir / "packages.toml").read_text(encoding="utf-8")
            + '\nglibc_bad = "not-a-table"\n',
            encoding="utf-8",
        )
        overlay.write_text(
            f'[runtime]\ndb_path = "{db.as_posix()}"\nhot_catalog_dir = "{hot_dir.as_posix()}"\n',
            encoding="utf-8",
        )
        recovered = client.get("/api/v1/packages/glibc").raise_for_status().json()
        assert recovered["rule_proposal"]["comparison_track"] == "glibc@commits"
        assert recovered["rule_proposal"]["pending_collection"] is False


def test_untracked_package_rule_proposal_uses_corroborated_source0(
    fixture_catalog: ResolvedCatalog,
    tmp_path: Path,
) -> None:
    import tomllib

    from lookout.domains.rpm_spec.models import SpecFact, SpecFileRef, encode_spec_fact

    db = tmp_path / "untracked.db"
    spec = SpecFact(
        spec_path="SPECS/python-demo/python-demo.spec",
        spec_sha256="c" * 64,
        spec_commit="d" * 40,
        name="python-demo",
        version="1.2.0",
        release="1",
        summary="Demo package",
        license="MIT",
        url=None,
        description=None,
        buildsystem="pyproject",
        go_module=None,
        sources=(
            SpecFileRef(
                0,
                "https://files.pythonhosted.org/packages/ab/cd/demo_pkg-1.2.0.tar.gz",
            ),
        ),
        subpackages=(),
        patch_cves=(),
        changelog_cves=(),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets={
            "rva23": TargetSpecSummary("rva23", "riscv64", "ok", "1.2.0", "1"),
        },
    )
    with closing(open_writer(db, now=50)) as writer:
        sync_catalog_streams(writer, fixture_catalog, now=50)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite(
                    "creek",
                    "python-demo",
                    spec_commit=spec.spec_commit,
                    packaged_version="1.2.0",
                    packaged_release="1",
                )
            ],
            observations=[
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="python-demo",
                    domain="rpm_spec",
                    fact_state="ok",
                    fact_json=encode_spec_fact(spec),
                    input_fingerprint="fp-spec",
                    stale_after_sec=3600,
                    next_due_at=3650,
                )
            ],
            now=50,
        )

    with TestClient(create_app(db_path=db, catalog=fixture_catalog, clock=lambda: 60)) as client:
        detail = client.get("/api/v1/packages/python-demo").raise_for_status().json()
        prop = detail["rule_proposal"]
        assert prop["target_file"] == "versions.toml"
        assert prop["track_defined"] is False
        assert prop["edit_url"].endswith("/edit/main/catalog/openruyi/versions.toml")
        parsed_snippet = tomllib.loads(prop["toml_snippet"])
        assert parsed_snippet == {"python-demo": {"source": "pypi", "pypi": "demo-pkg"}}
        _assert_valid_html(client.get("/packages/python-demo").raise_for_status().text)


def test_public_rule_change_beneath_overlay_invalidates_detail_only(
    fixture_catalog_dir: Path, tmp_path: Path
) -> None:
    directory = shutil.copytree(fixture_catalog_dir, tmp_path / "catalog")
    db = tmp_path / "web.db"
    overlay = tmp_path / "lookout.toml"
    overlay.write_text(
        f'[runtime]\ndb_path="{db}"\n[packages.glibc.branches.creek]\nnotes="local"\n',
        encoding="utf-8",
    )
    manager = CatalogManager(directory, overlay)
    _seed_upstream_comparison(db, manager.current)
    digest = manager.current.catalog_digest
    with TestClient(create_app(manager=manager, clock=lambda: 120)) as client:
        url = "/api/v1/packages/glibc"
        old = client.get(url).raise_for_status()
        listing = client.get("/api/v1/packages").raise_for_status()
        path = directory / "packages.toml"
        atomic_write_bytes(
            path, path.read_bytes().replace(b'glibc = {', b'glibc = { notes = "LTS",')
        )
        updated = client.get(url, headers={"If-None-Match": old.headers["etag"]})
        assert updated.status_code == 200
        rule = updated.json()["rule_proposal"]
        assert rule["notes"] == "local" and "LTS" in rule["toml_snippet"]
        assert "local" not in rule["toml_snippet"]
        assert manager.current.catalog_digest == digest
        headers = {"If-None-Match": listing.headers["etag"]}
        assert client.get("/api/v1/packages", headers=headers).status_code == 304


def _seed_unmet_dependency(db_path: Path, catalog: ResolvedCatalog) -> None:
    req_fact = RequiresFact(
        name="app",
        fact_state="unmet",
        spec_commit="old-c1",
        targets={
            "rva23": TargetRequiresSummary(
                target_id="rva23",
                architecture="riscv64",
                status="satisfied",
                requires_build_count=1,
                requires_run_count=1,
                satisfied_count=2,
            ),
            "rva20": TargetRequiresSummary("rva20", "riscv64", "not_applicable"),
            "x86_64": TargetRequiresSummary(
                target_id="x86_64",
                architecture="x86_64",
                status="unmet",
                requires_build_count=0,
                requires_run_count=2,
                satisfied_count=0,
                unmet_count=1,
                unknown_count=1,
                unmet=(UnmetRequirement("requires_run", "cap", ">= 2", ("liba (= 1)",)),),
                unknown=(
                    UnknownRequirement(
                        "requires_run",
                        "(opt if extra)",
                        None,
                        "boolean or rich RPM dependency requires solver evaluation",
                    ),
                ),
            ),
        },
    )
    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite("creek", "app", spec_commit="old-c1", packaged_version="1.0"),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="app",
                    domain=REQUIRES_DOMAIN_ID,
                    fact_state="unmet",
                    fact_json=encode_requires_fact(req_fact),
                    input_fingerprint="fp-req-1",
                    stale_after_sec=3600,
                    next_due_at=900,
                ),
            ),
            now=100,
        )


def test_requires_listing_facet_and_detail_evidence_panel(
    tmp_path: Path, fixture_catalog: ResolvedCatalog
) -> None:
    db_path = tmp_path / "requires-web.sqlite3"
    _seed_unmet_dependency(db_path, fixture_catalog)
    now = 899
    app = create_app(db_path=db_path, catalog=fixture_catalog, clock=lambda: now)
    with TestClient(app) as client:
        filtered = client.get("/api/v1/packages?select=requires=unmet").raise_for_status().json()
        assert [p["name"] for p in filtered["items"]] == ["app"]
        url = "/api/v1/packages/app"
        response = client.get(url).raise_for_status()
        detail = response.json()
        assert detail["item"]["requires_state"] == "unmet"
        assert not detail["requires_pending"]
        assert detail["requires"]["targets"]["rva23"]["status"] == "satisfied"
        assert detail["requires"]["targets"]["x86_64"]["unmet"][0]["candidate_providers"] == [
            "liba (= 1)"
        ]
        html_list = client.get("/").raise_for_status().text
        html_detail = client.get("/packages/app").raise_for_status().text
        _assert_valid_html(html_list)
        _assert_valid_html(html_detail)
        assert "Direct RPM Dependency Evidence" in html_detail
        assert "Last dependency check" in html_list
        assert "liba (= 1)" in html_detail

        headers = {"If-None-Match": response.headers["etag"]}
        assert client.get(url, headers=headers).status_code == 304
        now = 900
        due = client.get(url, headers=headers)
        assert due.status_code == 200 and due.json()["requires_pending"]
        assert not due.json()["item"]["is_stale"]

        with closing(open_writer(db_path)) as writer:
            commit_package_batch(
                writer,
                sources=[PackageSourceWrite("creek", "app", spec_commit="new-c2")],
                now=now,
            )
        assert client.get("/api/v1/packages?select=requires=unmet").json()["total"] == 0
        history = client.get(url).raise_for_status().json()
        assert history["item"]["requires_state"] == "unknown"
        assert history["requires"]["fact_state"] == "unmet"
        page = client.get("/packages/app").raise_for_status().text
        _assert_valid_html(page)
        assert "Previous assessment:" in page and "old-c1" in page


def test_requires_disable_and_reenable_keep_prior_evidence_historical(
    tmp_path: Path, fixture_catalog_dir: Path
) -> None:
    db = tmp_path / "disabled.sqlite3"
    overlay = tmp_path / "lookout.toml"
    runtime = f'[runtime]\ndb_path="{db}"\n'
    overlay.write_text(runtime, encoding="utf-8")
    manager = CatalogManager(fixture_catalog_dir, overlay)
    _seed_unmet_dependency(db, manager.current)
    with TestClient(create_app(manager=manager, clock=lambda: 200)) as client:
        url = "/api/v1/packages/app"
        overlay.write_text(runtime + "[packages.app]\nmonitors.requires=false\n", encoding="utf-8")
        assert client.get(url).json()["requires_disabled"]
        with closing(open_writer(db)) as writer:
            commit_package_batch(
                writer,
                observations=[
                    ObservationWrite.inactive(
                        stream_id="creek",
                        name="app",
                        domain=REQUIRES_DOMAIN_ID,
                        state="untracked",
                        input_fingerprint="untracked",
                        next_due_at=0,
                        retain_prior_fact=True,
                    )
                ],
                now=200,
            )
        page = client.get("/packages/app").raise_for_status().text
        assert "Disabled by policy" in page and "Previous assessment:" in page
        assert client.get("/api/v1/packages?select=requires=unmet").json()["total"] == 0
        overlay.write_text(runtime, encoding="utf-8")
        pending = client.get(url).raise_for_status().json()
        assert not pending["requires_disabled"] and pending["requires_pending"]
        assert pending["requires"]["fact_state"] == "unmet"
