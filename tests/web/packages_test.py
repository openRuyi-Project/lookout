# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""End-to-end HTTP, SSR, OpenAPI, RFC 9457, and staleness-aware ETag contract tests."""

import json
import re
import shutil
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest
from djlint.lint import linter as djlint_linter
from djlint.settings import Config as DjlintConfig
from fastapi.testclient import TestClient
from httpx2 import Response

from lookout.config import CatalogManager, ResolvedCatalog, StreamConfig, atomic_write_bytes
from lookout.config.catalog import assemble_resolved_catalog
from lookout.config.streams import BuildTarget
from lookout.domains.contract import decode_record, json_adapter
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
from lookout.domains.requires.collector import collect_stream_requires
from lookout.domains.requires.models import (
    REQUIRES_DOMAIN_ID,
    ProvidedCapability,
    RequiresFact,
    TargetRequiresSummary,
    UnknownRequirement,
    UnmetRequirement,
    encode_requires_fact,
)
from lookout.domains.requires.repository import (
    BinaryProvider,
    ProviderMatch,
    PublishedSource,
    RepositoryIndex,
    lookup_key,
)
from lookout.domains.rpm_spec.models import (
    DisabledCheck,
    SpecChangelogEntry,
    SpecFact,
    SpecFileRef,
    TargetSpecSummary,
    encode_spec_fact,
)
from lookout.domains.upstream_requirements.models import (
    ReleaseScopeAssessment,
    UpstreamRequirementsFact,
    encode_upstream_requirements_fact,
)
from lookout.domains.upstream_version.models import (
    VERSION_DOMAIN_ID,
    SourceRevisionEvidence,
    TrackProbeEvidence,
    UpstreamVersionFact,
    WatchedTrackFact,
    encode_track_probe_evidence,
    encode_upstream_version_fact,
)
from lookout.kernel import (
    CapabilitySpec,
    ObservationWrite,
    PackageBuildWrite,
    PackageSourceWrite,
    SpecInventory,
    UpstreamEvidenceWrite,
    commit_package_batch,
    commit_upstream_evidence,
    open_reader,
    open_writer,
    read_meta_state,
    sync_catalog_streams,
)
from lookout.web.app import PROBLEM_MEDIA_TYPE, create_app
from lookout.web.context import source_permalink
from lookout.web.dependencies import Question, Site, Work


def _make_catalog() -> ResolvedCatalog:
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


def _fresh(
    name: str, domain: str, state: str, body: str, *, ttl: int = 3600, due: int = 3700
) -> ObservationWrite:
    return ObservationWrite.fresh(
        stream_id="creek",
        name=name,
        domain=domain,
        fact_state=state,
        fact_json=body,
        input_fingerprint=f"{name}:{domain}",
        stale_after_sec=ttl,
        next_due_at=due,
    )


def _obs_fact(
    stream: StreamConfig,
    package: str,
    srcmd5: str,
    builds: dict[str, tuple[str, ObsLastSuccess]],
) -> ObsBuildFact:
    return ObsBuildFact(
        name=package,
        obs_api_url=stream.obs_api_url,
        obs_project=stream.obs_project,
        in_obs_inventory=True,
        source_index_confirmed=True,
        targets={
            tid: ObsTargetBuild(
                target_id=tid,
                label=stream.targets[tid].label,
                repository=stream.targets[tid].repository,
                architecture=stream.targets[tid].architecture,
                flavors=(ObsFlavorBuild(package, status, srcmd5=srcmd5, last_success=success),),
                history_confirmed=True,
            )
            for tid, (status, success) in builds.items()
        },
    )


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


@pytest.fixture
def impact_client(tmp_path: Path) -> Iterator[TestClient]:
    """One library, one failing consumer, and one package without probes."""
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
        changelog=(SpecChangelogEntry("b" * 40, "2026-02-01", "Ada", "fix <libssl>"),),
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
                        CapabilitySpec("libssl.so.3", "provides", "rva23"),
                        CapabilitySpec("libssl.so.3", "provides", "x86_64"),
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
                    capabilities=(CapabilitySpec("libssl.so.3", "requires_run", "rva23"),),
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
                _fresh(
                    "openssl", "rpm_spec", "ok", encode_spec_fact(openssl_spec), ttl=300, due=400
                ),
                _fresh("gcc-c++", "obs_build", "failed", "{}", ttl=300, due=400),
            ),
            now=100,
        )

    with TestClient(create_app(db_path=db_path, catalog=catalog, clock=lambda: 120)) as client:
        yield client


def test_listing_html_and_json_share_single_query_contract(impact_client: TestClient) -> None:
    client = impact_client
    api_all = client.get("/api/v1/packages", params={"sort": "impact"})
    assert api_all.status_code == 200
    payload = api_all.json()
    assert [item["name"] for item in payload["items"]] == ["openssl", "gcc-c++", "unprobed"]
    assert payload["items"][0]["reverse_dep_count"] == 1
    assert "pkg_id" not in payload["items"][0]
    assert "summary_json" not in payload["items"][0]
    assert payload["facet_counts"]["check"] == {"ok": 2, "stale": 0, "error": 0}

    gcc = client.get("/api/v1/packages", params={"q": "gcc"}).raise_for_status().json()
    assert [item["name"] for item in gcc["items"]] == ["gcc-c++"]
    full_html = client.get("/", params={"q": "gcc"})
    assert full_html.status_code == 200
    assert 'id="package-search"' in full_html.text
    assert "/packages/gcc-c%2B%2B?stream=creek" in full_html.text
    assert full_html.text.index('id="package-search"') < full_html.text.index(
        'id="package-results"'
    )
    _assert_valid_html(full_html.text)

    assert "hx-get" not in full_html.text and "CVE" not in full_html.text
    assert "security%3Duntracked" not in full_html.text
    assert payload["facet_counts"]["security"] == {"untracked": 3}
    active = client.get("/", params={"select": "security=untracked"}).text
    assert "security=untracked (remove)" in active

    filtered_html = client.get("/", params={"select": "build:x86_64=failed", "page": 99})
    assert filtered_html.status_code == 200
    assert "build:x86_64=failed (remove)" in filtered_html.text
    _assert_valid_html(filtered_html.text)

    empty_html = client.get("/", params={"q": "nonexistent-pkg"})
    assert empty_html.status_code == 200
    assert "No matching packages." in empty_html.text
    _assert_valid_html(empty_html.text)


def test_subpackage_search_and_escaped_source_history(impact_client: TestClient) -> None:
    result = impact_client.get("/api/v1/packages", params={"q": "devel"}).raise_for_status()
    assert [item["name"] for item in result.json()["items"]] == ["openssl"]
    history = impact_client.get("/packages/openssl").raise_for_status().text
    assert "Git changelog at SPEC evaluation" in history and "fix &lt;libssl&gt;" in history
    assert "/packages/gcc-c%2B%2B?stream=creek" in history
    assert "requires_run: libssl.so.3" in history
    _assert_valid_html(history)


def test_dependents_are_distinct_target_matched_and_bounded(tmp_path: Path) -> None:
    db = tmp_path / "degree.db"
    catalog = _make_catalog()
    edges = (
        CapabilitySpec("ssl", "requires_run", "rva23"),
        CapabilitySpec("ssl", "requires_build", "rva23"),
    )
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite(
                    "creek", "lib",
                    capabilities=(*edges, CapabilitySpec("ssl", "provides", "rva23")),
                ),
                PackageSourceWrite(
                    "creek", "aaa", capabilities=(CapabilitySpec("ssl", "requires_run", "x86_64"),)
                ),
                *(PackageSourceWrite("creek", f"p{i:02}", capabilities=edges) for i in range(21)),
            ],
        )
    with TestClient(create_app(db_path=db, catalog=catalog)) as client:
        data = client.get("/api/v1/packages/lib").raise_for_status().json()
        assert data["item"]["reverse_dep_count"] == 21
        assert data["dependents"] == [
            dict(name=f"p{i:02}", relation="requires_build", capability_name="ssl",
                 target_id="rva23")
            for i in range(20)
        ]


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
    obs_fact = _obs_fact(
        stream,
        "gcc-c++",
        "md5-new",
        {
            "rva23": (
                "failed",
                ObsLastSuccess(completed_at=90, version="14.1.0", srcmd5="md5-old"),
            ),
            "x86_64": (
                "succeeded",
                ObsLastSuccess(completed_at=95, version="14.1.0", srcmd5="md5-new"),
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
                _fresh("gcc-c++", "rpm_spec", "ok", encode_spec_fact(spec_fact)),
                _fresh(
                    "gcc-c++", "obs_build", obs_fact.fact_state, encode_obs_build_fact(obs_fact)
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
        assert "Not all active builds match" in html_res.text
        assert "Failed · rva23" in html_res.text
        assert "different digest" in html_res.text and "1970-01-01 00:01 UTC" in html_res.text
        assert "14.1.0" in html_res.text
        _assert_valid_html(html_res.text)


def _assert_problem(response: Response, status: int) -> None:
    assert response.status_code == status
    assert response.headers["content-type"] == PROBLEM_MEDIA_TYPE
    problem = response.json()
    assert problem["status"] == status and problem["type"] == "about:blank"
    assert problem["instance"] == response.request.url.path
    assert problem["title"] and problem["detail"]


@pytest.mark.parametrize("path", ["/api/v1/packages", "/api/v1/worklist"])
def test_published_paging_bounds(published_client: TestClient, path: str) -> None:
    client = published_client
    operation = client.get("/openapi.json").raise_for_status().json()["paths"][path]["get"]
    fields = {p["name"]: p["schema"] for p in operation["parameters"]}
    # The external contract is fixed independently of the kernel's validation constants.
    for key, expected_max in (("page", None), ("per_page", 200)):
        field = fields[key]
        assert field["type"] == "integer" and field["minimum"] == 1
        assert field.get("maximum") == expected_max
        for bound, step in (("minimum", -1), ("maximum", 1)):
            if bound not in field:
                continue
            limit = field[bound]
            assert client.get(path, params={key: limit}).status_code == 200
            invalid = client.get(path, params={key: limit + step}, headers={"If-None-Match": "*"})
            _assert_problem(invalid, 422)
    # Length applies after trimming. A raw maxLength would reject a valid search.
    q = "x" * 100
    assert client.get(path, params={"q": f" {q} "}).raise_for_status().json()["q"] == q
    _assert_problem(client.get(path, params={"q": q + "x"}, headers={"If-None-Match": "*"}), 422)


def test_openapi_wire_constraints_match_rejected_requests(published_client: TestClient) -> None:
    paths = published_client.get("/openapi.json").raise_for_status().json()["paths"]
    for path, operation in paths.items():
        if not path.startswith("/api/v1/"):
            continue
        params = {p["name"]: p["schema"] for p in operation["get"]["parameters"]}
        stream = next(s for s in params["stream"]["anyOf"] if s["type"] == "string")
        url = path.replace("{name}", "alpha")
        assert re.search(stream["pattern"], " creek ")
        for blank in ("", " ", "\x85"):
            assert not re.search(stream["pattern"], blank)
            _assert_problem(published_client.get(url, params={"stream": blank}), 422)
        if "name" in params:
            assert not re.search(params["name"]["pattern"], ":")
            _assert_problem(published_client.get(path.replace("{name}", "%3A")), 422)
        if "select" in params:
            pattern = params["select"]["items"]["pattern"]
            assert re.search(pattern, "build:rva23=failed")
            for invalid in ("", "0=0", "check:typo"):
                assert not re.search(pattern, invalid)
                _assert_problem(published_client.get(url, params={"select": invalid}), 422)


def test_validation_and_missing_resources_take_precedence_over_304(
    published_client: TestClient,
) -> None:
    client = published_client
    for suffix, status in (
        ("?select=unknown_facet=1", 422),
        ("?page=not-an-int", 422),
        ("?sort=random", 422),
        ("/%20", 422),
        ("?stream=missing", 404),
        ("?stream=", 422),
        ("?select=build:retired=failed", 422),
        ("/missing", 404),
    ):
        res = client.get("/api/v1/packages" + suffix, headers={"If-None-Match": "*"})
        _assert_problem(res, status)
    missing_html = client.get("/packages/missing", headers={"Accept": "text/html"})
    assert missing_html.status_code == 404
    assert "text/html" in missing_html.headers["content-type"]
    _assert_valid_html(missing_html.text)
    rejected = client.post("/api/v1/packages")
    _assert_problem(rejected, 405)
    assert "GET" in rejected.headers["allow"]


def test_api_schema_matches_available_representations(published_client: TestClient) -> None:
    spec = published_client.get("/openapi.json").raise_for_status().json()
    schemas = spec["components"]["schemas"]
    assert {"PackageListView", "PackageDetailView", "ProblemDetails"} <= schemas.keys()
    serialized = json.dumps(schemas)
    assert '"pkg_id"' not in serialized and '"summary_json"' not in serialized
    paths = spec["paths"]
    assert "/" not in paths and "/packages/{name}" not in paths
    assert set(paths["/healthz"]["get"]["responses"]) == {"200"}
    assert set(paths["/readyz"]["get"]["responses"]) == {"200", "503"}
    problem = {PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetails"}}}
    assert paths["/readyz"]["get"]["responses"]["503"]["content"] == problem
    for path in ("/api/v1/packages", "/api/v1/packages/{name}", "/api/v1/worklist"):
        responses = paths[path]["get"]["responses"]
        statuses = {"404", "422", "503"}
        if path == "/api/v1/worklist":
            statuses.add("409")
            assert "304" not in responses
        else:
            assert "409" not in responses and "content" not in responses["304"]
        for status in statuses:
            assert responses[status]["content"] == problem


def test_listing_etag_tracks_deadlines_without_db_writes(tmp_path: Path) -> None:
    db = tmp_path / "listing.db"
    catalog = _make_catalog()
    with closing(open_writer(db, now=100)) as writer:
        sync_catalog_streams(writer, catalog, now=100)
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", n) for n in ("openssl", "curl")],
            observations=[
                _fresh("openssl", "security", "clean", "{}", ttl=60, due=200),
                _fresh("curl", "security", "clean", "{}", ttl=100, due=250),
            ],
            now=100,
        )
        initial = read_meta_state(writer)
        assert initial.next_stale_at == 160

    # A reader must cross both deadlines even though the stored watermark stays at 160.
    url = "/api/v1/packages"
    examples: dict[int, Response] = {}
    now = 159
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: now)) as client:
        for now, stale in ((159, 0), (160, 1), (170, 1), (199, 1), (200, 2)):
            response = client.get(url).raise_for_status()
            assert response.json()["revision"] == initial.revision, now
            assert response.json()["facet_counts"]["check"] == {
                "ok": 2 - stale,
                "stale": stale,
                "error": 0,
            }
            tag = response.headers["etag"]
            first = examples.setdefault(stale, response)
            assert first.headers["etag"] == tag and first.content == response.content
            for previous, sample in examples.items():
                known = sample.headers["etag"]
                for candidate in (known, f"W/{known}"):
                    checked = client.get(url, headers={"If-None-Match": candidate})
                    assert checked.status_code == (304 if previous == stale else 200)
                    assert checked.content == (b"" if previous == stale else response.content)
                    assert checked.headers["etag"] == tag

        html_auto = client.get("/").headers["etag"]
        client.cookies.set("__Host-theme", "dark")
        html_dark = client.get("/").headers["etag"]
        assert len({html_auto, html_dark, examples[2].headers["etag"]}) == 3
    with closing(open_reader(db)) as reader:
        assert read_meta_state(reader) == initial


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

    success = ObsLastSuccess(completed_at=90, version="3.3.2", srcmd5="md5-ok")
    obs_fact = _obs_fact(stream, "openssl", "md5-ok", {"rva23": ("succeeded", success)})
    status = _fresh("openssl", "obs_build", "succeeded", encode_obs_build_fact(obs_fact), due=200)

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
            observations=(status,),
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
                    input_fingerprint=status.input_fingerprint,
                    stale_after_sec=3600,
                    next_due_at=3800,
                ),
            ),
            now=3650,
        )

    now = 3699
    with TestClient(create_app(manager=manager, clock=lambda: now)) as client:
        r3699 = client.get("/api/v1/packages/openssl")
        assert r3699.status_code == 200
        assert r3699.json()["obs_build"]["current_source_match"] is True
        etag_3699 = r3699.headers["etag"]
        assert (
            client.get("/api/v1/packages/openssl", headers={"If-None-Match": etag_3699}).status_code
            == 304
        )

        # At t=3700, upstream source_index expires while observation check (stale_at=7250) is fresh.
        now = 3700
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
        assert "Previous target" in html
        now = 7250
        stale = client.get("/packages/openssl").raise_for_status().text
        assert "Previous build results · stale" in stale
        assert "badge-ok" not in stale.split('id="obs-heading"')[1].split("</section>")[0]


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


def test_listing_form_preserves_page_size_and_active_filters(tmp_path: Path) -> None:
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

        filtered = client.get("/", params={"select": "buildsystem=cmake", "per_page": 1})
        form = filtered.text.split('id="package-filter-form"', 1)[1].split("</form>", 1)[0]
        assert 'name="select" value="buildsystem=cmake"' in form
        assert "matching packages: 1" in filtered.text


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
                _fresh(
                    "glibc",
                    VERSION_DOMAIN_ID,
                    ver_fact.fact_state,
                    encode_upstream_version_fact(ver_fact),
                )
            ],
            now=100,
        )


def test_web_renders_upstream_version_commit_and_watch_evidence(
    tmp_path: Path, fixture_catalog: ResolvedCatalog
) -> None:
    db = tmp_path / "lookout.db"
    _seed_upstream_comparison(db, fixture_catalog)
    now = 120
    with TestClient(create_app(db_path=db, catalog=fixture_catalog, clock=lambda: now)) as client:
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
        assert "Last known:" in stale.text and "Last known:" not in page.text
        assert "Previous comparison:" in stale.text and "Commit changed" not in stale.text


def test_track_probe_time_is_not_a_local_recheck_or_another_probe(
    tmp_path: Path, fixture_catalog: ResolvedCatalog
) -> None:
    db = tmp_path / "probes.db"
    _seed_upstream_comparison(db, fixture_catalog)
    primary, watch = (fixture_catalog.tracks[k] for k in ("glibc@commits", "glibc"))

    def probe(evidence: TrackProbeEvidence) -> UpstreamEvidenceWrite:
        return UpstreamEvidenceWrite.fresh(
            domain=VERSION_DOMAIN_ID,
            subject_key=evidence.track_id,
            input_fingerprint=evidence.track_fingerprint,
            evidence_json=encode_track_probe_evidence(evidence),
            stale_after_sec=3600,
            next_due_at=3600,
        )

    tip = TrackProbeEvidence(
        primary.track_id, primary.source, primary.fingerprint, "master", "abcdef" + "b" * 34
    )
    release = TrackProbeEvidence(watch.track_id, watch.source, watch.fingerprint, "2.40")
    with closing(open_writer(db)) as writer, TestClient(
        create_app(db_path=db, catalog=fixture_catalog, clock=lambda: 420)
    ) as client:
        commit_upstream_evidence(writer, [probe(tip), probe(release)], now=60)
        url = "/api/v1/packages/glibc"
        first = client.get(url).raise_for_status()
        assert first.json()["probe_checked_at"] == {"glibc@commits": 60, "glibc": 60}
        commit_upstream_evidence(
            writer,
            [
                UpstreamEvidenceWrite.revalidated(
                    domain=VERSION_DOMAIN_ID,
                    subject_key=primary.track_id,
                    input_fingerprint=primary.fingerprint,
                    stale_after_sec=3600,
                    next_due_at=3600,
                )
            ],
            now=240,
        )
        again = client.get(url, headers={"If-None-Match": first.headers["etag"]})
        assert again.json()["probe_checked_at"] == {"glibc@commits": 240, "glibc": 60}
        html = client.get("/packages/glibc").text
        assert "1970-01-01 00:04 UTC" in html and "Local comparison checked" in html
        commit_upstream_evidence(
            writer,
            [
                probe(replace(tip, revision="e" * 40)),
                probe(replace(release, track_fingerprint="reused-track")),
            ],
            now=360,
        )
        assert client.get(url).json()["probe_checked_at"] == {}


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
        assert api1["upstream_tracking"]["pending_collection"] is False
        assert first.text.count("glibc@commits") == 1

        # Notes change the detail representation, not the collection schedule.
        overlay.write_text(
            f'[runtime]\ndb_path = "{db.as_posix()}"\n'
            '[packages.glibc]\nnotes = "Pinned upstream master branch."\n',
            encoding="utf-8",
        )
        second = client.get("/packages/glibc", headers={"If-None-Match": etag1})
        assert second.status_code == 200
        assert "Pinned upstream master branch." in second.text
        assert "Previous comparison:" not in second.text

        # Policy edit before next collect pass flags pending_collection without server restart.
        overlay.write_text(
            f'[runtime]\ndb_path = "{db.as_posix()}"\n\n'
            "[packages.glibc]\ncompare = false\n",
            encoding="utf-8",
        )
        api3 = client.get("/api/v1/packages/glibc").raise_for_status().json()
        assert api3["upstream_tracking"]["comparison_track"] is None
        assert api3["upstream_tracking"]["pending_collection"] is True
        assert api3["upstream_version"] == api1["upstream_version"]
        page3 = client.get("/packages/glibc").raise_for_status().text
        _assert_valid_html(page3)
        assert "Tracking changed." in page3 and "Previous comparison:" in page3
        assert "Commit changed" not in page3
        assert "Version comparison disabled." in page3 and "glibc@commits" in page3

        # Corrupt overlay retains last known-good snapshot instead of returning 500.
        overlay.write_text("[runtime\nbroken =", encoding="utf-8")
        assert client.get("/packages/glibc").raise_for_status().text == page3

        # Corrupt hot_catalog_dir falls back to built-in catalog while keeping valid overlay rules.
        hot_dir = tmp_path / "hot"
        shutil.copytree(fixture_catalog_dir, hot_dir)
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
        assert recovered["upstream_tracking"]["comparison_track"] == "glibc@commits"
        assert recovered["upstream_tracking"]["pending_collection"] is False


def test_untracked_package_links_to_the_exact_spec_and_disabled_check(
    fixture_catalog: ResolvedCatalog,
    tmp_path: Path,
) -> None:
    db = tmp_path / "untracked.db"
    spec = SpecFact(
        spec_path="SPECS/python-demo/demo+pkg.spec",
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
            "rva23": TargetSpecSummary(
                "rva23", "riscv64", "ok", "1.2.0", "1",
                check_state="empty", disabled_by=DisabledCheck(76, "tests"),
            ),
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
            publication=SpecInventory(
                "creek", fixture_catalog, None, "a" * 40, frozenset({"python-demo"})
            ),
            observations=[
                _fresh("python-demo", "rpm_spec", "ok", encode_spec_fact(spec), due=3650)
            ],
            now=50,
        )

    with TestClient(create_app(db_path=db, catalog=fixture_catalog, clock=lambda: 60)) as client:
        detail = client.get("/api/v1/packages/python-demo").raise_for_status().json()
        tracking = detail["upstream_tracking"]
        assert not tracking["track_defined"] and not tracking["pending_collection"]
        expected = f"https://github.com/openRuyi-Project/openRuyi/blob/{spec.spec_commit}"
        assert detail["spec_url"] == expected + "/SPECS/python-demo/demo%2Bpkg.spec"
        html = client.get("/packages/python-demo").raise_for_status().text
        assert "No upstream track" in html
        assert f'href="{detail["spec_url"]}#L76"' in html
        _assert_valid_html(html)
    stream = fixture_catalog.streams["creek"]
    for repo, path in (
        ("https://github.com.evil.example/org/repo", spec.spec_path),
        (stream.git_repo_url, "SPECS/python-demo/../other.spec"),
    ):
        assert source_permalink(
            replace(stream, git_repo_url=repo), replace(spec, spec_path=path),
            spec.name, spec.spec_commit,
        ) is None


def test_shadowed_note_does_not_invalidate_web_responses(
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
        assert old.json()["upstream_tracking"]["notes"] == "local"
        listing = client.get("/api/v1/packages").raise_for_status()
        path = directory / "packages.toml"
        atomic_write_bytes(
            path, path.read_bytes().replace(b"glibc = {", b'glibc = { notes = "LTS",')
        )
        updated = client.get(url, headers={"If-None-Match": old.headers["etag"]})
        assert updated.status_code == 304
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
                _fresh("app", REQUIRES_DOMAIN_ID, "unmet", encode_requires_fact(req_fact), due=900),
            ),
            now=100,
        )


def test_upgrade_panel_follows_evidence_not_just_impact(tmp_path: Path) -> None:
    db = tmp_path / "upgrade.sqlite3"
    catalog = _make_catalog()
    domain = "upstream_requirements"
    fact = UpstreamRequirementsFact(
        "snapshot", "not_applicable", None, "PyPI", "example",
        ReleaseScopeAssessment("1+local", "unsupported", note="Not a public PyPI version"),
        ReleaseScopeAssessment(None, "not_applicable"), catalog.dependencies.fingerprint,
    )
    with (
        closing(open_writer(db)) as writer,
        TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: 100)) as client,
    ):
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", n) for n in ("other", "snapshot", "failed")],
            observations=[
                ObservationWrite.inactive(
                    stream_id="creek", name="other", domain=domain, state="not_applicable",
                    input_fingerprint="inactive", next_due_at=0,
                ),
                _fresh(fact.name, domain, fact.fact_state, encode_upstream_requirements_fact(fact)),
                ObservationWrite.failed(
                    stream_id="creek", name="failed", domain=domain, error="release unavailable",
                    input_fingerprint="retry", stale_after_sec=0, next_due_at=200,
                ),
            ],
            now=100,
        )
        assert "upstream-reqs-heading" not in client.get("/packages/other").raise_for_status().text
        for name, reason in [
            ("snapshot", "Not a public PyPI version"), ("failed", "release unavailable")
        ]:
            page = client.get(f"/packages/{name}").raise_for_status().text
            assert 'href="#upstream-reqs-heading"' in page
            assert 'id="upstream-reqs-heading"' in page and reason in page
            assert "No applicable declarations" not in page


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
        assert "Dependency worklist" not in html_detail and ">Coverage</a>" not in html_detail
        assert "CISA additions" in html_detail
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


def test_published_providers_follow_target_and_both_clocks(
    tmp_path: Path, fixture_catalog: ResolvedCatalog
) -> None:
    db = tmp_path / "providers.db"
    stream = fixture_catalog.streams["creek"]
    cap = "pkgconfig(bzip2)"
    targets = ("rva20", "rva23")
    edges = tuple(CapabilitySpec(cap, "requires_build", tid) for tid in targets)
    perl = PackageSourceWrite(
        "creek", "perl", capabilities=(*edges, CapabilitySpec("/bin/sh", "requires_run", "rva20"))
    )
    consumer = PackageSourceWrite("creek", "consumer", capabilities=edges[:1])
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, fixture_catalog)
        commit_package_batch(
            writer, sources=[perl, consumer], now=100,
            publication=SpecInventory(
                "creek", fixture_catalog, None, "a" * 40, frozenset({"perl", "consumer"})
            ),
        )
        collect_stream_requires(writer, fixture_catalog, "creek", now=100)
        writes: list[UpstreamEvidenceWrite] = []
        for tid in targets:
            index = RepositoryIndex(
                f"https://example.org/{tid}/repodata/repomd.xml", 90, "c" * 64,
                {cap: (ProvidedCapability("bzip2-devel", "= 1.0.6"),),
                 "/bin/sh": (ProvidedCapability("bash"),)} if tid == "rva20" else {cap: ()},
            )
            writes.append(UpstreamEvidenceWrite.fresh(
                domain="rpmmd",
                subject_key=lookup_key(stream, stream.targets[tid]),
                input_fingerprint=tid,
                evidence_json=json_adapter(RepositoryIndex).dump_json(index).decode(),
                stale_after_sec=60 if tid == "rva20" else 86400,
                next_due_at=160,
            ))
        commit_upstream_evidence(writer, writes, now=100)

    now = 159
    with TestClient(create_app(db_path=db, catalog=fixture_catalog, clock=lambda: now)) as client:
        url = "/api/v1/packages/perl"
        response = client.get(url).raise_for_status()
        data = response.json()
        assert data["requires"]["fact_state"] == data["item"]["requires_state"] == "unmet"
        repos = data["published_providers"]
        assert repos["rva20"]["gaps"][0]["providers"] == ["bzip2-devel (= 1.0.6)"]
        assert repos["rva20"]["unknown"][0]["providers"] == ["bash"]
        assert repos["rva23"]["gaps"][0]["status"] == "not_seen"
        page = client.get("/packages/perl").raise_for_status().text
        _assert_valid_html(page)
        assert "bzip2-devel (= 1.0.6)" in page and "Not seen in primary metadata" in page
        assert "Published RPMs explain 1/2 visible SPEC gaps" in page
        folded = page.index("Explained by published RPMs")
        assert page.index("Not seen in primary metadata") < folded < page.index("bzip2-devel")
        assert "Other unknown requirements: 1" in page
        assert 'href="/dependencies?stream=creek&amp;source=perl"' in page
        covered = client.get("/packages/consumer").raise_for_status().text
        assert "Providers found" in covered and "Published RPMs explain 1/1" in covered
        assert "q=consumer" not in covered

        headers = {"If-None-Match": response.headers["etag"]}
        assert client.get(url, headers=headers).status_code == 304
        now = 160
        expired = client.get(url, headers=headers)
        assert expired.status_code == 200 and expired.json()["revision"] == data["revision"]
        repo = expired.json()["published_providers"]["rva20"]
        assert repo["state"] == "stale" and not repo["gaps"]
        assert "bzip2-devel" not in client.get("/packages/perl").text
        expired_page = client.get("/packages/consumer").raise_for_status().text
        assert "Providers found" not in expired_page
        assert "1 without current repository evidence" in expired_page
        now = 100 + 21600
        pending = client.get(url).raise_for_status().json()
        assert pending["requires_pending"] and not pending["published_providers"]


def _identity(
    stream: StreamConfig, directory: str, rpm: str, *, version: str = "1",
    sources: tuple[SpecFileRef, ...] = (),
) -> ObservationWrite:
    targets = {
        tid: TargetSpecSummary(
            tid,
            t.architecture,
            "ok",
            version,
            "1",
            rpm_name=rpm,
            subpackages=(rpm + "-gui",),
            runtime_owners=(("tk", None, (rpm + "-gui",)),),
        )
        for tid, t in stream.targets.items()
    }
    spec = SpecFact(
        spec_path=f"SPECS/{directory}/file.spec",
        spec_sha256="a" * 64,
        spec_commit="abc",
        name=directory,
        version=version,
        release="1",
        summary=None,
        license=None,
        url=None,
        description=None,
        buildsystem=None,
        go_module=None,
        sources=sources,
        subpackages=(rpm + "-gui",),
        patch_cves=(),
        changelog_cves=(),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets=targets,
    )
    return _fresh(directory, "rpm_spec", "ok", encode_spec_fact(spec))


def test_watch_retains_current_subpackage_dependency_evidence(
    tmp_path: Path, fixture_catalog: ResolvedCatalog,
) -> None:
    stream = fixture_catalog.streams["creek"]
    db = tmp_path / "links.db"
    names = frozenset({"avahi", "tk"})
    now = 101
    with closing(open_writer(db)) as w:
        sync_catalog_streams(w, fixture_catalog, now=100)
        commit_package_batch(
            w,
            sources=[
                PackageSourceWrite("creek", n, spec_commit="abc", packaged_version="1")
                for n in names
            ],
            observations=[_identity(stream, "avahi", "main", sources=(SpecFileRef(0, "local"),))],
            publication=SpecInventory("creek", fixture_catalog, None, "a" * 40, names),
            now=100,
        )
    with TestClient(create_app(db_path=db, catalog=fixture_catalog, clock=lambda: now)) as client:
        url = "/api/v1/packages/avahi?stream=creek"
        data = client.get(url).raise_for_status().json()
        assert data["item"]["tracking_mode"] == "watching"
        (edge,) = data["runtime_links"]
        assert (edge["owner"], edge["name"]) == ("main-gui", "tk")
        assert set(edge["targets"]) == set(stream.targets)
        html = client.get("/packages/avahi").raise_for_status().text
        assert 'href="/packages/tk?stream=creek"' in html and "main-gui" in html
        now = 3700
        assert not client.get(url).raise_for_status().json()["runtime_links"]


def test_dependency_review_has_two_independent_paging_units(published_client: TestClient) -> None:
    client = published_client
    work = decode_record(Work, client.get("/api/v1/dependencies").text)
    cap = "crate(example/feature)"
    hit = ProviderMatch("requires_run", cap, None, "not_seen", owners=("binary+feature",))
    sites = [Site(f"example-{i}", "rva23", "1", hit) for i in range(26)]
    first = Question("not_seen", hit.relation, cap, None, len(sites), sites)
    others = [
        replace(first, capability=f"crate(item-{i})", sites=sites[:1], packages=1)
        for i in range(25)
    ]
    path = "/dependencies?view=missing&family=rust"
    with patch("lookout.web.dependencies.dependency_work", return_value=replace(
        work, groups=[first, *others],
    )):
        page = client.get(path).raise_for_status().text
        assert page.count("data-group=") == 25 and "See all 26 records" in page
        assert "example-25" not in page and first.key in page
        last = client.get(path + "&page=2").raise_for_status().text
        assert last.count("data-group=") == 1 and "crate(item-24)" in last
        detail = client.get(path + "&group=" + first.key + "&page=2").raise_for_status().text
        assert "example-25" in detail and "example-24" not in detail
        assert "Back to groups" in detail and "#g-" + first.key in detail
        assert client.get(path + "&group=" + "0" * 64).status_code == 404
        exact = client.get("/dependencies?source=example-2").raise_for_status().text
        assert "1 group · 1 source package" in exact and "example-20" not in exact
        hits = client.get("/dependencies?q=binary%2Bfeature").raise_for_status().text
        assert "26 groups · 26 source packages" in hits
        assert "data-group=" not in client.get("/dependencies?view=missing&family=other").text


def test_dependency_sole_provider_must_be_unambiguous(published_client: TestClient) -> None:
    work = decode_record(Work, published_client.get("/api/v1/dependencies").text)
    hit = ProviderMatch("requires_build", "cmake(Qt)", ">= 6", "name_only",
                        providers=("qt-devel",), provider_sources=(None,))
    sites = [
        Site("app", "rva23", "1", hit),
        Site("other", "rva20", "1", replace(hit, truncated=True)),
    ]
    group = Question("name_only", hit.relation, hit.capability_name, ">= 6", 2, sites)
    with patch("lookout.web.dependencies.dependency_work", return_value=replace(
        work, groups=[group],
    )):
        path = "/dependencies?view=unverified"
        page = published_client.get(path).raise_for_status().text
        assert "qt-devel · 1" in page and "2 source packages" in page
        result = published_client.get(path + "&provider=qt-devel").raise_for_status().text
        assert "1 source package" in result and "/packages/other?" not in result
        assert "No capability version" in result and "No provider seen in" not in result
        assert published_client.get(path + "&family=rust").status_code == 422


def test_worklist_preserves_target_proof_and_expires_independently(tmp_path: Path) -> None:
    catalog = _make_catalog()
    stream = catalog.streams["creek"]
    db = tmp_path / "work.db"
    pkg = "git-dir"
    with closing(open_writer(db, now=100)) as w:
        sync_catalog_streams(w, catalog, now=100)
        edges = tuple(
            CapabilitySpec(cap, "requires_run", tid, bound)
            for tid in stream.targets
            for cap, bound in (("tk", None), ("qt", ">= %{lookout_buildroot_evr}"))
        )
        commit_package_batch(
            w,
            sources=[
                PackageSourceWrite(
                    "creek", pkg, spec_commit="abc", packaged_version="1", capabilities=edges
                )
            ],
            publication=SpecInventory("creek", catalog, None, "a" * 40, frozenset({pkg})),
            now=100,
        )
        commit_package_batch(w, observations=[_identity(stream, pkg, "git")], now=100)
        collect_stream_requires(w, catalog, "creek", now=100)
        for tid, target in stream.targets.items():
            candidate = BinaryProvider("libtk", source_name="tk", checksum="b" * 64)
            floor = ">= 6.2" if tid == "x86_64" else ">= 6.1"
            release = PublishedSource(
                "git.src.rpm", "0.9", (("tk", None, "git-gui"), ("qt", floor, "git-gui"))
            )
            idx = RepositoryIndex(
                "https://example.org/repomd.xml",
                88,
                "c" * 64,
                {
                    "tk": (candidate,) if tid == "x86_64" else (),
                    "qt": (ProvidedCapability("libqt", "= 6.3"),),
                },
                sources={"git": (release,)},
            )
            commit_upstream_evidence(
                w,
                [
                    UpstreamEvidenceWrite.fresh(
                        domain="rpmmd",
                        subject_key=lookup_key(stream, target),
                        input_fingerprint=tid,
                        evidence_json=json_adapter(RepositoryIndex).dump_json(idx).decode(),
                        stale_after_sec=60 if tid == "x86_64" else 7200,
                        next_due_at=160,
                    )
                ],
                now=100,
            )

    now = 159
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: now)) as client:
        path = "/api/v1/dependencies?stream=creek"
        work = client.get(path).raise_for_status().json()
        assert (work["matched"], work["unchecked"], len(work["groups"])) == (1, 0, 1)
        assert work["unknown"] == 2
        assert {
            s["target"]: (s["evidence"]["status"], s["evidence"]["owner_constraint"])
            for s in work["buildroot"]
        } == {"rva23": ("unknown", ">= 6.1"), "x86_64": ("unknown", ">= 6.2")}
        gap = work["groups"][0]
        assert gap["status"] == "not_seen" and gap["packages"] == 1
        assert [s["target"] for s in gap["sites"]] == ["rva23"]
        assert gap["sites"][0]["evidence"]["owners"] == ["git-gui"]
        assert gap["sites"][0]["spec_version"] == "1"
        assert gap["sites"][0]["evidence"]["owner_version"] == "0.9"
        assert work["checked_at"]["rva23"] == 100 and work["published_at"]["rva23"] == 88
        page = client.get("/dependencies").raise_for_status().text
        _assert_valid_html(page)
        assert "No groups in this view" in page and "data-group=" not in page
        page = client.get("/dependencies?view=missing").raise_for_status().text
        _assert_valid_html(page)
        assert "git-gui" in page and "git-dir" in page
        assert "SPEC 1 · published 0.9" in page
        assert "1 group · 1 source package" in page and "Runtime · No provider seen" in page
        dossier = client.get("/packages/git-dir").raise_for_status().text
        _assert_valid_html(dossier)
        assert "Delivery by target" in dossier and "0.9" in dossier and "git-gui" in dossier
        assert "libtk" in dossier and "name=tk&amp;target=x86_64" in dossier
        for html in (page, dossier):
            assert "libqt (= 6.3)" in html and "Published Requires:" in html
            assert "qt &gt;= 6.1" in html and "qt &gt;= 6.2" in html
            assert "lookout_buildroot_evr" not in html

        now = 160
        expired = client.get(path).raise_for_status().json()
        assert expired["revision"] == work["revision"] and expired["groups"] == work["groups"]
        assert expired["matched"] == 0 and expired["unchecked"] == 1
        assert expired["repositories"]["x86_64"] == "stale"
        assert "x86_64" not in expired["checked_at"]
        assert [s["target"] for s in expired["buildroot"]] == ["rva23"]
        dossier = client.get("/packages/git-dir").raise_for_status().text
        assert "libtk" not in dossier and "qt &gt;= 6.2" not in dossier

        now = 3700
        overdue = client.get(path).raise_for_status().json()
        assert overdue["skipped"] == 1 and not overdue["groups"] and not overdue["buildroot"]
        assert "Partial coverage" in client.get("/dependencies").text
        old = client.get("/packages/git-dir").text
        assert "Previous assessment" in old and "No SPEC provider seen" not in old
        assert not client.get("/api/v1/packages/git-dir").json()["rpm_names"]


def test_rpm_redirect_requires_unique_current_binding(tmp_path: Path) -> None:
    catalog = _make_catalog()
    stream = catalog.streams["creek"]
    db = tmp_path / "resolve.db"
    now = 100
    path = "/rpm-source?stream=creek&name=java-21-openjdk&target=rva23&target=x86_64"
    with (
        closing(open_writer(db, now=100)) as w,
        TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: now)) as client,
    ):
        sync_catalog_streams(w, catalog, now=100)
        assert client.get(path).status_code == 503
        names = frozenset({"openjdk-21", "other-dir"})
        commit_package_batch(
            w,
            sources=[
                PackageSourceWrite("creek", n, spec_commit="abc", packaged_version="1")
                for n in names
            ],
            publication=SpecInventory("creek", catalog, None, "a" * 40, names),
            now=100,
        )
        assert client.get(path).status_code == 409
        commit_package_batch(
            w, observations=[_identity(stream, "openjdk-21", "java-21-openjdk")], now=100
        )
        redirect = client.get(path, follow_redirects=False)
        assert redirect.status_code == 303
        assert redirect.headers["location"] == "/packages/openjdk-21?stream=creek"
        assert client.get(path + "&target=unconfigured").status_code == 422
        now = 3700
        assert client.get(path).status_code == 409
        now = 101
        commit_package_batch(
            w, observations=[_identity(stream, "other-dir", "java-21-openjdk")], now=101
        )
        assert client.get(path).status_code == 409
