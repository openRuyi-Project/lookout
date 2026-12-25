# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Integration tests for M3.2 PyPI upstream_requirements across streams, mappings, and Web."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import httpx2
import pytest
from djlint.lint import linter as djlint_linter
from djlint.settings import Config as DjlintConfig
from fastapi.testclient import TestClient

from lookout.config import (
    BuildTarget,
    DependencyConfig,
    PackagePolicy,
    PackageRules,
    ResolvedCatalog,
    StreamConfig,
    VersionTrack,
)
from lookout.config.catalog import assemble_resolved_catalog
from lookout.domains.rpm_spec.models import (
    SPEC_DOMAIN_ID,
    SpecFact,
    SpecFileRef,
    TargetSpecSummary,
    encode_spec_fact,
)
from lookout.domains.upstream_requirements.collector import (
    UpstreamRequirementsCollectError,
    UpstreamRequirementsScheduleConfig,
    collect_upstream_requirements,
)
from lookout.domains.upstream_requirements.models import (
    UPSTREAM_REQUIREMENTS_DOMAIN_ID,
    decode_upstream_requirements_fact,
)
from lookout.domains.upstream_version.models import (
    VERSION_DOMAIN_ID,
    UpstreamVersionFact,
    encode_upstream_version_fact,
)
from lookout.kernel import (
    ObservationWrite,
    PackageSourceWrite,
    SpecInventory,
    commit_package_batch,
    open_reader,
    open_writer,
    read_meta_state,
    sync_catalog_streams,
)
from lookout.web.app import create_app

_BLOCKED = "/api/v1/packages?select=upstream_requirements=blocked"


class _FakePyPiClient(httpx2.Client):
    def __init__(self, payloads: dict[str, dict[str, object] | int]) -> None:
        self.payloads = payloads
        self.calls: list[str] = []
        self.validators: list[str | None] = []
        super().__init__(transport=httpx2.MockTransport(self._respond), trust_env=False)

    def _respond(self, request: httpx2.Request) -> httpx2.Response:
        url = str(request.url)
        self.calls.append(url)
        self.validators.append(request.headers.get("if-none-match"))
        item = self.payloads.get(url, 404)
        if isinstance(item, int):
            return httpx2.Response(item)
        _, name, version, _ = url.rsplit("/", 3)
        data = json.dumps({"info": {"name": name, "version": version, **item}}).encode()
        return httpx2.Response(
            200, headers={"ETag": f'"{version}"'}, stream=httpx2.ByteStream(data)
        )


def _catalog(
    *,
    dep_packages: dict[str, str],
    compare_disabled: frozenset[str] = frozenset(),
    watch_only: frozenset[str] = frozenset(),
) -> ResolvedCatalog:
    targets = {
        "rva23": BuildTarget("rva23", "RVA23", "rva23", "riscv64"),
        "rva20": BuildTarget("rva20", "RVA20", "rva20", "riscv64"),
        "x86_64": BuildTarget("x86_64", "x86_64", "x86_64", "x86_64"),
    }
    streams = {
        sid: StreamConfig(
            stream_id=sid,
            display_name=f"openRuyi {sid}",
            git_repo_url="https://git.example.org/openruyi/specs.git",
            git_branch=sid,
            obs_api_url="https://obs.example.org",
            obs_project=f"openRuyi:{sid}",
            obs_web_url="https://build.example.org",
            targets=targets,
        )
        for sid in ("creek", "2027")
    }
    tracks = {"python-demo": VersionTrack("python-demo", "pypi", {"pypi": "demo"})}
    policies: dict[str, PackageRules] = {}
    for name in compare_disabled:
        policies[name] = PackageRules(PackagePolicy(name, comparison_track=None))
    for name in watch_only:
        policies[name] = PackageRules(
            PackagePolicy(name, comparison_track=None, watch=("python-demo",))
        )
    deps = DependencyConfig(
        packages=dep_packages,
        pep508_environment={
            "sys_platform": "linux",
            "os_name": "posix",
            "platform_system": "Linux",
            "implementation_name": "cpython",
            "platform_python_implementation": "CPython",
        },
    )
    return assemble_resolved_catalog(
        streams=streams,
        packages=policies,
        tracks=tracks,
        track_options={},
        dependencies=deps,
    )


def _spec(name: str, version: str, commit: str, source_url: str | None = None) -> SpecFact:
    sources = (SpecFileRef(0, source_url),) if source_url else ()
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
        buildsystem="pyproject",
        go_module=None,
        sources=sources,
        subpackages=(),
        patch_cves=(),
        changelog_cves=(),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets={
            "rva23": TargetSpecSummary("rva23", "riscv64", "ok", version, "1"),
            "rva20": TargetSpecSummary("rva20", "riscv64", "ok", version, "1"),
            "x86_64": TargetSpecSummary("x86_64", "x86_64", "ok", version, "1"),
        },
    )


def _seed_stream(
    writer: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream_id: str,
    *,
    python_ver: str,
    torch_ver: str,
    demo_latest: str | None,
    head: str,
    input_ttl: int = 7200,
    source_version: str | None = "1.0",
    demo_version: str = "1.0",
) -> None:
    pypi_url = (
        f"https://files.pythonhosted.org/packages/source/d/demo/demo-{source_version}.tar.gz"
        if source_version else None
    )
    obs = [
        ObservationWrite.fresh(
            stream_id=stream_id,
            name="python",
            domain=SPEC_DOMAIN_ID,
            fact_state="ok",
            fact_json=encode_spec_fact(_spec("python", python_ver, head)),
            input_fingerprint=f"spec-py-{stream_id}",
            stale_after_sec=input_ttl,
            next_due_at=9000,
        ),
        ObservationWrite.fresh(
            stream_id=stream_id,
            name="python-torch",
            domain=SPEC_DOMAIN_ID,
            fact_state="ok",
            fact_json=encode_spec_fact(_spec("python-torch", torch_ver, head)),
            input_fingerprint=f"spec-torch-{stream_id}",
            stale_after_sec=input_ttl,
            next_due_at=9000,
        ),
        ObservationWrite.fresh(
            stream_id=stream_id,
            name="python-demo",
            domain=SPEC_DOMAIN_ID,
            fact_state="ok",
            fact_json=encode_spec_fact(_spec("python-demo", demo_version, head, pypi_url)),
            input_fingerprint=f"spec-demo-{stream_id}",
            stale_after_sec=input_ttl,
            next_due_at=9000,
        ),
    ]
    if demo_latest is not None:
        vfact = UpstreamVersionFact(
            name="python-demo",
            fact_state="outdated",
            packaged_version=demo_version,
            spec_commit=head,
            comparison_track="python-demo",
            comparison_source="pypi",
            comparison_track_fingerprint=catalog.tracks["python-demo"].fingerprint,
            track_label=None,
            latest_version=demo_latest,
            upstream_id="PyPI:demo",
        )
        obs.append(
            ObservationWrite.fresh(
                stream_id=stream_id,
                name="python-demo",
                domain=VERSION_DOMAIN_ID,
                fact_state="outdated",
                fact_json=encode_upstream_version_fact(vfact),
                input_fingerprint=f"ver-demo-{stream_id}",
                stale_after_sec=input_ttl,
                next_due_at=9000,
            )
        )
    commit_package_batch(
        writer,
        sources=(
            PackageSourceWrite(stream_id, "python", spec_commit=head, packaged_version=python_ver),
            PackageSourceWrite(
                stream_id, "python-torch", spec_commit=head, packaged_version=torch_ver
            ),
            PackageSourceWrite(
                stream_id, "python-demo", spec_commit=head, packaged_version=demo_version
            ),
        ),
        observations=obs,
        publication=SpecInventory(
            stream_id, catalog, None, head, frozenset({"python", "python-torch", "python-demo"})
        )
        if demo_latest is None
        else None,
        now=100,
    )
    if demo_latest is not None:
        writer.execute(
            "UPDATE streams SET git_head_commit = ? WHERE stream_id = ?", (head, stream_id)
        )
        writer.commit()


def test_cross_stream_reuse_different_python_envs_and_zero_network_mapping_recompute(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "m32.sqlite3"
    cat_unmapped = _catalog(dep_packages={"python": "python"})
    cat_mapped = _catalog(dep_packages={"python": "python", "pypi.torch": "python-torch"})
    client = _FakePyPiClient(
        {
            "https://pypi.org/pypi/demo/1.0/json": {
                "requires_python": ">=3.10",
                "requires_dist": ["torch>=2.0"],
            },
            "https://pypi.org/pypi/demo/2.0/json": {
                "requires_python": ">=3.12",
                "requires_dist": ["torch>=2.0"],
            },
        }
    )

    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, cat_unmapped, now=100)
        _seed_stream(
            writer, cat_unmapped, "creek", python_ver="3.12.7", torch_ver="2.4.0",
            demo_latest="2.0", head="h1",
        )
        _seed_stream(
            writer, cat_unmapped, "2027", python_ver="3.10.14", torch_ver="2.4.0",
            demo_latest="2.0", head="h2",
        )

        # Both streams share the same two release documents.
        first = collect_upstream_requirements(writer, cat_unmapped, client, now=200)
        assert len(client.calls) == 2
        assert first["creek"].tracked_packages == 1 and first["2027"].tracked_packages == 1

        def state_for(sid: str) -> str:
            return str(
                writer.execute(
                    "SELECT upstream_requirements_state FROM package_projection "
                    "WHERE stream_id = ? AND name = 'python-demo'",
                    (sid,),
                ).fetchone()[0]
            )

        # A long-lived release cannot prolong a decision past its local inputs.
        assert tuple(writer.execute(
            "SELECT stale_at, next_due_at FROM observation_checks "
            "WHERE domain='upstream_requirements' AND check_state='ok' LIMIT 1"
        ).fetchone()) == (7300, 7300)

        # One definite gap suffices even if another dependency is unmapped.
        assert state_for("creek") == "unknown"
        assert state_for("2027") == "blocked"

        # Mapping changes affect only the local evaluation.
        client.calls.clear()
        sync_catalog_streams(writer, cat_mapped, now=210)
        collect_upstream_requirements(writer, cat_mapped, client, now=215)
        assert client.calls == []
        assert state_for("creek") == "compatible"
        assert state_for("2027") == "blocked"

    # Verify Web API facet filter and detail HTML rendering.
    with TestClient(create_app(db_path=db_path, catalog=cat_mapped, clock=lambda: 220)) as web:
        blocked = (
            web.get("/api/v1/packages?stream=2027&select=upstream_requirements=blocked")
            .raise_for_status()
            .json()
        )
        assert [p["name"] for p in blocked["items"]] == ["python-demo"]
        detail = web.get("/api/v1/packages/python-demo?stream=2027").raise_for_status().json()
        assert detail["upstream_requirements"]["fact_state"] == "blocked"
        for path in ("/?stream=2027", "/packages/python-demo?stream=2027"):
            html = web.get(path).raise_for_status().text
            cfg = DjlintConfig("rendered.html", profile="html")
            assert djlint_linter(cfg, html, "rendered.html", "rendered.html") == {
                "rendered.html": []
            }


def test_candidate_fetch_failure_and_compare_false_current_collection(tmp_path: Path) -> None:
    db_path = tmp_path / "m32-edges.sqlite3"
    cat_normal = _catalog(dep_packages={"python": "python", "pypi.torch": "python-torch"})
    client = _FakePyPiClient(
        {
            "https://pypi.org/pypi/demo/1.0/json": {
                "requires_python": ">=3.10",
                "requires_dist": ["torch>=2.0"],
            },
            "https://pypi.org/pypi/demo/2.0/json": 503,
        }
    )

    with closing(open_writer(db_path, now=100)) as writer:
        sync_catalog_streams(writer, cat_normal, now=100)
        _seed_stream(
            writer, cat_normal, "creek", python_ver="3.12.7", torch_ver="2.4.0",
            demo_latest="2.0", head="h1",
        )
        collect_upstream_requirements(writer, cat_normal, client, stream_ids=["creek"], now=200)
        raw = writer.execute(
            "SELECT f.fact_json FROM observation_facts AS f JOIN packages AS p USING(pkg_id) "
            "WHERE p.stream_id = 'creek' AND p.name = 'python-demo' AND f.domain = ?",
            (UPSTREAM_REQUIREMENTS_DOMAIN_ID,),
        ).fetchone()[0]
        fact = decode_upstream_requirements_fact(raw, expected_name="python-demo")
        assert fact.fact_state == "unknown"
        assert fact.current.status == "ok" and fact.current.satisfied_count == 2
        assert fact.upgrade.status == "error"
        with TestClient(create_app(db_path=db_path, catalog=cat_normal, clock=lambda: 205)) as web:
            errors = web.get("/api/v1/packages?select=check=error").raise_for_status().json()
            assert [p["name"] for p in errors["items"]] == ["python-demo"]
            html = web.get("/packages/python-demo").raise_for_status().text
            assert "Candidate 2.0" in html and "Unavailable" in html
            assert "python-torch" in html and "degraded" in html

        # With watch-only (compare = false), no upgrade candidate is generated -> not_applicable,
        # yet current release metadata is STILL collected and retained in the fact.
        cat_watch = _catalog(
            dep_packages={"python": "python", "pypi.torch": "python-torch"},
            watch_only=frozenset({"python-demo"}),
        )
        sync_catalog_streams(writer, cat_watch, now=250)
        collect_upstream_requirements(writer, cat_watch, client, stream_ids=["creek"], now=255)
        raw_watch = writer.execute(
            "SELECT f.fact_json FROM observation_facts AS f JOIN packages AS p USING(pkg_id) "
            "WHERE p.stream_id = 'creek' AND p.name = 'python-demo' AND f.domain = ?",
            (UPSTREAM_REQUIREMENTS_DOMAIN_ID,),
        ).fetchone()[0]
        fact_watch = decode_upstream_requirements_fact(raw_watch, expected_name="python-demo")
        assert fact_watch.fact_state == "not_applicable"
        assert fact_watch.current.status == "ok" and fact_watch.upgrade.status == "not_applicable"

@pytest.mark.parametrize("both_failed", [True, False])
def test_unavailable_current_never_proves_a_new_gap(tmp_path: Path, both_failed: bool) -> None:
    db = tmp_path / "retry.db"
    cat = _catalog(dep_packages={"python": "python"})
    current = "https://pypi.org/pypi/demo/1.0/json"
    candidate = "https://pypi.org/pypi/demo/2.0/json"
    client = _FakePyPiClient({
        current: 503,
        candidate: 503 if both_failed else {"requires_python": ">=3.12"},
    })
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4", demo_latest="2.0", head="h"
        )
        report = collect_upstream_requirements(writer, cat, client, now=200)["creek"]
        assert report.degraded_packages == 1
        before = read_meta_state(writer).revision
        collect_upstream_requirements(writer, cat, client, now=499)
        assert len(client.calls) == 2 and read_meta_state(writer).revision == before
        with TestClient(create_app(db_path=db, catalog=cat, clock=lambda: 499)) as web:
            assert web.get(_BLOCKED).json()["total"] == 0
            assert web.get("/api/v1/packages?select=check=error").json()["total"] == 1
            client.calls.clear()
            client.payloads.update({
                current: {"requires_python": ">=3.9"}, candidate: {"requires_python": ">=3.12"}
            })
            collect_upstream_requirements(writer, cat, client, now=500)
            assert client.calls == ([current, candidate] if both_failed else [current])
            assert web.get("/api/v1/packages?select=check=error").json()["total"] == 0
            assert web.get(_BLOCKED).json()["total"] == 1


def test_candidate_and_spec_changes_retire_only_the_decision(tmp_path: Path) -> None:
    db = tmp_path / "history.db"
    cat = _catalog(dep_packages={"python": "python"})
    client = _FakePyPiClient({
        "https://pypi.org/pypi/demo/1.0/json": {"requires_python": ">=3.9"},
        "https://pypi.org/pypi/demo/2.0/json": {"requires_python": ">=3.12"},
    })
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, cat, now=100)

        def seed(candidate: str) -> None:
            _seed_stream(
                writer, cat, "creek", python_ver="3.11", torch_ver="2.4",
                demo_latest=candidate, head="h",
            )

        seed("2.0")
        collect_upstream_requirements(writer, cat, client, now=200)
        with TestClient(create_app(db_path=db, catalog=cat, clock=lambda: 205)) as web:
            def check_historical() -> None:
                data = web.get("/api/v1/packages/python-demo").raise_for_status().json()
                assert data["item"]["upstream_requirements_state"] == "unknown"
                assert data["upstream_requirements_historical"]
                assert data["upstream_requirements"]["upgrade"]["version"] == "2.0"
                assert "Previous assessment" in web.get("/packages/python-demo").text
                assert web.get(_BLOCKED).json()["total"] == 0

            seed("3.0")
            check_historical()
            seed("2.0")
            assert web.get(_BLOCKED).json()["total"] == 1
            commit_package_batch(
                writer, sources=[PackageSourceWrite("creek", "python-demo", spec_commit="next")],
                now=205,
            )
            check_historical()


@pytest.mark.parametrize(
    ("current", "candidate", "statuses", "public"),
    [
        ("0.5.10+git20260921.4e6b4c2", None, ("unsupported", "not_applicable"), None),
        ("1.0+vendor.1", "2.0", ("unsupported", "ok"), "2.0"),
        ("1.0", "2.0+vendor.2", ("ok", "unsupported"), "1.0"),
    ],
)
def test_local_builds_have_no_pypi_evidence_or_retries(
    tmp_path: Path, current: str, candidate: str | None,
    statuses: tuple[str, str], public: str | None,
) -> None:
    cat = _catalog(dep_packages={"python": "python"})
    urls = [f"https://pypi.org/pypi/demo/{public}/json"] if public else []
    payloads: dict[str, dict[str, object] | int] = {
        url: {"requires_python": ">=3.12"} for url in urls
    }
    with closing(open_writer(tmp_path / "local.db")) as writer, _FakePyPiClient(payloads) as client:
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4", head="h",
            source_version=None, demo_version=current, demo_latest=candidate,
        )
        first = collect_upstream_requirements(writer, cat, client, now=200)["creek"]
        revision = read_meta_state(writer).revision
        collect_upstream_requirements(writer, cat, client, now=500)
        assert client.calls == urls
        assert first.fetched_releases == len(urls) and first.degraded_packages == 0
        assert writer.execute("SELECT count(*) FROM upstream_evidence").fetchone()[0] == len(urls)
        assert read_meta_state(writer).revision == revision
        raw = writer.execute(
            "SELECT fact_json, next_due_at, stale_at FROM observation_facts "
            "JOIN observation_checks USING(pkg_id, domain) WHERE domain = ?",
            (UPSTREAM_REQUIREMENTS_DOMAIN_ID,),
        ).fetchone()
        assert raw["next_due_at"] == raw["stale_at"] == 7300
        fact = decode_upstream_requirements_fact(raw["fact_json"], expected_name="python-demo")
        assert (fact.current.version, fact.upgrade.version) == (current, candidate)
        assert (fact.current.status, fact.upgrade.status) == statuses
        assert fact.fact_state == ("unknown" if candidate else "not_applicable")


def test_conflicting_source_version_cannot_authorize_a_release(tmp_path: Path) -> None:
    cat = _catalog(dep_packages={})
    with closing(open_writer(tmp_path / "conflict.db")) as writer, _FakePyPiClient({}) as client:
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4", demo_latest="2.0",
            head="h", source_version="1.1",
        )
        collect_upstream_requirements(writer, cat, client, now=200)
        assert client.calls == []


@pytest.mark.parametrize(
    ("provider", "requirement", "before", "deadline", "after"),
    [
        ("python-torch", "torch>=3", "blocked", 300, "unknown"),
        ("python", "torch>=3; python_version >= '3.12'", "compatible", 300, "unknown"),
        ("python-torch", "torch>=3; python_version >= '3.12'", "compatible", 7300, "compatible"),
        ("python", "torch>=3; sys_platform == 'linux'", "blocked", 7300, "blocked"),
    ],
)
def test_dependency_expiry_limits_only_its_consumers(
    tmp_path: Path, provider: str, requirement: str, before: str, deadline: int, after: str,
) -> None:
    cat = _catalog(dep_packages={"python": "python", "pypi.torch": "python-torch"})
    payloads: dict[str, dict[str, object] | int] = {
        "https://pypi.org/pypi/demo/1.0/json": {"requires_dist": []},
        "https://pypi.org/pypi/demo/2.0/json": {"requires_dist": [requirement]},
    }
    with closing(open_writer(tmp_path / "dep.db")) as writer, _FakePyPiClient(payloads) as client:
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4", demo_latest="2.0", head="h"
        )
        writer.execute(
            "UPDATE observation_checks SET stale_at=300 WHERE domain='rpm_spec' "
            "AND pkg_id=(SELECT pkg_id FROM packages WHERE name=?)", (provider,),
        )
        writer.commit()
        sql = (
            "SELECT fact_state, stale_at, next_due_at FROM observation_checks "
            "WHERE domain='upstream_requirements' AND check_state='ok'"
        )
        collect_upstream_requirements(writer, cat, client, now=200)
        assert tuple(writer.execute(sql).fetchone()) == (before, deadline, deadline)
        collect_upstream_requirements(writer, cat, client, now=300)
        assert writer.execute(sql).fetchone()[0] == after
        assert len(client.calls) == 2


def test_mismatched_spec_name_never_authorizes_pypi_requests(tmp_path: Path) -> None:
    cat = _catalog(dep_packages={"python": "python"})
    with closing(open_writer(tmp_path / "mismatch.db")) as writer:
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4", demo_latest="2.0", head="h"
        )
        writer.execute(
            "UPDATE observation_facts SET fact_json=json_set(fact_json, '$.name', 'other') "
            "WHERE domain='rpm_spec' AND json_extract(fact_json, '$.name')='python-demo'"
        )
        client = _FakePyPiClient({})
        report = collect_upstream_requirements(writer, cat, client, now=200)
        assert not client.calls and report["creek"].tracked_packages == 0


def test_same_track_id_cannot_authorize_a_different_project(tmp_path: Path) -> None:
    cat = _catalog(dep_packages={"python": "python"})
    with closing(open_writer(tmp_path / "track.db")) as writer:
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4", demo_latest="2.0", head="h"
        )
        other = VersionTrack("python-demo", "pypi", {"pypi": "other"})
        changed = replace(cat, tracks={"python-demo": other})
        sync_catalog_streams(writer, changed, now=190)
        current = "https://pypi.org/pypi/demo/1.0/json"
        client = _FakePyPiClient({current: {"requires_python": ">=3.9"}})
        collect_upstream_requirements(writer, changed, client, now=200)
        assert client.calls == [current]


def test_unchanged_release_can_replace_or_lose_its_validator(tmp_path: Path) -> None:
    cat = _catalog(dep_packages={"python": "python"})
    schedule = UpstreamRequirementsScheduleConfig(poll_interval_sec=1)
    sent: list[str | None] = []
    responses = iter([(200, '"A"'), (304, 'W/"A"'), (304, None), (200, None), (200, '"B"')])

    def respond(request: httpx2.Request) -> httpx2.Response:
        sent.append(request.headers.get("if-none-match"))
        code, tag = next(responses)
        body = b'{"info":{"name":"demo","version":"1.0"}}' if code == 200 else b""
        headers = {"ETag": tag} if tag is not None else {}
        return httpx2.Response(code, headers=headers, stream=httpx2.ByteStream(body))

    with (
        closing(open_writer(tmp_path / "etag.db")) as writer,
        httpx2.Client(transport=httpx2.MockTransport(respond)) as client,
    ):
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4", demo_latest=None, head="h"
        )
        expected = ('"A"', 'W/"A"', 'W/"A"', None, '"B"')
        for ts, tag in enumerate(expected, 200):
            collect_upstream_requirements(writer, cat, client, now=ts, schedule=schedule)
            row = writer.execute("SELECT observed_at, checked_at, etag FROM upstream_evidence")
            assert tuple(row.fetchone()) == (200, ts, tag)
        assert sent == [None, *expected[:-1]]


def test_release_refresh_is_staggered_conditional_and_separate_from_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cat = _catalog(dep_packages={"python": "python"})
    urls = [f"https://pypi.org/pypi/demo/{v}/json" for v in ("1.0", "2.0")]
    client = _FakePyPiClient({url: {"requires_python": ">=3.9"} for url in urls})
    factory = "lookout.domains.upstream_requirements.collector.open_pypi_client"
    monkeypatch.setattr(factory, lambda: client)
    day = 86400
    with closing(open_writer(tmp_path / "refresh.db")) as writer:
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4",
            demo_latest="2.0", head="h", input_ttl=30 * day,
        )
        collect_upstream_requirements(writer, cat, now=200)
        assert client.is_closed and client.calls == urls and client.validators == [None, None]
        before = read_meta_state(writer).revision
        monkeypatch.setattr(factory, lambda: pytest.fail("constructed an idle HTTP client"))
        for dt in (day // 2, day, 7 * day - 1):
            result = collect_upstream_requirements(writer, cat, now=200 + dt)["creek"]
            assert result.tracked_packages == 1 and result.fetched_releases == 0
            assert read_meta_state(writer).revision == before

        sql = (
            "SELECT * FROM upstream_evidence WHERE domain='upstream_requirements' "
            "ORDER BY next_due_at"
        )
        first, second = writer.execute(sql).fetchall()
        due = first["next_due_at"]
        assert 200 + 7 * day <= due < second["next_due_at"] < first["stale_at"] == 200 + 14 * day
        url = urls[0] if first["etag"] == '"1.0"' else urls[1]
        with _FakePyPiClient({url: 503}) as borrowed:
            report = collect_upstream_requirements(writer, cat, borrowed, now=due)["creek"]
            assert report.degraded_packages == 1
            failed = writer.execute(sql).fetchone()
            assert failed["checked_at"] == 200 and failed["next_due_at"] == due + 300
            assert failed["stale_at"] == first["stale_at"]
            borrowed.payloads[url] = 304
            report = collect_upstream_requirements(writer, cat, borrowed, now=due + 300)["creek"]
            assert not borrowed.is_closed and report.degraded_packages == 0
            assert borrowed.calls == [url, url] and borrowed.validators == [first["etag"]] * 2
            refreshed = writer.execute(sql).fetchall()[-1]
            assert refreshed["observed_at"] == 200 and refreshed["checked_at"] == due + 300
            assert refreshed["evidence_json"] == first["evidence_json"]
            assert refreshed["failure_count"] == 0


@pytest.mark.parametrize(
    ("policy", "historical"),
    [
        (PackagePolicy("python-demo", "python-demo", track_label="mainline"), False),
        (PackagePolicy("python-demo", "python-demo", watch=("python-demo",)), False),
        (PackagePolicy("python-demo", None), True),
    ],
)
def test_upgrade_history_tracks_comparison_not_auxiliary_rules(
    tmp_path: Path, policy: PackagePolicy, historical: bool,
) -> None:
    db = tmp_path / "rules.db"
    cat = _catalog(dep_packages={"python": "python"})
    urls = [f"https://pypi.org/pypi/demo/{v}/json" for v in ("1.0", "2.0")]
    with closing(open_writer(db)) as writer, _FakePyPiClient(
        {url: {"requires_python": ">=3.9"} for url in urls}
    ) as client:
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4", demo_latest="2.0", head="h"
        )
        collect_upstream_requirements(writer, cat, client, now=200)
    reloaded = replace(cat, packages={policy.package_name: PackageRules(policy)})
    with TestClient(create_app(db_path=db, catalog=reloaded, clock=lambda: 205)) as web:
        data = web.get("/api/v1/packages/python-demo").raise_for_status().json()
        assert data["upstream_tracking"]["pending_collection"]
        assert data["upstream_requirements_historical"] is historical


def test_publish_tolerates_unrelated_revision_advance_and_rejects_input_drift(
    tmp_path: Path,
) -> None:
    db = tmp_path / "publish.db"
    cat = _catalog(dep_packages={"python": "python"})
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, cat, now=100)
        _seed_stream(
            writer, cat, "creek", python_ver="3.11", torch_ver="2.4", demo_latest=None, head="h"
        )

    def serve(mutate: ObservationWrite | PackageSourceWrite) -> httpx2.Client:
        fired = False

        def respond(_request: httpx2.Request) -> httpx2.Response:
            nonlocal fired
            if not fired:
                fired = True
                with closing(open_writer(db)) as w:
                    if isinstance(mutate, ObservationWrite):
                        commit_package_batch(w, observations=(mutate,), now=201)
                    else:
                        commit_package_batch(w, sources=(mutate,), now=202)
            body = b'{"info":{"name":"demo","version":"1.0","requires_python":">=3.9"}}'
            return httpx2.Response(200, stream=httpx2.ByteStream(body))

        return httpx2.Client(transport=httpx2.MockTransport(respond), trust_env=False)

    obs_write = ObservationWrite.fresh(
        stream_id="creek", name="python-demo", domain="obs_build", fact_state="succeeded",
        fact_json="{}", input_fingerprint="obs1", stale_after_sec=300, next_due_at=501,
    )
    with closing(open_reader(db)) as reader, serve(obs_write) as client:
        res = collect_upstream_requirements(
            reader, cat, client, now=200, publish=closing(open_writer(db))
        )
        summary = res["creek"]
        assert summary.tracked_packages == 1 and summary.fetched_releases == 1
        assert summary.commit_result is not None

    with closing(open_writer(db)) as writer:
        writer.execute(
            "UPDATE upstream_evidence SET next_due_at = 0 WHERE domain = 'upstream_requirements'"
        )
    drift = PackageSourceWrite("creek", "python-demo", packaged_version="1.1")
    with (
        closing(open_reader(db)) as reader,
        serve(drift) as client,
        pytest.raises(UpstreamRequirementsCollectError, match="changed during collection"),
    ):
        collect_upstream_requirements(
            reader, cat, client, now=210, publish=closing(open_writer(db))
        )
