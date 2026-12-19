# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Review queues contain actions, not collection failures or obsolete candidate evidence."""

import json
from contextlib import closing
from pathlib import Path
from shutil import copytree

from fastapi.testclient import TestClient

from lookout.config import load_catalog_dir
from lookout.domains.rpm_spec.models import (
    DisabledCheck,
    SpecFact,
    TargetSpecSummary,
    encode_spec_fact,
)
from lookout.domains.upstream_version.models import (
    UpstreamVersionFact,
    encode_upstream_version_fact,
)
from lookout.kernel import (
    ObservationWrite,
    PackageSourceWrite,
    SpecInventory,
    commit_package_batch,
    open_writer,
    sync_catalog_streams,
)
from lookout.web.app import create_app

_CATALOG = Path(__file__).parents[1] / "fixtures/catalog"
_HEAD = "b" * 40
_PATH = "/packages/demo?stream=creek"
_API = "/api/v1" + _PATH
_PR = "https://github.com/org/repo/pull/42"
_DECOYS = (
    "https://github.com@other.org/x/y/issues/1",
    "https://github.com.evil/x/y/pull/2",
    "javascript:alert(1)",
    "https://github.com/org/repo/../1",
)


def _signal(domain: str, state: str) -> ObservationWrite:
    fact: dict[str, object] = {
        "domain": domain,
        "state": state,
        "summary": "<script>untrusted</script>",
        "project": "demo",
        "ecosystem": "PyPI",
        "version": "1.0",
        "spec_commit": _HEAD,
        "packaged_version": "1.0",
        "candidate": "2" if domain == "toolchain" else None,
        "details": [_PR, *_DECOYS] if domain == "github" else [],
        "advisory_ids": ["CVE-2026-1234"] if domain == "security" else [],
        "kev_ids": ["CVE-2026-1234"] if domain == "security" else None,
    }
    if domain == "security":
        fact["advisories"] = [
            {
                "advisory_id": "PYSEC-2026-1234",
                "url": "https://osv.dev/vulnerability/PYSEC-2026-1234",
                "references": ["https://example.org/patch", "javascript:alert(1)"],
                "fixed_events": [{"kind": "ECOSYSTEM", "introduced": "0", "fixed": "1.2"}],
            }
        ]
    return ObservationWrite.fresh(
        stream_id="creek",
        name="demo",
        domain=domain,
        fact_state=state,
        fact_json=json.dumps(fact),
        input_fingerprint=domain,
        stale_after_sec=60,
        next_due_at=160,
    )


def _assert_reviews(client: TestClient, alerts: dict[str, str]) -> None:
    html = client.get(_PATH).raise_for_status().text
    assert "CISA KEV:" in html
    assert 'href="https://osv.dev/vulnerability/PYSEC-2026-1234"' in html
    assert 'href="https://example.org/patch"' in html and "fixed in <code>1.2" in html
    assert "CVE-2026-1234" in html and "&lt;script&gt;untrusted" in html
    assert f'href="{_PR}" rel="noopener noreferrer"' in html
    assert all(f'href="{url}"' not in html for url in _DECOYS)
    listing = client.get("/").raise_for_status().text
    for key, state in alerts.items():
        assert f"{key}%3D{state}" in listing and f'#monitor-{key}"' in listing
        assert client.get(f"/api/v1/packages?select={key}={state}").json()["total"] == 1


def test_release_evidence_links_queues_and_deadline(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "web.db"
    now = 110
    app = create_app(db_path=db, catalog=catalog, clock=lambda: now)
    alerts = {"security": "advisory", "yanked": "yanked", "eol": "eol", "license": "changed"}
    with closing(open_writer(db)) as writer, TestClient(app) as client:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", "demo", spec_commit=_HEAD, packaged_version="1.0")
            ],
            publication=SpecInventory("creek", catalog, None, _HEAD, frozenset({"demo"})),
            now=90,
        )
        assert not client.get(_API).raise_for_status().json()["monitoring"]
        assert 'id="monitoring-heading"' not in client.get(_PATH).raise_for_status().text
        assert "security%3Dadvisory" not in client.get("/").raise_for_status().text
        commit_package_batch(
            writer,
            observations=[
                *(_signal(k, v) for k, v in alerts.items()),
                _signal("github", "active"),
                _signal("toolchain", "blocked"),
            ],
            now=100,
        )
        response = client.get(_API).raise_for_status()
        data = response.json()["monitoring"]
        url = "/api/v1/worklist?stream=creek"
        assert not client.get(url).raise_for_status().json()["monitoring"]
        url += "&monitoring=true"
        assert client.get(url).raise_for_status().json()["monitoring"] == {"demo": data}
        assert not client.get(url + "&q=absent").raise_for_status().json()["monitoring"]
        assert data["security"]["observed_at"] == 100
        assert data["security"]["version"] == "1.0"
        assert data["security"]["advisories"][0]["fixed_events"][0]["fixed"] == "1.2"
        assert not data["security"]["historical"]
        assert data["toolchain"]["historical"]
        _assert_reviews(client, alerts)
        now = 160
        expired = client.get(_API, headers={"If-None-Match": response.headers["etag"]})
        previous = expired.raise_for_status().json()["monitoring"]["security"]
        assert previous["historical"] and previous["is_stale"]
        work = client.get(url).raise_for_status().json()
        assert work["sampled_at"] == now and work["monitoring"]["demo"]["security"] == previous
        assert "Historical · stale" in client.get(_PATH).text


def test_disabled_check_displays_only_historical_evidence(tmp_path: Path) -> None:
    rules = copytree(_CATALOG, tmp_path / "catalog")
    with (rules / "packages.toml").open("a", encoding="utf-8") as packages:
        packages.write("\n[demo.monitors]\nsecurity=false\neol=false\n")
    catalog = load_catalog_dir(rules)
    db = tmp_path / "web.db"
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", "demo", spec_commit=_HEAD, packaged_version="1.0")
            ],
            observations=[_signal("security", "advisory")],
            now=100,
        )
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: 110)) as client:
        checks = client.get(_API).raise_for_status().json()["monitoring"]
        assert checks["security"]["disabled"] and checks["security"]["historical"]
        assert checks["eol"]["state"] == "disabled" and checks["eol"]["observed_at"] is None


def test_explicit_monitor_rules_retire_automatic_findings_only(tmp_path: Path) -> None:
    rules = copytree(_CATALOG, tmp_path / "catalog")
    with (rules / "packages.toml").open("a", encoding="utf-8") as packages:
        packages.write(
            '\n[demo.monitors]\neol = { product = "demo", cycle_parts = 2 }\n'
            'security = { vendor = "vendor", product = "demo" }\n'
        )
    db = tmp_path / "rules.db"
    alerts = {"eol": "eol", "security": "advisory", "yanked": "yanked"}
    with closing(open_writer(db)) as writer:
        for directory, previous in ((_CATALOG, None), (rules, _HEAD)):
            catalog = load_catalog_dir(directory)
            sync_catalog_streams(writer, catalog)
            commit_package_batch(
                writer,
                sources=[
                    PackageSourceWrite("creek", "demo", spec_commit=_HEAD, packaged_version="1.0")
                ],
                publication=SpecInventory("creek", catalog, previous, _HEAD, frozenset({"demo"})),
                now=90 if previous is None else 105,
            )
            if previous is None:
                commit_package_batch(
                    writer, observations=[_signal(k, v) for k, v in alerts.items()], now=100
                )
            with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: 110)) as client:
                checks = client.get(_API).raise_for_status().json()["monitoring"]
                work = client.get("/api/v1/worklist?monitoring=true").raise_for_status().json()
                assert work["monitoring"]["demo"] == checks
                assert not checks["eol"]["is_stale"] and "yanked" in checks
                historical = {domain for domain, fact in checks.items() if fact["historical"]}
                kev = client.get("/api/v1/worklist?action=kev").raise_for_status().json()
                assert (historical, kev["total"]) == (
                    (set(), 1) if previous is None else ({"eol", "security"}, 0)
                )


def test_same_candidate_number_different_project(tmp_path: Path) -> None:
    rules = copytree(_CATALOG, tmp_path / "catalog")
    with (rules / "versions.toml").open("a", encoding="utf-8") as versions:
        versions.write('\ndemo = { source = "pypi", pypi = "demo" }\n')
    catalog = load_catalog_dir(rules)
    db = tmp_path / "candidates.db"
    app = create_app(db_path=db, catalog=catalog, clock=lambda: 110)
    with closing(open_writer(db)) as writer, TestClient(app) as client:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", "demo", spec_commit=_HEAD, packaged_version="1.0")
            ],
            publication=SpecInventory("creek", catalog, None, _HEAD, frozenset({"demo"})),
            now=90,
        )
        commit_package_batch(writer, observations=[_signal("toolchain", "blocked")], now=95)
        for project in ("demo", "another"):
            fact = UpstreamVersionFact(
                name="demo",
                fact_state="outdated",
                packaged_version="1.0",
                spec_commit=_HEAD,
                comparison_track="demo",
                comparison_source="pypi",
                comparison_track_fingerprint=catalog.tracks["demo"].fingerprint,
                track_label=None,
                latest_version="2",
                upstream_id=f"PyPI:{project}",
            )
            commit_package_batch(
                writer,
                observations=[
                    ObservationWrite.fresh(
                        stream_id="creek",
                        name="demo",
                        domain="upstream_version",
                        fact_state="outdated",
                        fact_json=encode_upstream_version_fact(fact),
                        input_fingerprint=project,
                        stale_after_sec=60,
                        next_due_at=160,
                    )
                ],
                now=100,
            )
            checks = client.get(_API).raise_for_status().json()["monitoring"]
            assert checks["toolchain"]["historical"] is (project != "demo")
            actions = client.get("/api/v1/worklist?action=toolchain").raise_for_status().json()
            assert actions["total"] == (1 if project == "demo" else 0)
            work = client.get("/api/v1/worklist?monitoring=true").raise_for_status().json()
            assert work["monitoring"]["demo"] == checks


def _spec(name: str, disabled: bool) -> ObservationWrite:
    fact = SpecFact(
        spec_path=f"{name}.spec",
        spec_sha256="a" * 64,
        spec_commit=_HEAD,
        name=name,
        version="1.0",
        release="1",
        summary=None,
        license=None,
        url=None,
        description=None,
        buildsystem="demo",
        go_module=None,
        sources=(),
        subpackages=(),
        patch_cves=(),
        changelog_cves=(),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets={
            "rva23": TargetSpecSummary(
                "rva23",
                "riscv64",
                "ok",
                check_state="comments",
                disabled_by=DisabledCheck(42) if disabled else None,
            ),
            "x86_64": TargetSpecSummary("x86_64", "x86_64", "ok", check_state="nonempty"),
        },
    )
    return ObservationWrite.fresh(
        stream_id="creek",
        name=name,
        domain="rpm_spec",
        fact_state="ok",
        fact_json=encode_spec_fact(fact),
        input_fingerprint=name,
        stale_after_sec=20,
        next_due_at=120,
    )


def test_action_scope_is_shared_by_facets_export_and_html(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "actions.db"
    now = 110
    app = create_app(db_path=db, catalog=catalog, clock=lambda: now)
    names = ("demo", "demo-no-proof")
    with closing(open_writer(db)) as writer, TestClient(app) as client:
        sync_catalog_streams(writer, catalog)
        assert client.get("/api/v1/packages?action=kev").status_code == 503
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", n, spec_commit=_HEAD, packaged_version="1.0")
                for n in names
            ],
            publication=SpecInventory("creek", catalog, None, _HEAD, frozenset(names)),
            observations=[_spec(n, n == "demo") for n in names],
            now=100,
        )
        commit_package_batch(
            writer,
            observations=[
                _signal("github", "active"),
                _signal("security", "advisory"),
                _signal("ecosystem_requires", "blocked"),
            ],
            now=100,
        )
        assert client.get("/api/v1/packages?action=typo").status_code == 422
        assert client.get("/api/v1/packages?action=open_issue").json()["total"] == 0
        html = client.get(_PATH).raise_for_status().text
        assert "Tests disabled" in html and "line 42" in html and "nonempty" in html
        for key in ("open_pr", "kev", "tests_disabled", "ecosystem_requires"):
            params = f"?stream=creek&action={key}&q=demo&sort=impact&per_page=1"
            listing = client.get("/api/v1/packages" + params).raise_for_status().json()
            assert listing["total"] == 1 and listing["items"][0]["name"] == "demo"
            assert listing["facet_counts"]["source"] == {"ok": 1}
            work = client.get("/api/v1/worklist" + params + "&select=source=ok").json()
            assert work["items"] == listing["items"] and work["action"] == key
            assert client.get("/api/v1/worklist?action=" + key + "&q=demo-no").json()["total"] == 0
            page = client.get("/" + params).raise_for_status().text
            assert f'name="action" value="{key}"' in page and "Export worklist" in page
        url = "/api/v1/packages?action=kev&q=de"
        now = 120
        assert client.get("/api/v1/packages?action=tests_disabled").json()["total"] == 0
        current = client.get(url).raise_for_status()
        assert current.json()["total"] == 1
        # The SPEC expired earlier, so the row's minimum deadline no longer moves.
        now = 160
        expired = client.get(url, headers={"If-None-Match": current.headers["ETag"]})
        assert expired.status_code == 200 and expired.json()["total"] == 0
