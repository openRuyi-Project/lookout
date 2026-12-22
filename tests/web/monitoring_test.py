# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Review queues contain actions, not collection failures or obsolete candidate evidence."""

import json
import re
from contextlib import closing
from dataclasses import replace
from html import unescape
from pathlib import Path
from shutil import copytree
from unittest.mock import patch

import httpx2
from fastapi.testclient import TestClient

from lookout.config import load_catalog_dir
from lookout.domains.monitoring.collector import run_checks
from lookout.domains.monitoring.collector.http import EvidenceClient
from lookout.domains.monitoring.inventory import load_inventory
from lookout.domains.monitoring.kev import KEV_URL
from lookout.domains.monitoring.models import resource_key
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
    FilterQuery,
    ObservationWrite,
    PackageSourceWrite,
    SpecInventory,
    UpstreamEvidenceWrite,
    commit_package_batch,
    commit_upstream_evidence,
    open_reader,
    open_writer,
    read_meta_state,
    read_tx,
    sync_catalog_streams,
)
from lookout.kernel.query import PackageQuery
from lookout.web.actions import action_scope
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
        detail = client.get(_API).raise_for_status().json()
        assert not detail["monitoring"] and detail["security"]["state"] == "needs_spec"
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
        for domain in alerts:
            assert client.get("/api/v1/packages?action=" + domain).json()["total"] == 1
        now = 160
        for domain, last in alerts.items():
            assert client.get("/api/v1/worklist?action=" + domain).json()["total"] == 0
            assert client.get(f"/api/v1/packages?select={domain}={last}").json()["total"] == 1
        expired = client.get(_API, headers={"If-None-Match": response.headers["etag"]})
        assert expired.raise_for_status().json()["security"]["state"] == "stale"
        previous = expired.json()["monitoring"]["security"]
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
        detail = client.get(_API).raise_for_status().json()
        assert detail["security"]["state"] == "disabled"
        checks = detail["monitoring"]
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
                detail = client.get(_API).raise_for_status().json()
                assert detail["security"]["state"] == ("advisory" if not previous else "outdated")
                assert detail["security"]["source"] is None  # No query in this saved evidence.
                daily = client.get("/api/v1/security").raise_for_status().json()
                assert daily["items"][0]["review"] == detail["security"]
                checks = detail["monitoring"]
                work = client.get("/api/v1/worklist?monitoring=true").raise_for_status().json()
                assert work["monitoring"]["demo"] == checks
                assert not checks["eol"]["is_stale"] and "yanked" in checks
                historical = {domain for domain, fact in checks.items() if fact["historical"]}
                # A changed rule retires a finding even within its original lease.
                expected = ["yanked"] if previous else ["security", "yanked", "eol"]
                for item in (
                    detail["item"], work["items"][0],
                    client.get("/api/v1/packages").json()["items"][0],
                    client.get("/api/v1/worklist").json()["items"][0],
                ):
                    assert item["fresh_signals"] == expected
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


def test_no_record_distinguishes_uncovered_automatic_and_explicit(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "sparse.db"
    states = {"demo": "not_configured", "python-msgspec": "not_checked", "openssl": "not_checked"}
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", n, spec_commit=_HEAD, packaged_version="1.0")
                for n in states
            ],
            publication=SpecInventory("creek", catalog, None, _HEAD, frozenset(states)),
            observations=[_spec(n, False) for n in states],
            now=100,
        )
    now = 119
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: now)) as client:
        for name, state in states.items():
            page = _PATH.replace("demo", name)
            detail = client.get("/api/v1" + page).raise_for_status().json()
            assert detail["security"]["state"] == state and not detail["monitoring"]
            assert detail["security"]["checked_at"] is detail["security"]["source"] is None
            assert client.get(page).text.count('id="monitor-security"') == 1
        coverage = client.get("/api/v1/security?state=missing").raise_for_status().json()
        assert coverage["missing_records"] == coverage["total"] == 3
        assert {p["name"]: p["review"]["state"] for p in coverage["items"]} == states
        assert client.get("/api/v1/security?state=not_configured").json()["selected"] == 1
        page = client.get(_PATH)
        assert "Not configured" in page.text
        now = 120
        expired = client.get(_PATH, headers={"If-None-Match": page.headers["etag"]})
        assert "Awaiting SPEC" in expired.text
        stale = client.get("/api/v1/security").raise_for_status().json()
        assert stale["counts"]["needs_spec"] == 3 and stale["assessed"] == 0


def test_clean_query_revalidation_and_failed_attempt_are_distinct(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "checks.db"
    now = 100
    app = create_app(db_path=db, catalog=catalog, clock=lambda: now)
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

        def record(write: ObservationWrite) -> str:
            commit_package_batch(writer, observations=[write], now=now)
            return client.get(_API).raise_for_status().json()["security"]["state"]

        def result(state: str, query: tuple[str, str, str] | None) -> ObservationWrite:
            return ObservationWrite.fresh(
                stream_id="creek", name="demo", domain="security", input_fingerprint="same",
                stale_after_sec=180, next_due_at=500, fact_state=state,
                fact_json=json.dumps(dict(
                    domain="security", state=state, query=query, summary="test",
                    spec_commit=_HEAD, packaged_version="1.0",
                )),
            )

        failure = ObservationWrite.failed(
            stream_id="creek", name="demo", domain="security", input_fingerprint="same",
            stale_after_sec=180, next_due_at=500, error="Unavailable",
        )
        assert record(failure) == "failed"
        assert "No recorded query" in client.get(_PATH).text
        missing = client.get("/api/v1/security?state=missing").raise_for_status().json()
        assert missing["counts"]["failed"] == 1 and not missing["selected"]
        now = 120
        assert record(result("unknown", None)) == "unknown"  # check_state is ok.
        assert record(result("no_match", None)) == "unknown"
        now = 180
        assert record(result("no_match", ("NVD", "vendor:demo", "1.0"))) == "no_match"
        now = 240
        assert record(ObservationWrite.revalidated(
            stream_id="creek", name="demo", domain="security", input_fingerprint="same",
            stale_after_sec=180, next_due_at=500,
        )) == "no_match"
        page = client.get(_PATH).raise_for_status().text
        assert "NVD" in page and "vendor:demo@1.0" in page and "00:04 UTC" in page
        now = 300
        assert record(failure) == "failed"
        detail = client.get(_API).raise_for_status().json()
        assert detail["security"] == {
            "state": "failed", "source": "NVD", "checked_at": 240, "last_attempt_at": 300,
        }
        assert detail["monitoring"]["security"]["observed_at"] == 180
        page = client.get(_PATH).text.split("<details>", 1)[0]
        assert "Check failed" in page and "00:05 UTC" in page and "No match" not in page
        report = client.get("/api/v1/security?state=failed").raise_for_status().json()
        assert report["assessed"] == 0 and report["items"][0]["review"] == detail["security"]


def test_action_scope_applies_search_but_not_facet_filters(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "search.db"
    names = ("demo", "zebra")
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", n, spec_commit=_HEAD, packaged_version="1.0")
                for n in names
            ],
            publication=SpecInventory("creek", catalog, None, _HEAD, frozenset(names)),
            observations=[_spec(n, True) for n in names],
            now=100,
        )
        github = _signal("github", "active")
        commit_package_batch(
            writer,
            observations=[github, replace(github, name="zebra"), _signal("security", "advisory")],
            now=100,
        )

    # FTS can match advisory evidence, not just the package name. The selected facet
    # excludes all rows but its own count must still include every matching action.
    filters = FilterQuery.from_select_params(("source=error",))
    cases = (("", names), ("ZE", ("zebra",)), ("CVE-2026", ("demo",)), ("absent", ()))
    with closing(open_reader(db)) as reader, read_tx(reader):
        revision = read_meta_state(reader).revision
        for q, expected in cases:
            query = PackageQuery("creek", q, filters)
            for action in ("open_pr", "tests_disabled"):
                scoped = action_scope(reader, catalog, query, action, 110)
                assert scoped.names is not None and sorted(scoped.names) == list(expected)
                listing = scoped.in_snapshot(reader, revision=revision, now=110)
                assert listing.total == 0
                assert listing.facet_counts["source"].get("ok", 0) == len(expected)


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
            assert ("&amp;monitoring=true" in page) == (key != "tests_disabled")
        now = 120
        assert client.get("/api/v1/packages?action=kev&q=de").json()["total"] == 0
        # GitHub, unlike a release advisory, is not bound to the expired SPEC.
        url = "/api/v1/packages?action=open_pr&q=de"
        assert client.get("/api/v1/packages?action=tests_disabled").json()["total"] == 0
        current = client.get(url).raise_for_status()
        assert current.json()["total"] == 1
        # The SPEC expired earlier, so the row's minimum deadline no longer moves.
        now = 160
        expired = client.get(url, headers={"If-None-Match": current.headers["ETag"]})
        assert expired.status_code == 200 and expired.json()["total"] == 0


def _feed() -> UpstreamEvidenceWrite:
    key = resource_key("raw.githubusercontent.com", KEV_URL)
    rows = [
        {"cveID": cve, "dateAdded": day, "vendorProject": "<source>", "product": "demo"}
        for cve, day in (("CVE-2026-1234", "2026-12-15"), ("CVE-2026-5678", "2026-12-16"))
    ]
    return UpstreamEvidenceWrite.fresh(
        domain="monitor_http", subject_key=key, input_fingerprint=key,
        evidence_json=json.dumps(json.dumps(dict(catalogVersion="v1", count=2,
                                                vulnerabilities=rows))),
        stale_after_sec=20, next_due_at=130,
    )


def test_feed_before_inventory_then_independent_expiry(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "daily.db"
    now = 110
    app = create_app(db_path=db, catalog=catalog, clock=lambda: now)
    feed, daily = "/api/v1/kev", "/api/v1/security"
    with closing(open_writer(db)) as writer, TestClient(app) as client:
        sync_catalog_streams(writer, catalog)
        assert client.get(feed).json()["feed_state"] == "missing"
        assert "No usable catalog" in client.get("/kev").raise_for_status().text
        assert client.get(daily).status_code == 503
        commit_upstream_evidence(writer, [_feed()], now=110)
        events = client.get(feed + "?since=2026-12-16").raise_for_status().json()
        assert events["selected"] == 1 and events["items"][0]["packages"] is None
        assert events["items"][0]["entry"]["cve_id"] == "CVE-2026-5678"
        pending = client.get("/kev?since=2026-12-16").raise_for_status().text
        assert "/kev?stream=2027&amp;since=2026-12-16" in pending
        assert "Not compared" in pending and "No matching CVE" not in pending
        for bad in ("2026-02-30", "1704067200"):
            assert client.get(feed + "?since=" + bad).status_code == 422
        signal = _signal("security", "advisory")
        assert signal.fact_json
        payload = json.loads(signal.fact_json)
        payload["kev_ids"] = None  # No per-package KEV enrichment at collection time.
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", n, spec_commit=_HEAD, packaged_version="1.0")
                     for n in ("demo", "other")],
            publication=SpecInventory("creek", catalog, None, _HEAD, frozenset({"demo", "other"})),
            now=110,
        )
        commit_package_batch(
            writer, observations=[replace(signal, fact_json=json.dumps(payload))], now=110
        )
        latest = client.get(feed).raise_for_status().json()
        assert [e["packages"] for e in latest["items"]] == [[], ["demo"]]
        assert latest["assessed"] == 1 and latest["inventory_total"] == 2
        response = client.get(daily + "?state=kev").raise_for_status()
        report = response.json()
        assert response.headers["cache-control"] == "no-store"
        assert report["total"] == sum(report["counts"].values()) == 2
        assert report["selected"] == report["kev_matches"] == 1
        assert report["items"][0]["kev_ids"] == ["CVE-2026-1234"]
        assert client.get("/api/v1/worklist?action=kev").json()["total"] == 1
        # A bookmarked page may disappear when coverage changes between requests.
        for path in ("/kev?since=2026-12-16", "/security?state=kev"):
            assert client.get(path + "&page=2").text == client.get(path).raise_for_status().text
        additions = client.get("/kev").raise_for_status().text
        assert "CVE-2026-5678" in additions and "&lt;source&gt;" in additions
        assert "Linked additions: 1" in additions
        page = client.get("/security?state=kev").raise_for_status().text
        assert "CVE-2026-1234" in page and "#monitor-security" in page
        assert "1 / 2 packages with current results" in page
        assert "/api/v1/security?stream=creek&amp;state=kev" in page
        # The newest addition has no local match. Reach the older lead without
        # filtering away unmatched events or dropping the date on the return trip.
        with patch("lookout.web.security._PAGE", 1):
            start = client.get("/kev?since=2026-12-15").raise_for_status().text
            jump = "/kev?stream=creek&amp;since=2026-12-15&amp;page=2#CVE-2026-1234"
            assert jump in start and "CVE-2026-5678" in start
            linked = client.get(unescape(jump)).raise_for_status().text
            assert 'id="CVE-2026-1234"' in linked
            href = re.search(r'href="(/packages/demo[^"]+#monitor-security)"', linked)
            assert href
            back = client.get(unescape(href[1])).raise_for_status().text
            assert re.search(r'href="/kev\?[^"]*since=2026-12-15[^"]*page=2', back)
        assert client.get(daily + "?state=safe").status_code == 422
        detail = client.get(_API)
        assert detail.json()["monitoring"]["security"]["kev_ids"] == ["CVE-2026-1234"]
        now = 130
        expired = client.get(_API, headers={"If-None-Match": detail.headers["etag"]})
        assert expired.status_code == 200 and expired.json()["security"]["state"] == "advisory"
        assert expired.json()["monitoring"]["security"]["kev_ids"] is None
        assert client.get("/api/v1/worklist?action=kev").json()["total"] == 0
        assert client.get(daily + "?state=unverified").json()["selected"] == 1
        assert client.get(feed).json()["feed_state"] == "stale"
        historical = client.get("/kev").raise_for_status().text
        assert "Not compared" in historical and "No matching CVE" not in historical
        page = client.get("/security?state=kev").raise_for_status().text
        assert "KEV comparison unavailable" in page and "No packages" not in page
        now = 170
        commit_upstream_evidence(writer, [_feed()], now=now)
        stale = client.get(feed).json()
        assert stale["feed_state"] == "current" and stale["assessed"] == 0
        assert all(e["packages"] is None for e in stale["items"])
        assert client.get(daily + "?state=stale").json()["selected"] == 1


def test_kev_linkage_needs_cve_ids_not_just_current_checks(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "linkage.db"
    app = create_app(db_path=db, catalog=catalog, clock=lambda: 110)
    with closing(open_writer(db)) as writer, TestClient(app) as client:
        sync_catalog_streams(writer, catalog)
        commit_upstream_evidence(writer, [_feed()], now=110)
        names = ("demo", "other", "miss")
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", n, spec_commit=_HEAD, packaged_version="1.0")
                     for n in names],
            publication=SpecInventory("creek", catalog, None, _HEAD, frozenset(names)),
            now=110,
        )
        advisory = _signal("security", "advisory")
        assert advisory.fact_json
        payload = json.loads(advisory.fact_json)
        payload.update(advisory_ids=["RUSTSEC-2026-0649"], kev_ids=None, advisories=None)
        alias_only = replace(advisory, name="other", fact_json=json.dumps(payload))
        payload.update(state="no_match", advisory_ids=[], query=["PyPI", "miss", "1.0"])
        miss = replace(advisory, name="miss", fact_state="no_match", fact_json=json.dumps(payload))
        commit_package_batch(writer, observations=[alias_only, miss], now=110)
        bulletin = client.get("/api/v1/kev").raise_for_status().json()
        assert all(event["packages"] is None for event in bulletin["items"])
        assert bulletin["assessed"] == 2 and bulletin["cve_compared"] == 0
        assert bulletin["kev_unverified"] == 1
        commit_package_batch(writer, observations=[advisory], now=110)
        bulletin = client.get("/api/v1/kev").raise_for_status().json()
        coverage = client.get("/api/v1/security").raise_for_status().json()
        assert bulletin["assessed"] == coverage["assessed"] == 3
        assert bulletin["kev_unverified"] == coverage["kev_unverified"] == 1
        assert bulletin["cve_compared"] == 1
        assert [event["packages"] for event in bulletin["items"]] == [[], ["demo"]]
        assert "/security?stream=creek&amp;state=unverified" in client.get("/kev").text


def test_failed_spec_replacement_retires_current_advisory(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "displaced.db"
    app = create_app(db_path=db, catalog=catalog, clock=lambda: 110)
    with closing(open_writer(db)) as writer, TestClient(app) as client:
        sync_catalog_streams(writer, catalog)
        names = frozenset({"demo"})
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", "demo", spec_commit=_HEAD, packaged_version="1.0")
            ],
            publication=SpecInventory("creek", catalog, None, _HEAD, names),
            observations=[_spec("demo", False)],
            now=100,
        )
        commit_package_batch(writer, observations=[_signal("security", "advisory")], now=101)
        assert client.get("/api/v1/security").json()["assessed"] == 1
        failed = ObservationWrite.failed(
            stream_id="creek", name="demo", domain="rpm_spec", error="parse failed",
            input_fingerprint="changed", retain_prior_fact=True,
            stale_after_sec=200, next_due_at=200,
        )
        commit_package_batch(
            writer, observations=[failed],
            publication=SpecInventory("creek", catalog, _HEAD, "d" * 40, names),
            now=105,
        )
        data = client.get(_API).raise_for_status().json()
        assert data["security"]["state"] == "outdated"
        assert data["monitoring"]["security"]["historical"]
        report = client.get("/api/v1/security").raise_for_status().json()
        assert report["assessed"] == 0 and report["counts"]["outdated"] == 1
        assert client.get("/api/v1/worklist?action=kev").json()["total"] == 0


def test_track_rebinding_invalidates_an_automatic_miss(tmp_path: Path) -> None:
    db = tmp_path / "binding.db"
    rules = copytree(_CATALOG, tmp_path / "catalog")
    versions = rules / "versions.toml"
    versions.write_text(
        versions.read_text(encoding="utf-8").replace('pypi = "msgspec"', 'pypi = "other"'),
        encoding="utf-8",
    )
    name = "python-msgspec"

    def reply(req: httpx2.Request) -> httpx2.Response:
        assert b"msgspec" in req.content
        return httpx2.Response(200, stream=httpx2.ByteStream(b'{"results":[{}]}'))

    with closing(open_writer(db)) as w:
        for directory, previous in ((_CATALOG, None), (rules, _HEAD)):
            cat = load_catalog_dir(directory)
            sync_catalog_streams(w, cat)
            commit_package_batch(
                w, sources=[PackageSourceWrite("creek", name, spec_commit=_HEAD,
                                                packaged_version="1.0")],
                publication=SpecInventory("creek", cat, previous, _HEAD, frozenset({name})),
                observations=[_spec(name, False)], now=100 if previous is None else 105,
            )
            if not previous:
                inv = load_inventory(w, cat, "creek", 101)
                with httpx2.Client(transport=httpx2.MockTransport(reply)) as http:
                    client = EvidenceClient(w, http, 101, 1, 5)
                    run_checks(w, inv, cat, "security", frozenset(), client)
            with TestClient(create_app(db_path=db, catalog=cat, clock=lambda: 110)) as web:
                state = "outdated" if previous else "no_match"
                assert web.get("/api/v1/packages/" + name).json()["security"]["state"] == state
                assert web.get("/api/v1/security").json()["counts"][state] == 1
                work = web.get("/api/v1/worklist?monitoring=true").json()["monitoring"]
                assert work[name]["security"]["historical"] == bool(previous)


def test_listing_isolates_domain_freshness_and_exposes_bookmark_queues(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "credibility.db"
    now = 110
    names = frozenset({"demo", "peer"})
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", n, spec_commit=_HEAD, packaged_version="1.0")
                for n in sorted(names)
            ],
            publication=SpecInventory("creek", catalog, None, _HEAD, names),
            observations=[
                replace(_spec(n, False), stale_after_sec=300, next_due_at=400)
                for n in sorted(names)
            ],
            now=100,
        )
        commit_package_batch(
            writer,
            observations=[
                replace(_signal("yanked", "available"), stale_after_sec=20, next_due_at=120),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="peer",
                    domain="yanked",
                    fact_state="available",
                    fact_json='{"domain":"yanked","state":"available","summary":"ok"}',
                    input_fingerprint="peer:yanked",
                    stale_after_sec=20,
                    next_due_at=120,
                ),
                replace(_signal("security", "advisory"), stale_after_sec=100, next_due_at=200),
            ],
            now=100,
        )

    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: now)) as client:
        healthy = client.get("/").raise_for_status()
        assert "Collection attention" not in healthy.text
        assert 'class="state warn">Advisory</a>' in healthy.text

        # Yanked expires on both packages at t=125 while Security remains fresh until t=200.
        now = 125
        partial = client.get("/", headers={"If-None-Match": healthy.headers["etag"]})
        assert partial.status_code == 200
        assert "Collection attention" in partial.text and "Yanked:" in partial.text
        assert "2 stale" in partial.text and "#checks-heading\">Stale" not in partial.text
        assert 'class="state warn">Advisory</a>' in partial.text
        expired = client.get("/?select=check=stale").raise_for_status()
        assert expired.text.count('#checks-heading">Stale: Yanked</a>') == 2
        api_partial = client.get("/api/v1/packages").raise_for_status()
        demo_row = next(i for i in api_partial.json()["items"] if i["name"] == "demo")
        assert demo_row["is_stale"] and demo_row["fresh_signals"] == ["security"]

        # Security expires at t=205 without a DB write; ETag must advance past partial staleness.
        now = 205
        assert (
            client.get("/api/v1/packages", headers={"If-None-Match": api_partial.headers["etag"]})
            .status_code
            == 200
        )
        expired_html = client.get("/", headers={"If-None-Match": partial.headers["etag"]})
        assert expired_html.status_code == 200
        assert 'class="history">History: Advisory</a>' in expired_html.text
        assert "Security:" in expired_html.text

        queues = expired_html.text.split('aria-label="Maintenance queues">', 1)[1].split(
            "</nav>", 1
        )[0]
        assert "select=" not in queues
        reported = expired_html.text.split('aria-label="Package views"', 1)[1].split("</nav>", 1)[0]
        assert "action=" not in reported
        assert "action=yanked" in queues and "action=kev" in queues
        assert "/kev?stream=creek" in expired_html.text
        assert "/security?stream=creek&amp;state=missing" in expired_html.text
        assert "stream-wide" in expired_html.text
        untracked = client.get("/?stream=creek&select=version=untracked&sort=impact")
        assert untracked.status_code == 200
        assert "select=version%3Duntracked" in untracked.text and "Untracked" in untracked.text
