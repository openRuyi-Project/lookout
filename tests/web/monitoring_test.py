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
    fact = {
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
    }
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
        assert data["security"]["observed_at"] == 100
        assert data["security"]["version"] == "1.0"
        assert not data["security"]["historical"]
        assert data["toolchain"]["historical"]
        _assert_reviews(client, alerts)
        now = 160
        expired = client.get(_API, headers={"If-None-Match": response.headers["etag"]})
        previous = expired.raise_for_status().json()["monitoring"]["security"]
        assert previous["historical"] and previous["is_stale"]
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
