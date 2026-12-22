# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Collection status counts packages and domain checks at distinct grains."""

from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lookout.config import load_catalog_dir
from lookout.domains.requires.repository import lookup_key
from lookout.kernel import (
    ObservationWrite,
    PackageSourceWrite,
    SpecInventory,
    UpstreamEvidenceWrite,
    commit_package_batch,
    commit_upstream_evidence,
    open_writer,
    sync_catalog_streams,
)
from lookout.web import PROBLEM_MEDIA_TYPE
from lookout.web.app import create_app

_CATALOG = Path(__file__).parents[1] / "fixtures/catalog"


def test_empty_stream_and_packages_without_checks(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "empty.db"
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("2027", "demo")],
            now=100,
            publication=SpecInventory("2027", catalog, None, "b" * 40, frozenset({"demo"})),
        )
    with TestClient(create_app(db_path=db, catalog=catalog)) as client:
        for stream, count in (("creek", 0), ("2027", 1)):
            data = client.get("/api/v1/status", params={"stream": stream}).raise_for_status().json()
            assert data["total"] == count and not data["domains"]
            assert data["git_head_commit"] == ("b" * 40 if stream == "2027" else None)
            assert data["inventory_published"] == bool(count)
            fingerprint = catalog.streams[stream].fingerprint if count else None
            assert data["stream_fingerprint"] == fingerprint
            assert data["active_packages"] == data["error_packages"] == data["stale_packages"] == 0
            page = client.get("/status", params={"stream": stream}).raise_for_status()
            assert page.headers["cache-control"] == "no-store"
            assert data["stream_display_name"] in page.text
        assert client.get("/api/v1/status?stream=missing").status_code == 404
        assert client.get("/status?stream=").status_code == 422


def test_domain_overlap_inactive_attempts_and_deadline(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "checks.db"
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", n) for n in ("a", "b", "c")],
            observations=[
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="a",
                    domain="obs_build",
                    fact_state="failed",
                    input_fingerprint="a",
                    fact_json="{}",
                    stale_after_sec=60,
                    next_due_at=160,
                )
            ],
            now=100,
        )
        commit_package_batch(
            writer,
            observations=[
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="b",
                    domain="obs_build",
                    fact_state="unknown",
                    input_fingerprint="b",
                    fact_json="{}",
                    stale_after_sec=60,
                    next_due_at=170,
                    error="partial response",
                ),
                ObservationWrite.failed(
                    stream_id="creek",
                    name="b",
                    domain="requires",
                    input_fingerprint="b",
                    stale_after_sec=60,
                    next_due_at=170,
                    error="failed",
                ),
            ],
            now=110,
        )
        commit_package_batch(
            writer,
            observations=[
                ObservationWrite.inactive(
                    stream_id="creek",
                    name="c",
                    domain="obs_build",
                    state="untracked",
                    input_fingerprint="c",
                    next_due_at=180,
                ),
                ObservationWrite.inactive(
                    stream_id="creek",
                    name="a",
                    domain="requires",
                    state="not_applicable",
                    input_fingerprint="a",
                    next_due_at=180,
                ),
            ],
            now=120,
        )
    now = 159
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: now)) as client:
        before = client.get("/api/v1/status").raise_for_status().json()
        assert before["stale_packages"] == 0
        now = 160
        response = client.get("/api/v1/status").raise_for_status()
        assert response.headers["cache-control"] == "no-store"
        data = response.json()
        assert data["revision"] == before["revision"]
        assert data["stream_id"] == "creek" and data["total"] == 3
        assert data["active_packages"] == 2 and data["error_packages"] == 1
        assert data["stale_packages"] == 1
        build, deps = data["domains"]
        assert build == {
            "domain": "obs_build",
            "label": "OBS Build",
            "checks": 3,
            "active": 2,
            "errors": 1,
            "stale": 1,
            "unknown": 1,
            "untracked": 1,
            "not_applicable": 0,
            "last_attempt_at": 110,
            "last_ok_at": 100,
        }
        assert deps["errors"] == deps["unknown"] == deps["not_applicable"] == 1
        assert deps["active"] == 0 and deps["last_ok_at"] is None
        assert client.get("/api/v1/status?stream=2027").json()["domains"] == []
        html = client.get("/status").raise_for_status().text
        assert build["label"] in html and "Package counts overlap" in html
        assert "/status?stream=creek&amp;domain=obs_build&amp;check=stale" in html
        assert "domain=requires&amp;check=stale" not in html
        assert "No records in this stream: " in html

        path = "/status?stream=creek&domain=obs_build&check="
        stale = client.get(path + "stale").raise_for_status().text
        errors = client.get(path + "error").raise_for_status().text
        assert "/packages/a?" in stale and "/packages/b?" not in stale
        assert "/packages/b?" in errors and "/packages/a?" not in errors
        assert "degraded" in errors and "#checks-heading" in errors
        now = 170
        assert "2 packages" in client.get(path + "stale").text
        assert "No matching checks" in client.get(path.replace("creek", "2027") + "stale").text
        assert client.get(path + "ok").status_code == 422
        assert client.get("/status?check=error").status_code == 422
        assert client.get("/status?domain=other&check=error").status_code == 422


def test_domain_drilldown_does_not_borrow_other_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "drill.db"
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", name) for name in ("a", "b", "c")],
            observations=[
                ObservationWrite.failed(
                    stream_id="creek", name=name, domain=domain, input_fingerprint=name,
                    stale_after_sec=60, next_due_at=160, error="failed",
                )
                for name, domain in (("a", "rpm_spec"), ("b", "requires"), ("c", "rpm_spec"))
            ],
            now=100,
        )
    monkeypatch.setattr("lookout.web.status._PAGE", 1)
    with TestClient(create_app(db_path=db, catalog=catalog)) as client:
        path = "/status?stream=creek&domain=rpm_spec&check=error"
        first = client.get(path).raise_for_status().text
        second = client.get(path + "&page=2").raise_for_status().text
        assert "Page 1 of 2" in first and "Page 2 of 2" in second
        assert "/packages/a?" in first and "/packages/c?" not in first
        assert "/packages/c?" in second and "/packages/a?" not in second
        assert "/packages/b?" not in first + second
        assert "via=status" in second and "page%3D2" in second
        assert "2 packages" in first and "3 with errors" in client.get("/status").text


def test_pinned_worklist_and_unpublished_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "worklist.db"
    names = frozenset(("lib-a", "lib-b", "z"))
    head = "b" * 40
    app = create_app(db_path=db, catalog=catalog, clock=lambda: 120)
    with closing(open_writer(db)) as writer, TestClient(app) as client:
        sync_catalog_streams(writer, catalog)
        assert client.get("/api/v1/worklist").status_code == 503
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", n) for n in names],
            publication=SpecInventory("creek", catalog, None, head, names),
        )
        status = client.get("/api/v1/status").raise_for_status().json()
        query = "?q=lib&select=build=untracked&per_page=1&sort=impact"
        url = f"/api/v1/worklist{query}&page=2"
        revision = status["revision"]
        response = client.get(f"{url}&revision={revision}").raise_for_status()
        assert response.headers["cache-control"] == "no-store"
        assert "attachment" in response.headers["content-disposition"]
        data = response.json()
        assert data["total"] == 2 and [i["name"] for i in data["items"]] == ["lib-a", "lib-b"]
        assert data["select"] == ["build=untracked"] and data["sort"] == "impact"
        assert data["sampled_at"] == 120 and data["catalog_digest"] == catalog.catalog_digest
        assert data["revision"] == revision and data["git_head_commit"] == head
        # The export ignores pagination, but the API and HTML must agree on each page.
        for page, item in enumerate(data["items"], start=1):
            params = f"{query}&page={page}"
            listing = client.get("/api/v1/packages" + params).raise_for_status().json()
            assert listing["revision"] == revision and listing["items"] == [item]
            html = client.get("/" + params).raise_for_status().text
            links = {name for name in names if f'href="/packages/{name}?' in html}
            assert links == {item["name"]}

        conflict = client.get(f"{url}&revision={revision - 1}")
        assert conflict.status_code == conflict.json()["status"] == 409
        assert conflict.headers["content-type"] == PROBLEM_MEDIA_TYPE
        assert client.get("/api/v1/worklist?select=build:ghost=failed").status_code == 422
        monkeypatch.setattr("lookout.kernel.query.MAX_WORKLIST", 1)
        assert client.get(url).status_code == 422


def test_shared_probe_failures_do_not_publish_diagnostics(tmp_path: Path) -> None:
    catalog = load_catalog_dir(_CATALOG)
    db = tmp_path / "sources.db"
    track = next(iter(catalog.tracks.values()))
    creek = catalog.streams["creek"]
    repo = lookup_key(creek, creek.targets["rva20"])
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_upstream_evidence(
            writer,
            [
                UpstreamEvidenceWrite.failed(
                    domain=domain,
                    subject_key=key,
                    input_fingerprint=fp,
                    stale_after_sec=60,
                    next_due_at=160,
                    error=error,
                )
                for domain, key, fp, error in (
                    ("upstream_version", track.track_id, track.fingerprint, "nvchecker HTTP 429"),
                    ("upstream_version", "retired", "old", "nvchecker HTTP 429"),
                    ("upstream_requirements", "pypi:test@1", "x", "private-value"),
                    ("rpmmd", repo, "x", "private-value"),
                    ("rpmmd", "retired", "x", "private-value"),
                    ("monitor_http", "api.osv.dev:key", "x", "Transport failure"),
                )
            ],
            now=100,
        )
    now = 100 + 86400 - 1
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: now)) as client:
        response = client.get("/api/v1/status").raise_for_status()
        assert "private-value" not in response.text
        assert response.json()["error_packages"] == 0
        groups = response.json()["shared_probe_failures"]
        assert {(g["source"], g["reason"], g["keys"]) for g in groups} == {
            (track.source, "HTTP 429", 1),
            ("PyPI releases", "other", 1),
            ("RPM repositories", "other", 1),
            ("api.osv.dev", "Transport failure", 1),
        }
        assert "past 24 hours" in client.get("/status").text
        now += 1
        expired = client.get("/api/v1/status").raise_for_status().json()
        assert not expired["shared_probe_failures"]
        assert expired["revision"] == response.json()["revision"]
        assert "Upstream probe failures" not in client.get("/status").text
