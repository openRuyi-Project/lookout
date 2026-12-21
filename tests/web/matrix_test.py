# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Navigation contracts of the server-rendered package matrix."""

import re
from contextlib import closing
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient

from lookout.config import load_catalog_dir
from lookout.domains.obs_build.models import (
    ObsBuildFact,
    ObsFlavorBuild,
    ObsTargetBuild,
    aggregate_obs_build_state,
    encode_obs_build_fact,
)
from lookout.domains.requires.collector import collect_stream_requires
from lookout.kernel import (
    CapabilitySpec,
    ObservationWrite,
    PackageBuildWrite,
    PackageSourceWrite,
    SpecInventory,
    commit_package_batch,
    open_writer,
    sync_catalog_streams,
)
from lookout.web.app import create_app


def _hrefs(page: str) -> list[str]:
    return [unescape(url) for url in re.findall(r'<a\s+[^>]*href="([^"]+)"', page)]


def test_issue_views_keep_search_but_replace_filters(tmp_path: Path) -> None:
    catalog = load_catalog_dir(Path(__file__).parents[1] / "fixtures/catalog")
    db = tmp_path / "matrix.db"
    stream = catalog.streams["creek"]
    target = stream.targets["rva23"]
    build = ObsTargetBuild(
        "rva23", target.label, target.repository, target.architecture,
        (ObsFlavorBuild("gcc-c++", "failed"),),
    )
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", "gcc-c++", buildsystem="cmake")],
            builds=[PackageBuildWrite("creek", "gcc-c++", {"rva23": "failed"})],
            observations=[
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="gcc-c++",
                    domain="obs_build",
                    fact_state="failed",
                    fact_json=encode_obs_build_fact(ObsBuildFact(
                        "gcc-c++", stream.obs_api_url, stream.obs_project, True, {"rva23": build}
                    )),
                    input_fingerprint="build",
                    stale_after_sec=300,
                    next_due_at=400,
                )
            ],
            now=100,
        )
    now = 120
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: now)) as client:
        page = client.get(
            "/",
            params={
                "q": "gcc-c++",
                "select": ["buildsystem=cmake", "build:rva23=failed"],
                "per_page": 10,
            },
        ).raise_for_status().text
        assert 'class="failures"' not in page
        unfiltered = client.get("/", params={"q": "gcc-c++"}).raise_for_status().text
        head = unfiltered.split('aria-label="Build errors by target">', 1)[1].split("</nav>", 1)[0]
        (target_link,) = _hrefs(head)
        assert parse_qs(urlsplit(target_link).query)["select"] == [
            "build:rva23=broken", "build:rva23=failed", "build:rva23=unresolvable"
        ]
        assert "matching packages: 1" in client.get(target_link).text
        links = _hrefs(page)
        preset = next(u for u in links if "sort=impact" in u and "build%3Dfailed" in u)
        query = parse_qs(urlsplit(preset).query)
        assert query["select"] == ["build=broken", "build=failed", "build=unresolvable"]
        assert query["page"] == ["1"] and query["per_page"] == ["10"]
        assert query["q"] == ["gcc-c++"]
        dossier = next(u for u in links if u.endswith("#obs-heading"))
        assert dossier.startswith("/packages/gcc-c%2B%2B?stream=creek")
        detail = client.get(dossier).raise_for_status()
        back = next(u for u in _hrefs(detail.text) if u.startswith("/?"))
        filters = parse_qs(urlsplit(back).query)
        assert filters["select"] == ["build:rva23=failed", "buildsystem=cmake"]
        assert filters["q"] == ["gcc-c++"]
        assert client.get(back).status_code == 200
        direct = client.get("/packages/gcc-c%2B%2B?stream=creek")
        assert detail.headers["etag"] != direct.headers["etag"]
        assert ">Fresh<" not in page and ">OK<" not in page and ">Failed<" in page
        api = next(u for u in links if u.startswith("/api/v1/packages?"))
        assert client.get(api).json()["total"] == 1
        switch = next(u for u in links if u.startswith("/?stream=2027"))
        assert parse_qs(urlsplit(switch).query)["select"] == ["buildsystem=cmake"]
        assert client.get(switch).status_code == 200
        assert "matching packages: 1" in client.get(preset).text
        assert 'aria-label="OBS Build: stale"' not in page
        now = 401
        stale = client.get("/", params={"q": "gcc-c++"}).raise_for_status().text
        row = stale.split("<tbody>", 1)[1].split("</tr>", 1)[0]
        assert 'aria-label="OBS Build: stale"' in row
        assert 'aria-label="Upstream Version: stale"' not in row


def test_build_queues_count_packages_and_keep_mixed_outcomes(tmp_path: Path) -> None:
    catalog = load_catalog_dir(Path(__file__).parents[1] / "fixtures/catalog")
    stream = catalog.streams["creek"]
    db = tmp_path / "work.db"
    outcomes = {
        "mixed": ("blocked", "unresolvable", "failed"),
        "bad": ("broken", "succeeded", "succeeded"),
        "waiting": ("blocked", "blocked", "succeeded"),
        "clean": ("succeeded",) * 3,
    }
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        for name, codes in outcomes.items():
            states = dict(zip(stream.targets, codes, strict=True))
            targets = {
                key: ObsTargetBuild(
                    key, t.label, t.repository, t.architecture, (ObsFlavorBuild(name, states[key]),)
                )
                for key, t in stream.targets.items()
            }
            fact = ObsBuildFact(name, stream.obs_api_url, stream.obs_project, True, targets)
            commit_package_batch(
                writer,
                sources=[PackageSourceWrite("creek", name)],
                builds=[PackageBuildWrite("creek", name, states)],
                observations=[
                    ObservationWrite.fresh(
                        stream_id="creek",
                        name=name,
                        domain="obs_build",
                        fact_state=aggregate_obs_build_state(codes),
                        fact_json=encode_obs_build_fact(fact),
                        input_fingerprint=name,
                        stale_after_sec=300,
                        next_due_at=400,
                    )
                ],
                now=100,
            )
    with TestClient(create_app(db_path=db, catalog=catalog, clock=lambda: 120)) as client:
        html = client.get("/").raise_for_status().text
        links = _hrefs(html.split('<nav class="presets"', 1)[1].split("</nav>", 1)[0])
        hard = next(u for u in links if "build%3Dbroken" in u)
        waiting = next(u for u in links if "build%3Dblocked" in u)
        failures = client.get(hard).raise_for_status().text
        assert "matching packages: 2" in failures and ">waiting</a>" not in failures
        assert "matching packages: 1" in client.get(waiting).text
        row = failures.split(">mixed</a>", 1)[1].split("</tr>", 1)[0]
        assert row.index("Failed") < row.index("Unresolvable") < row.index("Blocked")
        assert all(key in row for key in stream.targets)
        clean = html.split(">clean</a>", 1)[1].split("</tr>", 1)[0]
        assert clean.count("Succeeded") == 1


def test_summary_navigation_is_local_and_does_not_hide_native_rules(tmp_path: Path) -> None:
    catalog = load_catalog_dir(Path(__file__).parents[1] / "fixtures/catalog")
    db = tmp_path / "local.db"
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", "demo")],
            publication=SpecInventory("creek", catalog, None, "a" * 40, frozenset({"demo"})),
        )

    for summary_only in (True, False):
        app = create_app(db_path=db, catalog=catalog, rule_repo_url=None)
        app.state.lookout.jinja.globals["summary_only"] = summary_only
        with TestClient(app) as client:
            listing = client.get("/").raise_for_status().text
            detail = client.get("/packages/demo?stream=creek").raise_for_status().text
            assert ("Most dependents" in listing) is not summary_only
            assert ("/api/v1/worklist?" in listing) is not summary_only
            assert ('href="#rule-heading"' in detail) is not summary_only
            assert ('id="rule-heading"' in detail) is not summary_only
            assert 'href="#obs-heading"' in detail
            assert all(not urlsplit(link).netloc for link in _hrefs(detail))


def test_spec_conflicts_are_separate_from_unverified_provider_gaps(tmp_path: Path) -> None:
    catalog = load_catalog_dir(Path(__file__).parents[1] / "fixtures/catalog")
    db = tmp_path / "gaps.db"
    provider = CapabilitySpec("lib", "provides", "rva23", "= 1")
    missing = CapabilitySpec("auto", "requires_run", "rva23")
    conflict = CapabilitySpec("lib", "requires_build", "rva23", ">= 2")
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", "lib", capabilities=(provider,)),
                PackageSourceWrite("creek", "gap", capabilities=(missing,)),
                PackageSourceWrite("creek", "app", capabilities=(conflict, missing)),
            ],
        )
        assert collect_stream_requires(writer, catalog, "creek").unmet_packages == 2
    with TestClient(create_app(db_path=db, catalog=catalog)) as client:
        page = client.get("/").raise_for_status().text
        assert 'class="state error"' not in page
        assert 'class="state neutral"' in page and "SPEC gap" in page
        assert 'class="state warn"' in page and "SPEC version conflict" in page
        conflicts = next(u for u in _hrefs(page) if "requires%3Dconflict" in u)
        assert "matching packages: 1" in client.get(conflicts).text
        gaps = next(u for u in _hrefs(page) if "requires%3Dunmet" in u)
        assert "matching packages: 1" in client.get(gaps).text
        detail = client.get("/packages/app").raise_for_status().text
        assert "No SPEC provider seen" in detail and "lib (= 1)" in detail


def test_exact_name_shortcut_obeys_selection_without_reordering(tmp_path: Path) -> None:
    catalog = load_catalog_dir(Path(__file__).parents[1] / "fixtures/catalog")
    db = tmp_path / "search.db"
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", "a-python", buildsystem="cmake"),
                PackageSourceWrite("creek", "python", buildsystem="make"),
                PackageSourceWrite("creek", "b-python", buildsystem="cmake"),
            ],
        )
    with TestClient(create_app(db_path=db, catalog=catalog)) as client:
        route = "?q=python&per_page=1"
        data = client.get("/api/v1/packages" + route).raise_for_status().json()
        assert data["items"][0]["name"] == "a-python" and data["exact_match"]
        page = client.get("/" + route).raise_for_status().text
        jump = next(u for u in _hrefs(page) if u.startswith("/packages/python?"))
        assert parse_qs(urlsplit(jump).query)["q"] == ["python"]
        filtered = client.get("/" + route + "&select=buildsystem=cmake").raise_for_status()
        assert "Exact package:" not in filtered.text
