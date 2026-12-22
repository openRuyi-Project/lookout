# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Detail version comparison follows the active catalog, not past stream inventory."""

from contextlib import closing
from dataclasses import replace
from pathlib import Path

from fastapi.testclient import TestClient

from lookout.config import load_catalog_dir
from lookout.config.catalog import assemble_resolved_catalog
from lookout.kernel import (
    PackageSourceWrite,
    SpecInventory,
    commit_package_batch,
    open_writer,
    sync_catalog_streams,
)
from lookout.web.app import create_app


def test_peer_presence_order_and_cross_stream_revalidation(tmp_path: Path) -> None:
    catalog = load_catalog_dir(Path(__file__).parents[1] / "fixtures/catalog")
    creek, lts = catalog.streams.values()
    preview = replace(creek, stream_id="preview", display_name="Preview")
    active = assemble_resolved_catalog({s.stream_id: s for s in (preview, creek, lts)}, {}, {}, {})
    db = tmp_path / "peers.db"
    url = "/api/v1/packages/demo?stream=creek"
    with (
        closing(open_writer(db)) as writer,
        TestClient(create_app(db_path=db, catalog=active)) as client,
    ):
        sync_catalog_streams(writer, active)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", "demo", packaged_version="2", packaged_release="1"),
                PackageSourceWrite("2027", "demo"),
            ],
        )
        first = client.get(url).raise_for_status()
        missing, current, unknown = first.json()["streams"]
        assert not missing["present"] and missing["stream_id"] == "preview"
        assert not missing["inventory_published"]
        assert current["stream_id"] == "creek"
        assert (current["packaged_version"], current["packaged_release"]) == ("2", "1")
        assert unknown["present"] and unknown["packaged_version"] is None

        page = client.get("/packages/demo?stream=creek").raise_for_status().text
        assert 'href="/packages/demo?stream=2027"' in page
        assert 'href="/packages/demo?stream=preview"' not in page
        assert "Inventory pending" in page and "Not in inventory" not in page
        assert "Unresolved" in page and "Last recorded" in page

        headers = {"If-None-Match": first.headers["etag"]}
        assert client.get(url, headers=headers).status_code == 304
        commit_package_batch(
            writer, publication=SpecInventory("preview", active, None, "b" * 40, frozenset())
        )
        published = client.get(url, headers=headers).raise_for_status()
        peer = published.json()["streams"][0]
        assert peer["inventory_published"] and not peer["present"]
        assert "Not in inventory" in client.get("/packages/demo?stream=creek").text

        headers = {"If-None-Match": published.headers["etag"]}
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("2027", "demo", packaged_version="1", spec_commit="abc")],
        )
        peer = client.get(url, headers=headers).raise_for_status().json()["streams"][2]
        assert (peer["packaged_version"], peer["spec_commit"]) == ("1", "abc")

    single = assemble_resolved_catalog({"creek": creek}, {}, {}, {})
    with TestClient(create_app(db_path=db, catalog=single)) as client:
        assert client.get(url).raise_for_status().json()["streams"] == [current]
