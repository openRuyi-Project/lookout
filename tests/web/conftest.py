# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""The same published read-only service for product and protocol checks."""

from collections.abc import Iterator
from contextlib import closing

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from lookout.config import ResolvedCatalog
from lookout.kernel import (
    PackageSourceWrite,
    SpecInventory,
    commit_package_batch,
    open_writer,
    sync_catalog_streams,
)
from lookout.web.app import create_app


@pytest.fixture(scope="module")
def published_app(
    tmp_path_factory: pytest.TempPathFactory, fixture_catalog: ResolvedCatalog
) -> FastAPI:
    path = tmp_path_factory.mktemp("published") / "lookout.sqlite3"
    names = ("alpha", "bravo")
    with closing(open_writer(path, now=100)) as db:
        sync_catalog_streams(db, fixture_catalog, now=100)
        commit_package_batch(
            db,
            sources=[PackageSourceWrite("creek", name) for name in names],
            publication=SpecInventory("creek", fixture_catalog, None, "a" * 40, frozenset(names)),
            now=100,
        )
    return create_app(db_path=path, catalog=fixture_catalog, clock=lambda: 100)


@pytest.fixture
def published_client(published_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(published_app) as client:
        yield client
