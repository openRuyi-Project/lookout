# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""One real, isolated database per test, with the catalog published at revision 1."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

import pytest

from lookout.config import ResolvedCatalog
from lookout.kernel import open_writer, sync_catalog_streams


@pytest.fixture
def writer(tmp_path: Path, shipped_catalog: ResolvedCatalog) -> Iterator[sqlite3.Connection]:
    with closing(open_writer(tmp_path / "catalog.sqlite3", now=100)) as db:
        sync_catalog_streams(db, shipped_catalog, now=110)
        yield db
