# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Small public provider canaries, never collected by the offline suite."""

import time

import pytest

from lookout.domains.upstream_version.models import (
    active_crate_releases,
    crate_series_heads,
    resolve_plugin_request_url,
)
from lookout.kernel.http import open_client, read_identity
from scripts.p1_preflight import probe_pypi_pool


@pytest.mark.parametrize(("project", "series"), [("ndk-sys", "0.6"), ("openssl-src", "300")])
def test_cargo_line_has_a_unique_head(project: str, series: str) -> None:
    url = resolve_plugin_request_url({"source": "crates_index", "cratesio": project})
    deadline = time.monotonic() + 30
    with open_client(15) as client, client.stream(
        "GET", url, headers={"Accept-Encoding": "identity"},
    ) as response:
        assert response.status_code == 200
        data = read_identity(response, 2 << 20, deadline=deadline)
    _, releases = active_crate_releases(data, project)
    assert series in crate_series_heads(releases)


def test_conditional_pypi_requests() -> None:
    result = probe_pypi_pool()
    assert result.status == "ok", result.detail
