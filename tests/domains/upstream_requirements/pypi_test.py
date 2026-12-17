# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Offline checks at the exact-release HTTP boundary."""

import json
from email.message import Message
from io import BytesIO
from urllib.error import HTTPError
from urllib.request import HTTPSHandler, Request

import pytest

from lookout.domains.upstream_requirements.collector._pypi import (
    PyPiTransportError,
    UrllibPyPiClient,
    fetch_pypi_release_requirements,
    pypi_release_url,
)


class _Response:
    def __init__(self, **identity: str) -> None:
        self.data = json.dumps({"info": {"requires_dist": [], **identity}}).encode()

    def get_json_bytes(self, url: str) -> bytes:
        return self.data


def test_pypi_identity_is_verified_before_sharing_the_requested_key() -> None:
    release = fetch_pypi_release_requirements(
        _Response(name="My.Project", version="1.0.0"), "my-project", "1.0"
    ).release
    assert release and (release.name, release.version) == ("my-project", "1.0")
    for response in (
        _Response(version="1.0"),
        _Response(name="My.Project"),
        _Response(name="other", version="1.0"),
        _Response(name="My.Project", version="1.0rc1"),
        _Response(name="My.Project", version="invalid"),
    ):
        result = fetch_pypi_release_requirements(response, "my-project", "1.0")
        assert result.release is None and result.error


def test_exact_endpoint_never_follows_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    url = pypi_release_url("demo", "1.0")
    calls: list[str] = []

    def redirect(self: HTTPSHandler, req: Request) -> HTTPError:
        calls.append(req.full_url)
        headers = Message()
        headers["Location"] = "https://elsewhere.invalid/demo"
        return HTTPError(req.full_url, 302, "redirect", headers, BytesIO())

    monkeypatch.setattr(HTTPSHandler, "https_open", redirect)
    client = UrllibPyPiClient()
    with pytest.raises(PyPiTransportError, match="^PyPI HTTP 302$"):
        client.get_json_bytes(url)
    with pytest.raises(PyPiTransportError, match="HTTPS"):
        client.get_json_bytes(url.replace("https:", "http:"))
    assert calls == [url]
