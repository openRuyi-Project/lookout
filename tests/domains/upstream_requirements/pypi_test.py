# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Offline checks at the exact-release HTTP boundary."""

import json

import httpx2
import pytest

from lookout.domains.upstream_requirements.collector._pypi import (
    MAX_PYPI_RESPONSE_BYTES,
    fetch_pypi_release_requirements,
    pypi_release_url,
)


@pytest.mark.parametrize(
    ("identity", "valid"),
    [
        ({"version": "1.0"}, False),
        ({"name": "My.Project"}, False),
        ({"name": "other", "version": "1.0"}, False),
        ({"name": "My.Project", "version": "1.0rc1"}, False),
        ({"name": "My.Project", "version": "invalid"}, False),
        ({"name": "My.Project", "version": "1.0.0"}, True),
    ],
)
def test_pypi_identity_is_verified_before_sharing_the_requested_key(
    identity: dict[str, str], valid: bool,
) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        data = json.dumps({"info": {"requires_dist": [], **identity}}).encode()
        return httpx2.Response(200, stream=httpx2.ByteStream(data))

    with httpx2.Client(transport=httpx2.MockTransport(respond)) as client:
        outcome = fetch_pypi_release_requirements(client, "my-project", "1.0")
    if valid:
        assert outcome.release and (outcome.release.name, outcome.release.version) == (
            "my-project",
            "1.0",
        )
    else:
        assert outcome.release is None and outcome.error


@pytest.mark.parametrize(
    ("code", "error"),
    [
        (302, "PyPI HTTP 302"),
        (304, "PyPI HTTP 304"),
        (200, "PyPI response exceeded maximum allowed size"),
        (0, "PyPI request failed"),
    ],
)
def test_exact_endpoint_is_bounded_and_requires_a_cached_body_for_304(
    code: int, error: str
) -> None:
    calls: list[str] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        calls.append(str(request.url))
        assert request.headers["accept-encoding"] == "identity"
        assert "if-none-match" not in request.headers
        if code == 0:
            raise httpx2.ReadTimeout("not for display")
        if code == 200:
            return httpx2.Response(
                code, stream=httpx2.ByteStream(b"x" * (MAX_PYPI_RESPONSE_BYTES + 1))
            )
        return httpx2.Response(code, headers={"Location": "https://elsewhere.invalid/demo"})

    with httpx2.Client(transport=httpx2.MockTransport(respond), follow_redirects=True) as client:
        outcome = fetch_pypi_release_requirements(client, "demo", "1.0")
        assert outcome.release is None and outcome.error == error
        assert fetch_pypi_release_requirements(client, "../bad", "1.0").error
        assert fetch_pypi_release_requirements(client, "demo", "../bad").error
        assert fetch_pypi_release_requirements(client, "demo", "1.0+local").error
    assert calls == [pypi_release_url("demo", "1.0")]
