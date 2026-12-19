# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Offline OBS transport contracts."""

import httpx2
import pytest

from lookout.domains.obs_build.collector import ObsClient, ObsTransportError

_BASE = "https://build.openruyi.cn/public/"


@pytest.mark.parametrize(
    ("status", "headers", "attempts"),
    [
        (404, {}, 1),
        (403, {}, 1),
        (302, {"Location": "https://elsewhere.invalid/secret"}, 1),
        (503, {"rEtRy-AfTeR": "60"}, 1),
        (503, {}, 3),
        (408, {}, 3),
    ],
)
def test_obs_retry_policy_and_redirect_ban(
    status: int, headers: dict[str, str], attempts: int
) -> None:
    calls: list[str] = []
    sleeps: list[float] = []

    def reply(request: httpx2.Request) -> httpx2.Response:
        calls.append(str(request.url))
        assert request.headers["user-agent"] == "openRuyi-Lookout/0.1"
        assert request.headers["accept-encoding"] == "identity"
        return httpx2.Response(status, headers=headers)

    with (
        httpx2.Client(transport=httpx2.MockTransport(reply), follow_redirects=True) as http,
        pytest.raises(ObsTransportError) as err,
    ):
        ObsClient(_BASE, http, sleep_fn=sleeps.append).get_bytes("/source/openruyi")
    assert calls == [_BASE + "source/openruyi"] * attempts
    assert sleeps == [0.25, 0.5][: attempts - 1]
    assert err.value.status_code == status and "secret" not in str(err.value)


def test_obs_disallows_oversize_or_encoded_body_without_retry() -> None:
    def reply(request: httpx2.Request) -> httpx2.Response:
        coding = "gzip" if request.url.path.endswith("/gzip") else "Identity"
        return httpx2.Response(
            200, headers={"Content-Encoding": coding}, stream=httpx2.ByteStream(b"<dir/>")
        )

    with httpx2.Client(transport=httpx2.MockTransport(reply)) as http:
        client = ObsClient(_BASE, http, max_bytes=6, sleep_fn=lambda _: pytest.fail("retry"))
        assert client.get_bytes("/source") == b"<dir/>"
        with pytest.raises(ObsTransportError, match="encoding"):
            client.get_bytes("/gzip")
        with pytest.raises(ObsTransportError, match="size"):
            ObsClient(_BASE, http, max_bytes=5, sleep_fn=lambda _: pytest.fail("retry")).get_bytes(
                "/source"
            )
        for bad in ("https://user:secret@host", _BASE + "?token=secret", _BASE + "#", "ftp://host"):
            with pytest.raises(ValueError):
                ObsClient(bad, http)


def test_obs_timeout_and_transport_failures_do_not_expose_detail() -> None:
    ticks = iter([0.0, 0.5, 1.0, 2.0])
    sleeps: list[float] = []

    def reply(_request: httpx2.Request) -> httpx2.Response:
        if sleeps:
            raise httpx2.ReadTimeout("secret")
        return httpx2.Response(200, stream=httpx2.ByteStream(b"late"))

    with httpx2.Client(transport=httpx2.MockTransport(reply)) as http:
        client = ObsClient(
            _BASE,
            http,
            attempts=2,
            timeout_sec=1.0,
            sleep_fn=sleeps.append,
            clock_fn=lambda: next(ticks),
        )
        with pytest.raises(ObsTransportError) as err:
            client.get_bytes("/status")
        assert sleeps == [0.25] and "secret" not in str(err.value)
        assert err.value.__context__ is None


def test_obs_uses_only_the_endpoint_proxy_and_honors_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from lookout.domains.obs_build.collector import _client

    proxies = {"https": "http://test.invalid", "all": "socks5h://unrelated.invalid"}
    selected: list[str | None] = []

    def pool(timeout: float, *, proxy: str | None) -> httpx2.Client:
        selected.append(proxy)
        return httpx2.Client(trust_env=False)

    def bypass(host: str) -> bool:
        return host == "internal.invalid"

    monkeypatch.setattr(_client, "open_client", pool)
    monkeypatch.setattr(_client, "getproxies", lambda: proxies)
    monkeypatch.setattr(_client, "proxy_bypass", bypass)
    for url in (_BASE, "https://internal.invalid", "http://internal.invalid:8080"):
        with ObsClient.open(url):
            pass
    assert selected == ["http://test.invalid", None, None]


def test_obs_bad_proxy_is_not_bypassed_or_exposed(monkeypatch: pytest.MonkeyPatch) -> None:
    from lookout.domains.obs_build.collector import _client

    monkeypatch.setattr(_client, "getproxies", lambda: {"https": "bad://secret@proxy.invalid"})
    monkeypatch.setattr(_client, "proxy_bypass", {"internal.invalid"}.__contains__)
    with pytest.raises(ObsTransportError) as err, ObsClient.open(_BASE):
        pytest.fail("must not silently retry a direct connection")
    assert "secret" not in str(err.value)
    assert err.value.__context__ is err.value.__cause__ is None
