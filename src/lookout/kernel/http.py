# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Synchronous HTTP primitives. Collectors own retries, cache and provider policy."""

import re
import time
from collections.abc import Callable
from typing import TYPE_CHECKING
from urllib.parse import SplitResult
from urllib.request import getproxies, proxy_bypass

if TYPE_CHECKING:
    import httpx2


class InvalidResponse(ValueError):
    """A non-retryable response failure with a diagnostic safe to persist."""


def open_client(timeout: float, *, proxy: str | None = None) -> httpx2.Client:
    """One sequential connection pool per collection pass."""
    import httpx2

    return httpx2.Client(
        timeout=timeout,
        trust_env=False,
        proxy=proxy,
        follow_redirects=False,
        limits=httpx2.Limits(max_connections=1, max_keepalive_connections=1),
    )


def open_host_client(timeout: float, endpoint: SplitResult) -> httpx2.Client:
    """Use only the endpoint scheme's proxy, respecting bypass rules, never ALL_PROXY."""
    import httpx2

    try:
        proxy = getproxies().get(endpoint.scheme)
        if proxy and proxy_bypass(endpoint.netloc):
            proxy = None
        return open_client(timeout, proxy=proxy)
    except (ValueError, OSError, ImportError, httpx2.InvalidURL):
        pass
    # The original exception may contain credentials. Do not retry direct.
    raise InvalidResponse("invalid endpoint transport configuration")


def valid_etag(value: str | None) -> str | None:
    # RFC 9110 permits an empty opaque tag. Only replay bounded ASCII validators.
    return value if value and re.fullmatch(r'(?:W/)?"[!#-~]{0,256}"', value) else None


def request_headers(accept: str = "*/*", *, etag: str | None = None) -> dict[str, str]:
    headers = {
        "User-Agent": "openRuyi-Lookout/0.1",
        "Accept": accept,
        "Accept-Encoding": "identity",
    }
    if tag := valid_etag(etag):
        headers["If-None-Match"] = tag
    return headers


def read_identity(
    response: httpx2.Response,
    max_bytes: int,
    *,
    deadline: float,
    clock: Callable[[], float] = time.monotonic,
) -> bytes:
    """Bound actual bytes and elapsed time, not Content-Length and socket inactivity."""

    def check_time() -> None:
        if clock() >= deadline:
            raise TimeoutError("response exceeded elapsed-time budget")

    check_time()
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise InvalidResponse("unexpected content encoding")
    data = bytearray()
    for chunk in response.iter_raw():
        check_time()
        if len(data) + len(chunk) > max_bytes:
            raise InvalidResponse("response exceeded maximum allowed size")
        data.extend(chunk)
    check_time()
    return bytes(data)


def read_conditional(
    response: httpx2.Response, max_bytes: int, *, deadline: float, sent_etag: str | None
) -> tuple[bytes | None, str | None]:
    """Only a conditional 304 may inherit the prior representation and its validator."""
    tag = valid_etag(response.headers.get("etag"))
    if response.status_code == 304 and sent_etag is not None:
        return None, tag or sent_etag
    if response.status_code != 200:
        raise InvalidResponse(f"HTTP {response.status_code}")
    return read_identity(response, max_bytes, deadline=deadline), tag
