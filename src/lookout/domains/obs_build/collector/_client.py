# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Bounded OBS transport and provider-specific retry policy."""

import math
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Protocol
from urllib.request import getproxies, proxy_bypass

from lookout.config._common import parse_http_base_url, split_url_safely
from lookout.domains.obs_build.collector._xml import MAX_OBS_XML_BYTES
from lookout.kernel.http import InvalidResponse, open_client, read_identity, request_headers

if TYPE_CHECKING:
    import httpx2


class ObsTransportError(RuntimeError):
    """Sanitized OBS transport error free of raw URLs, credentials, or response headers."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retry_after_present: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after_present = retry_after_present

    @property
    def retryable_status(self) -> bool:
        code = self.status_code
        if code is None or (code == 503 and self.retry_after_present):
            return False
        return code == 408 or 500 <= code < 600


class ObsTransport(Protocol):
    """Minimal read-only transport protocol for fetching relative OBS API paths."""

    def get_bytes(self, path: str) -> bytes:
        """Fetch raw response bytes for a relative OBS path starting with '/'."""
        ...


class ObsClient:
    """One connection pool serves the metadata, status and history of a stream."""

    @classmethod
    @contextmanager
    def open(
        cls, obs_api_url: str, *, timeout_sec: float = 20.0, attempts: int = 3
    ) -> Generator[ObsClient]:
        import httpx2

        # OBS follows the host's scheme proxy and bypass list, not unrelated ALL_PROXY.
        endpoint = split_url_safely(obs_api_url, "obs_api_url")
        proxy = getproxies().get(endpoint.scheme)
        if proxy and proxy_bypass(endpoint.netloc):
            proxy = None
        try:
            http = open_client(timeout_sec, proxy=proxy)
        except (ValueError, OSError, ImportError, httpx2.InvalidURL):
            http = None
        if http is None:
            raise ObsTransportError("invalid OBS transport configuration")
        with http:
            yield cls(obs_api_url, http, timeout_sec=timeout_sec, attempts=attempts)

    def __init__(
        self,
        obs_api_url: str,
        http: httpx2.Client,
        *,
        timeout_sec: float = 20.0,
        max_bytes: int = MAX_OBS_XML_BYTES,
        attempts: int = 3,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        if not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise ValueError("timeout_sec must be finite and positive")
        if max_bytes <= 0 or attempts < 1:
            raise ValueError("max_bytes and attempts must be positive")
        self._base_url = parse_http_base_url(obs_api_url, "obs_api_url").rstrip("/")
        self._timeout_sec = timeout_sec
        self._max_bytes = max_bytes
        self._attempts = attempts
        self._http = http
        self._sleep = sleep_fn
        self._clock = clock_fn

    def _fetch_once(self, url: str) -> bytes:
        deadline = self._clock() + self._timeout_sec
        with self._http.stream(
            "GET",
            url,
            headers=request_headers("application/xml, text/xml;q=0.9"),
            timeout=self._timeout_sec,
            follow_redirects=False,
        ) as response:
            if not response.is_success:
                raise ObsTransportError(
                    f"OBS HTTP {response.status_code}",
                    status_code=response.status_code,
                    retry_after_present="retry-after" in response.headers,
                )
            return read_identity(response, self._max_bytes, deadline=deadline, clock=self._clock)

    def get_bytes(self, path: str) -> bytes:
        """Retry transport failures, 408 and 5xx except 503 with Retry-After."""
        import httpx2

        if not path.startswith("/") or any(ord(ch) <= 32 or ord(ch) == 127 for ch in path):
            raise ValueError("OBS request path must start with '/' and contain no whitespace")
        for attempt in range(self._attempts):
            try:
                return self._fetch_once(self._base_url + path)
            except ObsTransportError as err:
                if not err.retryable_status:
                    raise
                failure = err
            except InvalidResponse as err:
                raise ObsTransportError(f"OBS {err}") from None
            except httpx2.InvalidURL:
                raise ObsTransportError("invalid OBS URL") from None
            except (httpx2.HTTPError, OSError) as err:
                failure = ObsTransportError(f"OBS transport error: {type(err).__name__}")
            if attempt + 1 == self._attempts:
                raise failure
            self._sleep(0.25 * (2**attempt))
        raise AssertionError("unreachable")
