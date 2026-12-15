# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Bounded, redirect-free OBS HTTP transport using Python standard library urllib."""

import http.client
import math
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from io import BytesIO
from typing import Final, Protocol
from urllib.parse import urlsplit

from lookout.domains.obs_build.collector._xml import MAX_OBS_XML_BYTES

OBS_USER_AGENT: Final[str] = "openRuyi-Lookout/0.1"
_READ_CHUNK_BYTES: Final[int] = 65_536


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


class ObsTransport(Protocol):
    """Minimal read-only transport protocol for fetching relative OBS API paths."""

    def get_bytes(self, path: str) -> bytes:
        """Fetch raw response bytes for a relative OBS path starting with '/'."""
        ...


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP 3xx redirects so OBS endpoints never redirect to unintended hosts."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _validate_base_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    try:
        parsed = urlsplit(cleaned)
        _ = parsed.port
    except ValueError:
        raise ValueError("invalid obs_api_url") from None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("obs_api_url requires an http(s) URL with a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("obs_api_url must not embed credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("obs_api_url must not contain query or fragment components")
    return cleaned


def _validate_request_path(path: str) -> str:
    if not path.startswith("/") or any(ord(ch) <= 32 or ord(ch) == 127 for ch in path):
        raise ValueError("OBS request path must start with '/' and contain no whitespace")
    return path


class _ByteReader(Protocol):
    def read(self, n: int, /) -> bytes: ...


def _has_header_ci(headers: Iterable[str] | None, target: str) -> bool:
    if headers is None:
        return False
    folded = target.casefold()
    return any(key.casefold() == folded for key in headers)


def _should_not_retry_http(status_code: int, *, retry_after_present: bool) -> bool:
    if status_code < 500 and status_code != 408:
        return True
    return status_code == 503 and retry_after_present


def _read_bounded_stream(
    stream: _ByteReader,
    *,
    max_bytes: int,
    deadline: float,
    clock_fn: Callable[[], float],
) -> bytes:
    if clock_fn() >= deadline:
        raise ObsTransportError("OBS response exceeded elapsed-time budget")
    total = 0
    with BytesIO() as buf:
        while True:
            chunk = stream.read(_READ_CHUNK_BYTES)
            if clock_fn() >= deadline:
                raise ObsTransportError("OBS response exceeded elapsed-time budget")
            if not chunk:
                return buf.getvalue()
            total += len(chunk)
            if total > max_bytes:
                raise ObsTransportError("OBS response exceeded byte size limit")
            buf.write(chunk)


class UrllibObsClient:
    """Synchronous OBS HTTP client enforcing deadline, byte cap, and polite retry rules."""

    def __init__(
        self,
        obs_api_url: str,
        *,
        timeout_sec: float = 20.0,
        max_bytes: int = MAX_OBS_XML_BYTES,
        attempts: int = 3,
        opener: urllib.request.OpenerDirector | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        if not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise ValueError("timeout_sec must be finite and positive")
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if attempts < 1:
            raise ValueError("attempts must be at least 1")
        self._base_url = _validate_base_url(obs_api_url)
        self._timeout_sec = timeout_sec
        self._max_bytes = max_bytes
        self._attempts = attempts
        self._opener = (
            opener if opener is not None else urllib.request.build_opener(_NoRedirectHandler())
        )
        self._sleep = sleep_fn
        self._clock = clock_fn

    def _fetch_once(self, full_url: str) -> bytes:
        deadline = self._clock() + self._timeout_sec
        req = urllib.request.Request(
            full_url,
            method="GET",
            headers={
                "User-Agent": OBS_USER_AGENT,
                "Accept": "application/xml, text/xml;q=0.9",
                "Accept-Encoding": "identity",
            },
        )
        with self._opener.open(req, timeout=self._timeout_sec) as resp:
            status = getattr(resp, "status", 200)
            if not isinstance(status, int) or status < 200 or status >= 300:
                raise ObsTransportError(f"OBS HTTP {status}", status_code=int(status))
            return _read_bounded_stream(
                resp,
                max_bytes=self._max_bytes,
                deadline=deadline,
                clock_fn=self._clock,
            )

    def get_bytes(self, path: str) -> bytes:
        """Fetch raw bytes from OBS, retrying only transient errors without Retry-After."""
        clean_path = _validate_request_path(path)
        full_url = f"{self._base_url}{clean_path}"

        for attempt in range(self._attempts):
            try:
                return self._fetch_once(full_url)
            except urllib.error.HTTPError as err:
                code = int(err.code)
                has_ra = _has_header_ci(err.headers, "Retry-After")
                err.close()
                if _should_not_retry_http(code, retry_after_present=has_ra) or (
                    attempt == self._attempts - 1
                ):
                    raise ObsTransportError(
                        f"OBS HTTP {code}",
                        status_code=code,
                        retry_after_present=has_ra,
                    ) from None
            except ObsTransportError as err:
                if "byte size limit" in str(err) or attempt == self._attempts - 1:
                    raise
            except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as err:
                if attempt == self._attempts - 1:
                    raise ObsTransportError(f"OBS transport error: {type(err).__name__}") from None
            self._sleep(0.25 * (2**attempt))

        raise AssertionError("unreachable")
