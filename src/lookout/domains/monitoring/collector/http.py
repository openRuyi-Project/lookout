# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Bounded public requests, shared across streams by resource rather than decision."""

import json
import re
import sqlite3
import time
from collections import Counter
from functools import partial
from typing import Any, cast
from urllib.parse import unquote, urlsplit

import httpx2

from lookout.domains.upstream_requirements.models import pypi_subject_key
from lookout.kernel import UpstreamEvidenceWrite
from lookout.kernel.http import InvalidResponse, read_conditional, request_headers

from ..advisory import OSV_BATCH_URL
from ..github import LINK_SECONDS, POLL_SECONDS
from ..kev import KEV_URL, cached_catalog, parse_catalog
from ..models import BudgetReached, Fetch, FetchError, FetchNotFound, resource_key

_HOSTS = frozenset(
    {
        "api.github.com",
        "index.crates.io",
        "crates.io",
        "pypi.org",
        "api.osv.dev",
        "endoflife.date",
        "services.nvd.nist.gov",
        "proxy.golang.org",
        "raw.githubusercontent.com",
        "fastapi.metacpan.org",
    }
)
_SPACING = {"services.nvd.nist.gov": 6.5, "crates.io": 1.05, "api.github.com": 1.0}
DEFAULT_TIMEOUT = 12.0
_MAX_BYTES = 8 * 1024 * 1024


def _host(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise FetchError("Invalid endpoint") from None
    if parsed.scheme != "https" or parsed.netloc not in _HOSTS or parsed.fragment:
        raise FetchError("Endpoint outside provider policy")
    return parsed.netloc


# Successful documents are JSON strings. A short-lived Go proxy miss is
# stored as a status number, never as a fabricated go.mod response body.
type _Document = bytes | int


def _document(payload: str) -> _Document:
    value = json.loads(payload)
    if isinstance(value, str):
        return value.encode()
    if isinstance(value, int) and value in (404, 410):
        return value
    raise ValueError("Invalid cached document")


def _compact(host: str, raw: bytes) -> str:
    text = raw.decode("utf-8")
    if host != "index.crates.io":
        return text
    # An index may contain decades of dependencies; we need only release facts.
    lines: list[str] = []
    for line in text.splitlines():
        data = json.loads(line)
        if not isinstance(data, dict):
            raise ValueError
        row = cast(dict[str, Any], data)
        lines.append(
            json.dumps({k: row.get(k) for k in ("name", "vers", "yanked", "rust_version")})
        )
    return "\n".join(lines)


class EvidenceClient:
    def __init__(
        self, conn: sqlite3.Connection, client: httpx2.Client, now: int, budget: int, seconds: int
    ) -> None:
        self.conn = conn
        self.client = client
        self.now = now
        self.remaining = budget
        self.stop = time.monotonic() + seconds
        self.sent: Counter[str] = Counter()
        self.hits = 0
        self._resume: dict[str, float] = {}
        self._cooldown: set[str] = set()
        self.writes: dict[str, UpstreamEvidenceWrite] = {}
        self.deadline = now + 21600
        self._deadlines: dict[tuple[str, str], int] = {}
        self._size = 0
        self._memory: dict[str, tuple[_Document, int]] = {}

    def _from_pypi(self, url: str, ttl: int) -> tuple[bytes, int] | None:
        match = re.fullmatch(r"https://pypi.org/pypi/([^/]+)/([^/]+)/json", url)
        if not match:
            return None
        key = pypi_subject_key(match[1], unquote(match[2]))
        row = self.conn.execute(
            """
            SELECT json_extract(evidence_json,'$.registry_json'), checked_at, stale_at
            FROM upstream_evidence WHERE domain='upstream_requirements' AND subject_key=?
                AND check_state='ok' AND checked_at > ? AND stale_at > ?
        """,
            (key, self.now - ttl, self.now),
        ).fetchone()
        if row and isinstance(row[0], str):
            return row[0].encode(), min(row[1] + ttl, row[2])
        return None

    def _request(
        self, url: str, host: str, body: dict[str, Any] | None, tag: str | None
    ) -> tuple[_Document | None, str | None]:
        if host in self._cooldown:
            raise BudgetReached("Provider cooling down")
        delay = max(0.0, self._resume.get(host, 0.0) - time.monotonic())
        if self.remaining <= 0 or time.monotonic() + delay >= self.stop:
            raise BudgetReached("request or time budget exhausted")
        if delay:
            time.sleep(delay)
        remaining = self.stop - time.monotonic()
        if remaining <= 0:
            raise BudgetReached("request or time budget exhausted")
        timeout = min(DEFAULT_TIMEOUT, remaining)
        read = min(30.0, remaining) if body is not None and url == OSV_BATCH_URL else timeout
        self.remaining -= 1
        self.sent[host] += 1
        self._resume[host] = time.monotonic() + _SPACING.get(host, 0.1)
        headers = request_headers(etag=tag if body is None else None)
        with self.client.stream(
            "POST" if body is not None else "GET",
            url,
            json=body,
            timeout=httpx2.Timeout(timeout, read=read),
            headers=headers,
            follow_redirects=False,
        ) as response:
            return self._response(response, host, url, headers.get("If-None-Match"))

    def _response(
        self, response: httpx2.Response, host: str, url: str, sent_etag: str | None
    ) -> tuple[_Document | None, str | None]:
        code = response.status_code
        if code in (403, 429) or code >= 500:
            self._cooldown.add(host)
        if code in (404, 410) and host == "proxy.golang.org" and url.endswith(".mod"):
            return code, None
        try:
            return read_conditional(
                response, _MAX_BYTES, deadline=self.stop, sent_etag=sent_etag
            )
        except TimeoutError:
            raise BudgetReached("request or time budget exhausted") from None
        except InvalidResponse as exc:
            raise FetchError(str(exc)) from None

    def _cached(self, key: str, fp: str, url: str, host: str) -> sqlite3.Row | None:
        cached = self.conn.execute(
            """
            SELECT evidence_json, checked_at, etag, next_due_at, check_state, last_error
            FROM upstream_evidence
            WHERE domain='monitor_http' AND subject_key=? AND input_fingerprint=?
        """,
            (key, fp),
        ).fetchone()
        if cached and cached[3] > self.now and cached[4] != "ok":
            if cached[5] == "Provider unavailable":
                raise BudgetReached("Provider cooling down: " + host)
            raise FetchError("Retry pending")
        if url == KEV_URL and cached and cached[0] and cached_catalog(cached[0]) is None:
            return None
        return cached

    def _lookup(
        self, key: str, fp: str, url: str, host: str, body: dict[str, Any] | None, ttl: int
    ) -> tuple[_Document, int]:
        cached = self._cached(key, fp, url, host)
        if cached and cached[3] > self.now and cached[1] + ttl > self.now:
            return _document(cached[0]), min(cached[3], cached[1] + ttl)
        if host == "pypi.org" and (profile := self._from_pypi(url, ttl)):
            return profile
        tag = cached[2] if cached and cached[0] else None
        raw, tag = self._request(url, host, body, tag)
        until = self.now + ttl
        if raw is None and cached:
            self.writes[key] = UpstreamEvidenceWrite.revalidated(
                domain="monitor_http",
                subject_key=key,
                input_fingerprint=fp,
                etag=tag,
                stale_after_sec=ttl,
                next_due_at=until,
            )
            return _document(cached[0]), until
        if not raw:
            raise FetchError("Empty response")
        if isinstance(raw, int):
            ttl = min(ttl, 3600)
            until = self.now + ttl
            text = raw
        else:
            if url == KEV_URL:
                parse_catalog(raw)
            text = _compact(host, raw)
        self.writes[key] = UpstreamEvidenceWrite.fresh(
            domain="monitor_http",
            subject_key=key,
            input_fingerprint=fp,
            etag=tag,
            evidence_json=json.dumps(text, ensure_ascii=False),
            stale_after_sec=ttl,
            next_due_at=until,
        )
        return (text if isinstance(text, int) else text.encode()), until

    def _failure(self, host: str, exc: Exception) -> str:
        # A short operator budget must not impose a ten-minute provider cooldown.
        if isinstance(exc, httpx2.TimeoutException) and time.monotonic() >= self.stop:
            raise BudgetReached("request or time budget exhausted") from None
        if (
            isinstance(exc, (httpx2.HTTPError, httpx2.InvalidURL, OSError))
            or host in self._cooldown
        ):
            self._cooldown.add(host)
            return "Provider unavailable"
        return str(exc) if isinstance(exc, FetchError) else "Invalid response"

    def for_signals(self, *signals: tuple[str, str]) -> Fetch:
        return partial(self, consumers=signals)

    def expires(self, name: str, domain: str) -> int:
        # A repository scan is one shared inventory, unlike independent registry reads.
        if domain == "github":
            return self.deadline
        return self._deadlines.get((name, domain), self.now + 21600)

    def _record_expiry(self, consumers: tuple[tuple[str, str], ...], deadline: int) -> None:
        if not consumers:
            self.deadline = min(self.deadline, deadline)
            return
        for signal in consumers:
            self._deadlines[signal] = min(self._deadlines.get(signal, deadline), deadline)

    def __call__(
        self,
        url: str,
        *,
        body: dict[str, Any] | None = None,
        ttl: int = 21600,
        revision: str | None = None,
        consumers: tuple[tuple[str, str], ...] = (),
    ) -> bytes:
        host = _host(url)
        key = resource_key(host, url, body)
        fp = f"{key}@{revision}" if revision else key
        before = self.remaining
        if fp in self._memory:
            data, deadline = self._memory[fp]
        elif key in self.writes and self.writes[key].error:
            if host in self._cooldown:
                raise BudgetReached("Provider cooling down: " + host)
            raise FetchError("Retry pending")
        else:
            try:
                data, deadline = self._lookup(key, fp, url, host, body, ttl)
            except (
                httpx2.HTTPError,
                httpx2.InvalidURL,
                OSError,
                ValueError,
                RecursionError,
                FetchError,
            ) as exc:
                if self.remaining != before:
                    msg = self._failure(host, exc)
                    self.writes[key] = UpstreamEvidenceWrite.failed(
                        domain="monitor_http",
                        subject_key=key,
                        input_fingerprint=fp,
                        error=msg,
                        stale_after_sec=ttl,
                        next_due_at=self.now + 600,
                    )
                if host in self._cooldown or url.endswith(("/identifiers/purl", "/querybatch")):
                    raise BudgetReached("Provider unavailable: " + host) from None
                raise FetchError("Provider unavailable") from None
            if self.remaining != before and isinstance(data, bytes):
                self._size += len(data)
                if self._size > 128 * 1024 * 1024:
                    raise BudgetReached("response budget exhausted; select fewer packages")
            if key in self.writes or host == "endoflife.date":
                self._memory[fp] = (data, deadline)
        return self._consume(host, ttl, consumers, data, deadline, before)

    def _consume(
        self, host: str, ttl: int, consumers: tuple[tuple[str, str], ...],
        data: _Document, deadline: int, before: int,
    ) -> bytes:
        if self.remaining == before:
            self.hits += 1
        if host == "api.github.com" and ttl == POLL_SECONDS:
            # Page polls and confirmed links have different clocks. Anchor
            # both to the successful fetch, never the time of a cache replay.
            deadline += LINK_SECONDS - POLL_SECONDS
        self._record_expiry(consumers, deadline)
        if isinstance(data, int):
            raise FetchNotFound(f"HTTP {data}")
        return data
