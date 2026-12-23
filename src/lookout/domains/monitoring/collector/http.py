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
from typing import Any, NamedTuple, cast
from urllib.parse import unquote, urlsplit

import httpx2

from lookout.config import SecretToken
from lookout.domains.upstream_requirements.models import pypi_subject_key
from lookout.kernel import UpstreamEvidenceWrite
from lookout.kernel.http import InvalidResponse, read_conditional, request_headers

from ..advisory import OSV_BATCH_URL
from ..ecosystems import reusable_go_mod
from ..github import LINK_SECONDS, POLL_SECONDS
from ..kev import KEV_URL, cached_catalog, parse_catalog
from ..models import BudgetReached, Fetch, FetchError, FetchNotFound, ProbeDeferred, resource_key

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
_RETRY_SECONDS = 600
_DEFAULT_TTL = 21600
_TRANSPORT = (httpx2.TimeoutException, httpx2.NetworkError, httpx2.RemoteProtocolError, OSError)
_HOST_FAILURE = "Provider unavailable"
_KEY_FAILURE = "Transport failure"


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


class _Cached(NamedTuple):
    payload: str
    deadline: int
    etag: str | None = None


def _profile_key(url: str) -> str | None:
    match = re.fullmatch(r"https://pypi.org/pypi/([^/]+)/([^/]+)/json", url)
    return pypi_subject_key(match[1], unquote(match[2])) if match else None


def _document(payload: str) -> _Document:
    value = json.loads(payload)
    if isinstance(value, str):
        return value.encode()
    if isinstance(value, int) and value in (404, 410):
        return value
    raise ValueError("Invalid cached document")


def _response_ttl(host: str, url: str, data: _Document, ttl: int) -> int:
    # A 304 validates bytes, not the identity of a previously cached module.
    if isinstance(data, int) or (
        host == "proxy.golang.org" and url.endswith(".mod") and not reusable_go_mod(url, data)
    ):
        return min(ttl, 3600)
    return ttl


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
        self, conn: sqlite3.Connection, client: httpx2.Client, now: int, budget: int, seconds: int,
        *, github_token: SecretToken | None = None,
    ) -> None:
        if github_token and not re.fullmatch(r"[!-~]+", github_token.reveal()):
            raise ValueError("Invalid GitHub credential")
        self._github_token = github_token
        self.github_pages_at: int | None = None
        self.conn = conn
        self.client = client
        self.now = now
        self.remaining = budget
        self.stop = time.monotonic() + seconds
        self.sent: Counter[str] = Counter()
        self.renewed: Counter[str] = Counter()
        self.hits = 0
        self._resume: dict[str, float] = {}
        self._failures: dict[str, set[str]] = {}
        self._early: set[str] = set()
        # A prior pass may have failed on a different key at the same host.
        # Bound this lookup by the retry window, not the whole HTTP history.
        self._cooldown: set[str] = {
            key.partition(":")[0]
            for key, in conn.execute(
                """
                SELECT subject_key FROM upstream_evidence WHERE domain='monitor_http'
                    AND next_due_at > ? AND next_due_at <= ? AND last_error=?
                """,
                (now, now + _RETRY_SECONDS, _HOST_FAILURE),
            )
        }
        self.writes: dict[str, UpstreamEvidenceWrite] = {}
        self.deadline = now + _DEFAULT_TTL
        self._deadlines: dict[tuple[str, str], int] = {}
        self._size = 0
        self._memory: dict[str, tuple[_Document, int]] = {}

    def slot_ready(self, url: str) -> bool:
        """Scheduling hint only; _take_slot still enforces cooldown and budgets."""
        return self._resume.get(_host(url), 0.0) <= time.monotonic()

    def refresh_order(
        self, urls: set[str], *, early: bool = True,
    ) -> dict[str, tuple[bool, int]]:
        """Cold first; use spare capacity for a stable early slot, never a longer lease."""
        # Failed keys have no package observation. Schedule by HTTP resource,
        # shared by all maintenance lines, and only load the requested slice.
        keys = {resource_key(_host(url), url): url for url in urls}
        profiles = {k: key for key, url in keys.items() if (k := _profile_key(url))}
        rows = self.conn.execute(
            """
            SELECT subject_key, last_attempt_at, check_state, stale_at, stale_after_sec
            FROM upstream_evidence
            WHERE domain='monitor_http' AND subject_key IN (SELECT value FROM json_each(?))
            UNION ALL
            SELECT subject_key, checked_at, check_state, min(stale_at, checked_at + ?), ?
            FROM upstream_evidence
            WHERE domain='upstream_requirements' AND subject_key IN (SELECT value FROM json_each(?))
                AND check_state='ok' AND stale_at > ? AND checked_at > ?
                AND json_type(evidence_json, '$.registry_json')='text'
            """,
            (
                json.dumps(list(keys)), _DEFAULT_TTL, _DEFAULT_TTL,
                json.dumps(list(profiles)), self.now, self.now - _DEFAULT_TTL,
            ),
        )
        # A PyPI release can be newer than its direct HTTP entry. Rank both
        # by the same clock as the read path, without retaining response bodies.
        latest: dict[str, tuple[int, int, int]] = {}
        for source, attempted, state, deadline, ttl in rows:
            key = profiles.get(source) or source
            if key not in latest or attempted > latest[key][0]:
                latest[key] = (attempted, deadline if state == "ok" else 0, ttl)
        order: dict[str, tuple[bool, int]] = {}
        for key, (attempted, deadline, ttl) in latest.items():
            left = deadline - self.now
            # NVD polls every ten minutes. Leave at least one missed tick
            # before hard expiry; an early attempt never extends the lease.
            slot = int(key[-8:], 16)
            lead = (1 + slot % 12) * 300
            if key.startswith("services.nvd.nist.gov:"):
                lead = (2 + slot % 5) * 600
            if early and ttl == _DEFAULT_TTL and 0 < left <= lead:
                self._early.add(key)
            order[keys[key]] = (left > 0, attempted)
        return order

    def _from_pypi(self, url: str, ttl: int, after: int) -> _Cached | None:
        # Never send a validator for borrowed metadata: a 304 can renew only
        # a matching body in monitor_http, not the independently owned release.
        row = self.conn.execute(
            """
            SELECT json_quote(json_extract(evidence_json, '$.registry_json')), checked_at, stale_at
            FROM upstream_evidence
            WHERE domain='upstream_requirements' AND subject_key=? AND check_state='ok'
                AND checked_at > ? AND stale_at > ?
                AND json_type(evidence_json, '$.registry_json')='text'
            """,
            (_profile_key(url), max(self.now - ttl, after), self.now),
        ).fetchone()
        return _Cached(row[0], min(row[1] + ttl, row[2])) if row else None

    def _request(
        self, url: str, host: str, body: dict[str, Any] | None, tag: str | None
    ) -> tuple[_Document | None, str | None]:
        try:
            return self._attempt(url, host, body, tag, DEFAULT_TIMEOUT)
        except _TRANSPORT:
            # Never replay a POST. The second GET consumes a normal slot and spacing.
            if body is not None or not self.remaining or time.monotonic() >= self.stop:
                raise
        return self._attempt(url, host, None, tag, 3.0)

    def _take_slot(self, host: str) -> float:
        now = time.monotonic()
        if self.remaining <= 0 or now >= self.stop:
            raise BudgetReached("request or time budget exhausted")
        if host in self._cooldown:
            raise ProbeDeferred("Provider cooling down: " + host)
        # An unavailable NVD slot is not a spent OSV budget.
        ready = self._resume.get(host, now)
        if ready >= self.stop:
            raise ProbeDeferred("Next request outside this window: " + host)
        if ready > now:
            time.sleep(ready - now)
        start = time.monotonic()
        if start >= self.stop:
            raise BudgetReached("request or time budget exhausted")
        self.remaining -= 1
        self.sent[host] += 1
        self._resume[host] = start + _SPACING.get(host, 0.1)
        return self.stop - start

    def _attempt(
        self, url: str, host: str, body: dict[str, Any] | None, tag: str | None, cap: float
    ) -> tuple[_Document | None, str | None]:
        remaining = self._take_slot(host)
        timeout = min(cap, remaining)
        read = min(30.0, remaining) if body is not None and url == OSV_BATCH_URL else timeout
        headers = request_headers(etag=tag if body is None else None)
        # Never attach a credential to the multi-provider client or to redirects.
        if self._github_token and body is None and host == "api.github.com" and re.fullmatch(
            r"/repos/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+/(?:issues|pulls/[0-9]+/files)",
            urlsplit(url).path,
        ):
            headers["Authorization"] = "Bearer " + self._github_token.reveal()
        with self.client.stream(
            "POST" if body is not None else "GET",
            url,
            json=body,
            timeout=httpx2.Timeout(timeout, read=read),
            headers=headers,
            follow_redirects=False,
        ) as response:
            try:
                result = self._response(response, host, url, headers.get("If-None-Match"))
            except FetchError:
                self._failures.pop(host, None)
                raise
        self._failures.pop(host, None)
        return result

    def _response(
        self, response: httpx2.Response, host: str, url: str, sent_etag: str | None
    ) -> tuple[_Document | None, str | None]:
        code = response.status_code
        if code in (403, 429) or 500 <= code < 600:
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

    def _check_deferred(self, host: str, reason: str | None) -> None:
        if host in self._cooldown or reason == _HOST_FAILURE:
            raise ProbeDeferred("Provider cooling down: " + host) from None
        if reason == _KEY_FAILURE:
            raise ProbeDeferred("Transport failure: " + host) from None

    def _cached(
        self, key: str, fp: str, url: str, host: str, ttl: int,
    ) -> _Cached | None:
        cached = self.conn.execute(
            """
            SELECT evidence_json, checked_at, etag, next_due_at, check_state,
                   last_error, last_attempt_at
            FROM upstream_evidence
            WHERE domain='monitor_http' AND subject_key=? AND input_fingerprint=?
            """,
            (key, fp),
        ).fetchone()
        if host == "pypi.org":
            profile = self._from_pypi(url, ttl, cached["last_attempt_at"] if cached else 0)
            if profile:
                return profile
        if not cached:
            return None
        if cached["next_due_at"] > self.now and cached["check_state"] != "ok":
            self._check_deferred(host, cached["last_error"])
            raise FetchError("Retry pending")
        payload = cached["evidence_json"]
        if not payload or (url == KEV_URL and cached_catalog(payload) is None):
            return None
        until = min(cached["next_due_at"], cached["checked_at"] + ttl)
        return _Cached(payload, until, cached["etag"])

    def _lookup(
        self, key: str, fp: str, url: str, host: str, body: dict[str, Any] | None, ttl: int
    ) -> tuple[_Document, int]:
        cached = self._cached(key, fp, url, host, ttl)
        if cached and cached.deadline > self.now and not self._refresh_early(key, host):
            return _document(cached.payload), cached.deadline
        tag = cached.etag if cached else None
        raw, tag = self._request(url, host, body, tag)
        data = _document(cached.payload) if raw is None and cached else raw
        if not data:
            raise FetchError("Empty response")
        ttl = _response_ttl(host, url, data, ttl)
        until = self.now + ttl
        if raw is None:
            self.writes[key] = UpstreamEvidenceWrite.revalidated(
                domain="monitor_http",
                subject_key=key,
                input_fingerprint=fp,
                etag=tag,
                stale_after_sec=ttl,
                next_due_at=until,
            )
            return data, until
        if url == KEV_URL and isinstance(data, bytes):
            parse_catalog(data)
        text = data if isinstance(data, int) else _compact(host, data)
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

    def _refresh_early(self, key: str, host: str) -> bool:
        return (
            key in self._early and self.remaining > 0 and host not in self._cooldown
            and max(time.monotonic(), self._resume.get(host, 0.0)) < self.stop
        )

    def _failure(self, host: str, key: str, exc: Exception) -> str:
        if host in self._cooldown:
            return _HOST_FAILURE
        if not isinstance(exc, _TRANSPORT):
            return str(exc) if isinstance(exc, FetchError) else "Invalid response"
        if time.monotonic() >= self.stop:
            raise BudgetReached("request or time budget exhausted") from None
        # A retry and several package lines can all refer to the same HTTP resource.
        failed = self._failures.setdefault(host, set())
        failed.add(key)
        if len(failed) < 3:
            return _KEY_FAILURE
        self._cooldown.add(host)
        return _HOST_FAILURE

    def for_signals(self, *signals: tuple[str, str]) -> Fetch:
        return partial(self, consumers=signals)

    def expires(self, name: str, domain: str) -> int:
        # A repository scan is one shared inventory, unlike independent registry reads.
        if domain == "github":
            return self.deadline
        return self._deadlines.get((name, domain), self.now + _DEFAULT_TTL)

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
        ttl: int = _DEFAULT_TTL,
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
            self._check_deferred(host, self.writes[key].error)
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
                    msg = self._failure(host, key, exc)
                    self.writes[key] = UpstreamEvidenceWrite.failed(
                        domain="monitor_http",
                        subject_key=key,
                        input_fingerprint=fp,
                        error=msg,
                        stale_after_sec=ttl,
                        next_due_at=self.now + _RETRY_SECONDS,
                    )
                    self._check_deferred(host, msg)
                if url.endswith(("/identifiers/purl", "/querybatch")):
                    raise ProbeDeferred("Provider unavailable: " + host) from None
                raise FetchError("Provider unavailable") from None
            if self.remaining != before and isinstance(data, bytes):
                self._size += len(data)
                if self._size > 128 * 1024 * 1024:
                    raise BudgetReached("response budget exhausted; select fewer packages")
                self.renewed[host] += 1
            if key in self.writes or host == "endoflife.date":
                self._memory[fp] = (data, deadline)
        return self._consume(url, host, ttl, consumers, data, deadline, before)

    def _consume(
        self, url: str, host: str, ttl: int, consumers: tuple[tuple[str, str], ...],
        data: _Document, deadline: int, before: int,
    ) -> bytes:
        if self.remaining == before:
            self.hits += 1
        if host == "api.github.com" and ttl == POLL_SECONDS:
            if urlsplit(url).path.endswith("/issues"):
                self.github_pages_at = min(self.github_pages_at or self.now, deadline - ttl)
            # Page polls and confirmed links have different clocks. Anchor
            # both to the successful fetch, never the time of a cache replay.
            deadline += LINK_SECONDS - POLL_SECONDS
        self._record_expiry(consumers, deadline)
        if isinstance(data, int):
            raise FetchNotFound(f"HTTP {data}")
        return data
