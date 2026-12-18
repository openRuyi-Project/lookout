# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Bounded public requests, shared across streams by resource rather than decision."""

import hashlib
import json
import re
import sqlite3
import time
from collections import Counter
from typing import Any, cast
from urllib.parse import unquote, urlsplit

import httpx2

from lookout.domains.upstream_requirements.models import pypi_subject_key
from lookout.kernel import UpstreamEvidenceWrite

from ..models import BudgetReached, FetchError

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
_MAX_BYTES = 8 * 1024 * 1024


def _host(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise FetchError("Invalid endpoint") from None
    if parsed.scheme != "https" or parsed.netloc not in _HOSTS or parsed.fragment:
        raise FetchError("Endpoint outside provider policy")
    return parsed.netloc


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


def _read(response: httpx2.Response, stop: float) -> bytes:
    if response.headers.get("content-encoding", "identity") != "identity":
        raise FetchError("Unexpected encoding")
    data = bytearray()
    for chunk in response.iter_raw():
        if time.monotonic() >= stop:
            raise BudgetReached("request or time budget exhausted")
        if len(data) + len(chunk) > _MAX_BYTES:
            raise FetchError("Response over limit")
        data.extend(chunk)
    return bytes(data)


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
        self.deadlines: dict[str, int] = {}
        self._size = 0
        self._memory: dict[str, tuple[bytes, int]] = {}

    def _from_pypi(self, url: str, ttl: int) -> tuple[bytes, int] | None:
        match = re.fullmatch(r"https://pypi.org/pypi/([^/]+)/([^/]+)/json", url)
        if not match:
            return None
        key = pypi_subject_key(match[1], unquote(match[2]))
        row = self.conn.execute(
            """
            SELECT json_extract(evidence_json,'$.registry_json'), checked_at
            FROM upstream_evidence WHERE domain='upstream_requirements' AND subject_key=?
                AND check_state='ok' AND checked_at > ? AND stale_at > ?
        """,
            (key, self.now - ttl, self.now),
        ).fetchone()
        if row and isinstance(row[0], str):
            return row[0].encode(), row[1] + ttl
        return None

    def _request(
        self, url: str, host: str, body: dict[str, Any] | None, tag: str | None
    ) -> tuple[bytes | None, str | None]:
        if host in self._cooldown:
            raise BudgetReached("Provider cooling down")
        delay = max(0.0, self._resume.get(host, 0.0) - time.monotonic())
        if self.remaining <= 0 or time.monotonic() + delay >= self.stop:
            raise BudgetReached("request or time budget exhausted")
        if delay:
            time.sleep(delay)
        self.remaining -= 1
        self.sent[host] += 1
        self._resume[host] = time.monotonic() + _SPACING.get(host, 0.1)
        headers = {"Accept-Encoding": "identity", "User-Agent": "openRuyi-Lookout/0.1"}
        if tag and body is None:
            headers["If-None-Match"] = tag
        with self.client.stream(
            "POST" if body is not None else "GET",
            url,
            json=body,
            timeout=max(0.01, min(12.0, self.stop - time.monotonic())),
            headers=headers,
            follow_redirects=False,
        ) as response:
            code = response.status_code
            if code == 304 and "If-None-Match" in headers:
                return None, tag
            if code in (403, 429) or code >= 500:
                self._cooldown.add(host)
            if code != 200:
                raise FetchError(f"HTTP {code}")
            etag = response.headers.get("etag", "")
            return _read(response, self.stop), etag if re.fullmatch(
                r'(?:W/)?"[!#-~]{1,256}"', etag
            ) else None

    def _lookup(
        self, key: str, fp: str, url: str, host: str, body: dict[str, Any] | None, ttl: int
    ) -> tuple[bytes, int]:
        cached = self.conn.execute(
            """
            SELECT evidence_json, checked_at, etag, next_due_at, check_state, last_error
            FROM upstream_evidence
            WHERE domain='monitor_http' AND subject_key=? AND input_fingerprint=?
        """,
            (key, fp),
        ).fetchone()
        if cached and cached[3] > self.now:
            if cached[4] != "ok":
                if cached[5] == "Provider unavailable":
                    raise BudgetReached("Provider cooling down: " + host)
                raise FetchError("Retry pending")
            if cached[1] + ttl > self.now:
                return json.loads(cached[0]).encode(), min(cached[3], cached[1] + ttl)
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
            return json.loads(cached[0]).encode(), until
        if not raw:
            raise FetchError("Empty response")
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
        return text.encode(), until

    def _failure(self, host: str, exc: Exception) -> str:
        if isinstance(exc, httpx2.HTTPError) or host in self._cooldown:
            self._cooldown.add(host)
            return "Provider unavailable"
        return str(exc) if isinstance(exc, FetchError) else "Invalid response"

    def __call__(
        self,
        url: str,
        *,
        body: dict[str, Any] | None = None,
        ttl: int = 21600,
        revision: str | None = None,
    ) -> bytes:
        host = _host(url)
        key = (
            host
            + ":"
            + hashlib.sha256(json.dumps([url, body], sort_keys=True).encode()).hexdigest()
        )
        fp = f"{key}@{revision}" if revision else key
        before = self.remaining
        if fp in self._memory:
            data, deadline = self._memory[fp]
        elif key in self.writes and self.writes[key].error:
            raise FetchError("Retry pending")
        else:
            try:
                data, deadline = self._lookup(key, fp, url, host, body, ttl)
            except (httpx2.HTTPError, ValueError, RecursionError, FetchError) as exc:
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
            if self.remaining != before:
                self._size += len(data)
            if self._size > 128 * 1024 * 1024:
                raise BudgetReached("response budget exhausted; select fewer packages")
            if key in self.writes or host == "endoflife.date":
                self._memory[fp] = (data, deadline)
        if self.remaining == before:
            self.hits += 1
        self.deadline = min(self.deadline, deadline)
        return data
