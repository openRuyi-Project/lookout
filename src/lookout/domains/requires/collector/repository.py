# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Refresh one sparse, verified publication index per concrete RPM repository."""

import sqlite3
import time
from contextlib import AbstractContextManager, nullcontext
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING

from lookout.config import BuildTarget, StreamConfig, canonical_digest
from lookout.domains.contract import json_adapter
from lookout.domains.requires.collector._rpmmd import (
    MAX_REPOMD_BYTES,
    parse_repomd,
    read_primary,
)
from lookout.domains.requires.models import decode_requires_fact
from lookout.domains.requires.repository import (
    RPMMD_FORMAT,
    RepositoryIndex,
    cached_index,
    indexable_unknown,
    lookup_key,
    repository_url,
)
from lookout.kernel.evidence import UpstreamEvidenceWrite, commit_upstream_evidence
from lookout.kernel.http import InvalidResponse, read_conditional, request_headers

if TYPE_CHECKING:
    import httpx2

TIMEOUT = 30.0
_TTL = 24 * 3600


@dataclass(frozen=True, slots=True)
class TargetReport:
    state: str
    requested_names: int
    names_seen: int | None = None
    digest: str | None = None
    published_at: int | None = None
    error: str | None = None


def _demand(conn: sqlite3.Connection, stream: StreamConfig, now: int) -> dict[str, set[str]]:
    # Index only the issues the dossier can show. A future demand outside this
    # projection is "not checked", never an inferred negative from a cache hit.
    names = {tid: set[str]() for tid in stream.targets}
    for name, raw in conn.execute(
        """SELECT p.name, f.fact_json FROM observation_facts f JOIN packages p USING(pkg_id)
           JOIN observation_checks c ON c.pkg_id=p.pkg_id AND c.domain=f.domain
           WHERE p.stream_id=? AND f.domain='requires' AND c.check_state='ok'
             AND c.fact_state IN ('unmet','conflict','unknown')
             AND c.next_due_at>? AND c.stale_at>?""",
        (stream.stream_id, now, now),
    ):
        fact = decode_requires_fact(raw, expected_name=name)
        for tid, summary in fact.targets.items():
            if tid in names and summary.architecture == stream.targets[tid].architecture:
                names[tid].update(g.capability_name for g in summary.unmet)
                names[tid].update(
                    g.capability_name for g in summary.unknown if indexable_unknown(g)
                )
    return names


def _needs_delivery(
    conn: sqlite3.Connection, stream: StreamConfig, target: BuildTarget, now: int
) -> bool:
    # A stream with no unresolved dependency can still have published artifacts.
    return conn.execute(
        """SELECT 1 FROM packages p JOIN observation_checks c USING(pkg_id)
           JOIN observation_facts f USING(pkg_id, domain), json_each(f.fact_json, '$.targets') t
           WHERE p.stream_id=? AND c.domain='rpm_spec' AND c.check_state IN ('ok','degraded')
             AND c.input_fingerprint=c.attempt_fingerprint AND c.stale_at>?
             AND t.key=? AND t.value ->> 'architecture'=? AND t.value ->> 'status'='ok'
             AND t.value ->> 'rpm_name' IS NOT NULL LIMIT 1""",
        (stream.stream_id, now, target.target_id, target.architecture),
    ).fetchone() is not None


def _get(client: httpx2.Client, url: str, limit: int) -> bytes:
    import httpx2

    deadline = time.monotonic() + TIMEOUT
    try:
        with client.stream("GET", url, headers=request_headers(), follow_redirects=False) as res:
            raw, _ = read_conditional(res, limit, deadline=deadline, sent_etag=None)
    except (httpx2.HTTPError, httpx2.InvalidURL, OSError) as exc:
        raise InvalidResponse("repository unavailable") from exc
    assert raw is not None
    return raw


def _cached(conn: sqlite3.Connection, key: str, token: str) -> RepositoryIndex | None:
    prior = conn.execute(
        """SELECT evidence_json FROM upstream_evidence WHERE domain='rpmmd'
           AND subject_key=? AND input_fingerprint=?""",
        (key, token),
    ).fetchone()
    try:
        return cached_index(prior[0]) if prior and prior[0] else None
    except ValueError:
        return None


def _refresh(
    conn: sqlite3.Connection,
    client: httpx2.Client,
    stream: StreamConfig,
    target: BuildTarget,
    base: str,
    names: set[str],
    now: int,
) -> tuple[TargetReport, UpstreamEvidenceWrite]:
    root = f"{base}/{target.target_id}/"
    url = root + "repodata/repomd.xml"
    key = lookup_key(stream, target)
    token = canonical_digest([RPMMD_FORMAT, url])
    cached = _cached(conn, key, token)
    stage = "invalid repomd"
    try:
        primary = parse_repomd(_get(client, url, MAX_REPOMD_BYTES))
        if primary.repository is not None and (
            primary.repository != target.repository or primary.project != stream.obs_project
        ):
            raise InvalidResponse("repository coordinate mismatch")
        # Include BOTH declared sizes and digests. A checksum conflict in a new
        # manifest must not slip past verification just because the URL is unchanged.
        proof = canonical_digest(asdict(primary))
        if cached and cached.primary_fingerprint == proof and names <= cached.providers.keys():
            index = cached
            write = UpstreamEvidenceWrite.revalidated(
                domain="rpmmd",
                subject_key=key,
                input_fingerprint=token,
                stale_after_sec=_TTL,
                next_due_at=now + _TTL // 2,
            )
        else:
            stage = "invalid primary"
            data = _get(client, root + primary.href, primary.size)
            index = read_primary(primary, data, target.architecture, names, url, proof)
            payload = json_adapter(RepositoryIndex).dump_json(index)
            if len(payload) > 8 * 1024 * 1024:
                raise InvalidResponse("provider index too large")
            write = UpstreamEvidenceWrite.fresh(
                domain="rpmmd",
                subject_key=key,
                input_fingerprint=token,
                stale_after_sec=_TTL,
                next_due_at=now + _TTL // 2,
                evidence_json=payload.decode(),
            )
    except ValueError as exc:
        error = str(exc) if isinstance(exc, InvalidResponse) else stage
        return TargetReport("error", len(names), error=error), UpstreamEvidenceWrite.failed(
            domain="rpmmd",
            subject_key=key,
            input_fingerprint=token,
            error=error,
            stale_after_sec=_TTL,
            next_due_at=now + 300,
        )
    seen = sum(bool(index.providers[name]) for name in names)
    return TargetReport(write.kind, len(names), seen, index.digest, index.published_at), write


def check_repositories(
    conn: sqlite3.Connection, client: httpx2.Client, stream: StreamConfig, base_url: str, now: int,
    *, publish: AbstractContextManager[sqlite3.Connection] | None = None,
) -> dict[str, TargetReport]:
    """Only the final small evidence batch holds a SQLite write transaction."""
    base = repository_url(base_url)
    reports: dict[str, TargetReport] = {}
    writes: list[UpstreamEvidenceWrite] = []
    for tid, names in _demand(conn, stream, now).items():
        if not names and not _needs_delivery(conn, stream, stream.targets[tid], now):
            reports[tid] = TargetReport("no_demand", 0)
            continue
        reports[tid], write = _refresh(conn, client, stream, stream.targets[tid], base, names, now)
        writes.append(write)
    if writes:
        # The proof covers a fixed set of names. New demand remains unchecked.
        with publish or nullcontext(conn) as writer:
            commit_upstream_evidence(writer, writes, now=now)
    return reports
