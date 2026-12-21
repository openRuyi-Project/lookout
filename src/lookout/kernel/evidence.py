# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Evidence retention, HTTP 304 revalidation, and stale in-flight observation guards."""

import sqlite3
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from itertools import batched
from types import EllipsisType
from typing import Final, Literal

from lookout.kernel.db import (
    SQL_CHUNK_SIZE,
    StorageError,
    clean_optional_text,
    now_sec,
    require_token,
    validate_json_text,
    write_tx,
)

type UpstreamWriteKind = Literal["fresh", "revalidated", "failed"]
type ObservationWriteKind = Literal["fresh", "revalidated", "failed", "inactive"]
type InactiveCheckState = Literal["untracked", "not_applicable"]
type PackageKey = tuple[str, str]
type KnownPackageMap = dict[PackageKey, tuple[int, str | None]]

FTS_BEARING_DOMAINS: Final[frozenset[str]] = frozenset({"rpm_spec", "upstream_version", "security"})

_UPSERT_UPSTREAM_SQL: Final[str] = """
INSERT INTO upstream_evidence (
    domain, subject_key, check_state, input_fingerprint, observed_at, checked_at,
    stale_after_sec, stale_at, last_attempt_at, failure_count, next_due_at,
    etag, last_error, evidence_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(domain, subject_key) DO UPDATE SET
    check_state = excluded.check_state, input_fingerprint = excluded.input_fingerprint,
    observed_at = excluded.observed_at, checked_at = excluded.checked_at,
    stale_after_sec = excluded.stale_after_sec, stale_at = excluded.stale_at,
    last_attempt_at = excluded.last_attempt_at,
    failure_count = CASE
        WHEN excluded.check_state = 'error'
         AND upstream_evidence.input_fingerprint = excluded.input_fingerprint
        THEN upstream_evidence.failure_count + 1
        ELSE excluded.failure_count
    END,
    next_due_at = excluded.next_due_at, etag = excluded.etag,
    last_error = excluded.last_error, evidence_json = excluded.evidence_json
"""

_UPSERT_OBSERVATION_SQL: Final[str] = """
INSERT INTO observation_checks (
    pkg_id, domain, fact_state, check_state, input_fingerprint, attempt_fingerprint,
    observed_at, checked_at, stale_after_sec, stale_at, last_attempt_at,
    failure_count, next_due_at, last_error
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(pkg_id, domain) DO UPDATE SET
    fact_state = excluded.fact_state, check_state = excluded.check_state,
    input_fingerprint = excluded.input_fingerprint,
    attempt_fingerprint = excluded.attempt_fingerprint,
    observed_at = excluded.observed_at, checked_at = excluded.checked_at,
    stale_after_sec = excluded.stale_after_sec, stale_at = excluded.stale_at,
    last_attempt_at = excluded.last_attempt_at,
    failure_count = CASE
        WHEN excluded.check_state = 'error'
         AND observation_checks.attempt_fingerprint = excluded.attempt_fingerprint
        THEN observation_checks.failure_count + 1
        ELSE excluded.failure_count
    END,
    next_due_at = excluded.next_due_at, last_error = excluded.last_error
"""


@dataclass(frozen=True, slots=True)
class UpstreamEvidenceWrite:
    """Stream-independent upstream probe result with last-known-good retention semantics."""

    domain: str
    subject_key: str
    input_fingerprint: str
    stale_after_sec: int
    next_due_at: int
    kind: UpstreamWriteKind
    evidence_json: str | None = None
    etag: str | None | EllipsisType = ...
    error: str | None = None
    retain_prior_evidence: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "domain", require_token(self.domain, "domain"))
        object.__setattr__(self, "subject_key", require_token(self.subject_key, "subject_key"))
        object.__setattr__(
            self, "input_fingerprint", require_token(self.input_fingerprint, "input_fingerprint")
        )
        if self.stale_after_sec <= 0:
            raise StorageError("upstream_evidence.stale_after_sec must be positive")
        if self.etag is not ...:
            object.__setattr__(self, "etag", clean_optional_text(self.etag, "etag"))
        shape = (self.evidence_json is not None, self.error is not None)
        expected = {"fresh": (True, False), "revalidated": (False, False), "failed": (False, True)}
        if self.kind not in expected or shape != expected[self.kind]:
            raise StorageError(f"invalid payload/error combination for {self.kind!r} upstream")
        if not self.retain_prior_evidence and self.kind != "failed":
            raise StorageError("retain_prior_evidence=False is only valid for failed upstream")
        if self.kind == "fresh" and self.evidence_json is not None:
            validate_json_text(self.evidence_json, "evidence_json", require_object=False)
        elif self.kind == "failed" and self.error is not None:
            object.__setattr__(self, "error", require_token(self.error, "error"))

    @classmethod
    def fresh(
        cls,
        *,
        domain: str,
        subject_key: str,
        input_fingerprint: str,
        evidence_json: str,
        stale_after_sec: int,
        next_due_at: int,
        etag: str | None = None,
    ) -> UpstreamEvidenceWrite:
        """Build a confirmed upstream evidence write."""
        return cls(
            domain,
            subject_key,
            input_fingerprint,
            stale_after_sec,
            next_due_at,
            "fresh",
            evidence_json,
            etag,
            None,
        )

    @classmethod
    def revalidated(
        cls,
        *,
        domain: str,
        subject_key: str,
        input_fingerprint: str,
        stale_after_sec: int,
        next_due_at: int,
        etag: str | None | EllipsisType = ...,
    ) -> UpstreamEvidenceWrite:
        """Preserve observed_at. Omit etag to keep the validator, pass None to clear it."""
        return cls(
            domain,
            subject_key,
            input_fingerprint,
            stale_after_sec,
            next_due_at,
            "revalidated",
            None,
            etag,
            None,
        )

    @classmethod
    def failed(
        cls,
        *,
        domain: str,
        subject_key: str,
        input_fingerprint: str,
        stale_after_sec: int,
        next_due_at: int,
        error: str,
        retain_prior_evidence: bool = True,
    ) -> UpstreamEvidenceWrite:
        """Build a failed upstream probe write retaining or evicting matching prior evidence."""
        return cls(
            domain,
            subject_key,
            input_fingerprint,
            stale_after_sec,
            next_due_at,
            "failed",
            None,
            None,
            error,
            retain_prior_evidence,
        )


@dataclass(frozen=True, slots=True)
class ObservationWrite:
    """Per-package domain observation addressed strictly by (stream_id, name) business identity.

    Asynchronous publishers must verify input_fingerprint against the live catalog before commit.
    in_flight=True drops writes only when the target package was pruned; supply
    expected_spec_commit to also drop results from superseded SPEC commits.
    """

    stream_id: str
    name: str
    domain: str
    input_fingerprint: str
    next_due_at: int
    kind: ObservationWriteKind
    fact_state: str
    stale_after_sec: int = 0
    fact_json: str | None = None
    error: str | None = None
    inactive_state: InactiveCheckState | None = None
    in_flight: bool = False
    expected_spec_commit: str | None = None
    retain_prior_fact: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "stream_id", require_token(self.stream_id, "stream_id"))
        object.__setattr__(self, "name", require_token(self.name, "package.name"))
        object.__setattr__(self, "domain", require_token(self.domain, "domain"))
        object.__setattr__(
            self, "input_fingerprint", require_token(self.input_fingerprint, "input_fingerprint")
        )
        object.__setattr__(self, "fact_state", require_token(self.fact_state, "fact_state"))
        cleaned_commit = clean_optional_text(self.expected_spec_commit, "expected_spec_commit")
        object.__setattr__(self, "expected_spec_commit", cleaned_commit)
        if cleaned_commit is not None and not self.in_flight:
            object.__setattr__(self, "in_flight", True)
        if self.stale_after_sec < 0:
            raise StorageError("observations.stale_after_sec must be non-negative")
        self._validate_kind_invariants()

    def _validate_kind_invariants(self) -> None:
        shape = (
            self.kind,
            self.fact_json is not None,
            self.error is not None,
            self.inactive_state is not None,
        )
        allowed = {
            ("fresh", True, False, False),
            ("fresh", True, True, False),
            ("revalidated", False, False, False),
            ("failed", False, True, False),
            ("inactive", False, False, True),
        }
        if shape not in allowed:
            raise StorageError(f"invalid payload/error combination for {self.kind!r} observation")
        if self.retain_prior_fact and self.kind not in {"failed", "inactive"}:
            raise StorageError("retain_prior_fact requires a failed or inactive observation")
        if self.error is not None:
            object.__setattr__(self, "error", require_token(self.error, "error"))
        if self.kind == "fresh" and self.fact_json is not None:
            validate_json_text(self.fact_json, "fact_json", require_object=True)
        elif self.kind == "revalidated" and self.stale_after_sec <= 0:
            raise StorageError("revalidated observation requires positive stale_after_sec")
        elif self.kind == "inactive" and self.inactive_state not in ("untracked", "not_applicable"):
            raise StorageError("inactive_state must be 'untracked' or 'not_applicable'")

    @property
    def fresh_check_state(self) -> Literal["ok", "degraded"]:
        """Return the stored check_state produced by a fresh observation write."""
        return "degraded" if self.error is not None else "ok"

    @classmethod
    def fresh(
        cls,
        *,
        stream_id: str,
        name: str,
        domain: str,
        fact_state: str,
        fact_json: str,
        input_fingerprint: str,
        stale_after_sec: int,
        next_due_at: int,
        error: str | None = None,
        in_flight: bool = False,
        expected_spec_commit: str | None = None,
    ) -> ObservationWrite:
        """Build a confirmed domain observation write (degraded when error is set)."""
        return cls(
            stream_id,
            name,
            domain,
            input_fingerprint,
            next_due_at,
            "fresh",
            fact_state,
            stale_after_sec,
            fact_json,
            error,
            None,
            in_flight,
            expected_spec_commit,
        )

    @classmethod
    def revalidated(
        cls,
        *,
        stream_id: str,
        name: str,
        domain: str,
        input_fingerprint: str,
        stale_after_sec: int,
        next_due_at: int,
        in_flight: bool = False,
        expected_spec_commit: str | None = None,
    ) -> ObservationWrite:
        """Build a 304 / unchanged observation revalidation preserving observed_at."""
        return cls(
            stream_id,
            name,
            domain,
            input_fingerprint,
            next_due_at,
            "revalidated",
            "unchanged",
            stale_after_sec,
            None,
            None,
            None,
            in_flight,
            expected_spec_commit,
        )

    @classmethod
    def failed(
        cls,
        *,
        stream_id: str,
        name: str,
        domain: str,
        input_fingerprint: str,
        stale_after_sec: int,
        next_due_at: int,
        error: str,
        fallback_state: str = "unknown",
        in_flight: bool = False,
        expected_spec_commit: str | None = None,
        retain_prior_fact: bool = False,
    ) -> ObservationWrite:
        """Build a failed observation write retaining prior evidence when applicable."""
        return cls(
            stream_id,
            name,
            domain,
            input_fingerprint,
            next_due_at,
            "failed",
            fallback_state,
            stale_after_sec,
            None,
            error,
            None,
            in_flight,
            expected_spec_commit,
            retain_prior_fact,
        )

    @classmethod
    def inactive(
        cls,
        *,
        stream_id: str,
        name: str,
        domain: str,
        state: InactiveCheckState,
        input_fingerprint: str,
        next_due_at: int,
        fact_state: str | None = None,
        retain_prior_fact: bool = False,
    ) -> ObservationWrite:
        """Suppress scheduling, optionally keeping the last fact as history."""
        return cls(
            stream_id,
            name,
            domain,
            input_fingerprint,
            next_due_at,
            "inactive",
            state if fact_state is None else fact_state,
            0,
            None,
            None,
            state,
            retain_prior_fact=retain_prior_fact,
        )


def load_package_anchors(
    conn: sqlite3.Connection, keys: Iterable[PackageKey], known: KnownPackageMap
) -> None:
    """Fill only gaps left by this transaction's source writes, after inventory pruning."""
    pending: dict[str, set[str]] = defaultdict(set)
    for stream, name in keys:
        if (stream, name) not in known:
            pending[stream].add(name)
    for stream, names in pending.items():
        for group in batched(names, SQL_CHUNK_SIZE, strict=False):
            for name, pkg_id, commit in conn.execute(
                f"SELECT name, pkg_id, spec_commit FROM packages "
                f"WHERE stream_id = ? AND name IN ({','.join('?' * len(group))})",
                (stream, *group),
            ):
                known[stream, name] = (pkg_id, commit)


def resolve_target_precondition(
    known: KnownPackageMap, key: PackageKey, in_flight: bool, expected_spec_commit: str | None
) -> int | None:
    """Return the live anchor, drop a late result, or reject a missing synchronous target."""
    anchor = known.get(key)
    if anchor is None:
        if in_flight:
            return None
        raise StorageError(f"unknown package {key!r}")
    pkg_id, current_commit = anchor
    if expected_spec_commit is not None and current_commit != expected_spec_commit:
        return None
    return pkg_id


def apply_upstream_write(
    conn: sqlite3.Connection,
    write: UpstreamEvidenceWrite,
    ts: int,
) -> None:
    """Apply one UpstreamEvidenceWrite inside an active write transaction."""
    etag = None if write.etag is ... else write.etag
    if write.kind == "fresh":
        conn.execute(
            _UPSERT_UPSTREAM_SQL,
            (
                write.domain,
                write.subject_key,
                "ok",
                write.input_fingerprint,
                ts,
                ts,
                write.stale_after_sec,
                ts + write.stale_after_sec,
                ts,
                0,
                write.next_due_at,
                etag,
                None,
                write.evidence_json,
            ),
        )
        return

    if write.kind == "revalidated":
        cur = conn.execute(
            """
            UPDATE upstream_evidence
            SET check_state = 'ok', checked_at = ?, stale_after_sec = ?, stale_at = ?,
                last_attempt_at = ?, failure_count = 0, next_due_at = ?,
                etag = CASE WHEN ? THEN etag ELSE ? END, last_error = NULL
            WHERE domain = ? AND subject_key = ?
              AND observed_at IS NOT NULL AND evidence_json IS NOT NULL AND input_fingerprint = ?
            """,
            (
                ts,
                write.stale_after_sec,
                ts + write.stale_after_sec,
                ts,
                write.next_due_at,
                write.etag is ...,
                etag,
                write.domain,
                write.subject_key,
                write.input_fingerprint,
            ),
        )
        if cur.rowcount != 1:
            raise StorageError(
                f"cannot revalidate missing or mismatched upstream_evidence "
                f"({write.domain!r}, {write.subject_key!r})"
            )
        return

    if write.retain_prior_evidence:
        retained = conn.execute(
            """
            UPDATE upstream_evidence
            SET check_state = 'degraded', last_attempt_at = ?, failure_count = failure_count + 1,
                next_due_at = ?, last_error = ?
            WHERE domain = ? AND subject_key = ?
              AND evidence_json IS NOT NULL AND input_fingerprint = ?
            """,
            (
                ts,
                write.next_due_at,
                write.error,
                write.domain,
                write.subject_key,
                write.input_fingerprint,
            ),
        )
        if retained.rowcount == 1:
            return

    conn.execute(
        _UPSERT_UPSTREAM_SQL,
        (
            write.domain,
            write.subject_key,
            "error",
            write.input_fingerprint,
            None,
            None,
            write.stale_after_sec,
            None,
            ts,
            1,
            write.next_due_at,
            None,
            write.error,
            None,
        ),
    )


def require_unique[T](keys: Iterable[T], label: str) -> None:
    """Reject ambiguous batches before opening a write transaction."""
    seen: set[T] = set()
    for key in keys:
        if key in seen:
            raise StorageError(f"duplicate {label} for {key!r}")
        seen.add(key)


def check_upstream_keys(writes: Sequence[UpstreamEvidenceWrite]) -> None:
    require_unique(((w.domain, w.subject_key) for w in writes), "UpstreamEvidenceWrite")


def commit_upstream_evidence(
    conn: sqlite3.Connection,
    writes: Sequence[UpstreamEvidenceWrite],
    *,
    now: int | None = None,
) -> None:
    """Atomically record stream-independent upstream evidence outcomes."""
    if not writes:
        return
    check_upstream_keys(writes)
    ts = now_sec(now)
    with write_tx(conn, now=ts):
        for item in writes:
            apply_upstream_write(conn, item, ts)


def prune_failed_http_keys(
    conn: sqlite3.Connection, *, keep: str, now: int | None = None
) -> int:
    """Retire a bounded batch of empty, old attempts; never evict a reusable response."""
    ts = now_sec(now)
    # Batch identities change as releases move. A failed key with no body is
    # disposable only after both its retry window and any longer lease have elapsed.
    candidates = """
        SELECT rowid FROM upstream_evidence
        WHERE domain='monitor_http' AND check_state='error' AND subject_key != :keep
          AND last_attempt_at < :cutoff AND next_due_at <= :now
          AND last_attempt_at + stale_after_sec <= :now
          AND evidence_json IS NULL AND etag IS NULL AND stale_at IS NULL
        ORDER BY next_due_at LIMIT 256
    """
    params = {"keep": keep, "cutoff": ts - 7 * 86400, "now": ts}
    # Empty maintenance must not advance the publication revision.
    if not conn.execute(candidates, params).fetchone():
        return 0
    with write_tx(conn, now=ts):
        return conn.execute(
            f"DELETE FROM upstream_evidence WHERE rowid IN ({candidates})", params
        ).rowcount


def _retain_after_failure(
    conn: sqlite3.Connection, pkg_id: int, write: ObservationWrite, ts: int
) -> bool:
    # A failed attempt never takes ownership of a previous successful fingerprint.
    cur = conn.execute(
        """
        UPDATE observation_checks
        SET check_state = 'degraded', last_attempt_at = ?, last_error = ?, next_due_at = ?,
            failure_count = CASE WHEN attempt_fingerprint = ? THEN failure_count + 1 ELSE 1 END,
            attempt_fingerprint = ?
        WHERE pkg_id = ? AND domain = ? AND observed_at IS NOT NULL
          AND (? OR input_fingerprint = ?)
          AND (pkg_id, domain) IN (SELECT pkg_id, domain FROM observation_facts)
        """,
        (
            ts,
            write.error,
            write.next_due_at,
            write.input_fingerprint,
            write.input_fingerprint,
            pkg_id,
            write.domain,
            write.retain_prior_fact,
            write.input_fingerprint,
        ),
    )
    return cur.rowcount == 1


def apply_observation_write(
    conn: sqlite3.Connection,
    pkg_id: int,
    write: ObservationWrite,
    ts: int,
) -> bool:
    """Apply one ObservationWrite and return whether FTS5 search tokens may have changed."""
    key = (pkg_id, write.domain)
    if write.kind == "revalidated":
        cur = conn.execute(
            """
            UPDATE observation_checks
            SET check_state = 'ok', attempt_fingerprint = input_fingerprint, checked_at = ?,
                stale_after_sec = ?, stale_at = ?, last_attempt_at = ?,
                failure_count = 0, next_due_at = ?, last_error = NULL
            WHERE pkg_id = ? AND domain = ? AND input_fingerprint = ? AND observed_at IS NOT NULL
              AND (pkg_id, domain) IN (SELECT pkg_id, domain FROM observation_facts)
            """,
            (
                ts,
                write.stale_after_sec,
                ts + write.stale_after_sec,
                ts,
                write.next_due_at,
                *key,
                write.input_fingerprint,
            ),
        )
        if cur.rowcount != 1:
            raise StorageError(
                f"cannot revalidate missing or mismatched observation "
                f"({write.stream_id!r}, {write.name!r}, domain={write.domain!r})"
            )
        return False

    if write.kind == "failed":
        if _retain_after_failure(conn, pkg_id, write, ts):
            return False
        state = "error"
    elif write.kind == "inactive":
        state = write.inactive_state
        if write.retain_prior_fact and conn.execute(
            """
            UPDATE observation_checks
            SET check_state = ?, fact_state = ?, attempt_fingerprint = ?, last_attempt_at = ?,
                next_due_at = ?, stale_at = NULL, stale_after_sec = 0, failure_count = 0,
                last_error = NULL
            WHERE pkg_id = ? AND domain = ? AND observed_at IS NOT NULL
            """,
            (state, write.fact_state, write.input_fingerprint, ts, write.next_due_at, *key),
        ).rowcount:
            return False
    else:
        state = write.fresh_check_state

    observed_at = ts if write.kind == "fresh" else None
    ttl = 0 if write.kind == "inactive" else write.stale_after_sec
    conn.execute(
        _UPSERT_OBSERVATION_SQL,
        (
            *key,
            write.fact_state,
            state,
            write.input_fingerprint,
            write.input_fingerprint,
            observed_at,
            observed_at,
            ttl,
            ts + ttl if observed_at is not None and ttl else None,
            ts,
            int(state == "error"),
            write.next_due_at,
            write.error,
        ),
    )
    if write.fact_json is None:
        conn.execute("DELETE FROM observation_facts WHERE pkg_id = ? AND domain = ?", key)
    else:
        conn.execute(
            "INSERT INTO observation_facts (pkg_id, domain, fact_json) VALUES (?, ?, ?) "
            "ON CONFLICT(pkg_id, domain) DO UPDATE SET fact_json = excluded.fact_json",
            (*key, write.fact_json),
        )
    return write.domain in FTS_BEARING_DOMAINS
