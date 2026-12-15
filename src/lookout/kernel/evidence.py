# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Evidence retention, HTTP 304 revalidation, and stale in-flight observation guards."""

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal

from lookout.kernel.db import (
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
type KnownPackageMap = dict[tuple[str, str], tuple[int, str | None]]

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
INSERT INTO observations (
    pkg_id, domain, fact_state, check_state, input_fingerprint, attempt_fingerprint,
    observed_at, checked_at, stale_after_sec, stale_at, last_attempt_at,
    failure_count, next_due_at, last_error, fact_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(pkg_id, domain) DO UPDATE SET
    fact_state = excluded.fact_state, check_state = excluded.check_state,
    input_fingerprint = excluded.input_fingerprint,
    attempt_fingerprint = excluded.attempt_fingerprint,
    observed_at = excluded.observed_at, checked_at = excluded.checked_at,
    stale_after_sec = excluded.stale_after_sec, stale_at = excluded.stale_at,
    last_attempt_at = excluded.last_attempt_at,
    failure_count = CASE
        WHEN excluded.check_state = 'error'
         AND observations.attempt_fingerprint = excluded.attempt_fingerprint
        THEN observations.failure_count + 1
        ELSE excluded.failure_count
    END,
    next_due_at = excluded.next_due_at, last_error = excluded.last_error,
    fact_json = excluded.fact_json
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
    etag: str | None = None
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
        etag: str | None = None,
    ) -> UpstreamEvidenceWrite:
        """Build an HTTP 304 / unchanged revalidation write preserving observed_at."""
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
        if self.retain_prior_fact and self.kind != "failed":
            raise StorageError("retain_prior_fact is only valid for failed observations")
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
    ) -> ObservationWrite:
        """Build an untracked or policy-disabled observation row with no staleness deadline."""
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
        )


def lookup_package_anchor(
    conn: sqlite3.Connection,
    stream_id: str,
    name: str,
    known_packages: KnownPackageMap,
) -> tuple[int, str | None] | None:
    """Resolve (stream_id, name) to (pkg_id, spec_commit) within the current write transaction."""
    key = (stream_id, name)
    if key in known_packages:
        return known_packages[key]
    row = conn.execute(
        "SELECT pkg_id, spec_commit FROM packages WHERE stream_id = ? AND name = ?",
        key,
    ).fetchone()
    if row is None:
        return None
    anchor = (int(row["pkg_id"]), None if row["spec_commit"] is None else str(row["spec_commit"]))
    known_packages[key] = anchor
    return anchor


def resolve_target_precondition(
    conn: sqlite3.Connection,
    stream_id: str,
    name: str,
    *,
    in_flight: bool,
    expected_spec_commit: str | None,
    known_packages: KnownPackageMap,
) -> int | None:
    """Return current pkg_id, None when an in-flight anchor is stale, or raise StorageError."""
    anchor = lookup_package_anchor(conn, stream_id, name, known_packages)
    if anchor is None:
        if in_flight:
            return None
        raise StorageError(f"unknown package ({stream_id!r}, {name!r})")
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
                write.etag,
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
                etag = COALESCE(?, etag), last_error = NULL
            WHERE domain = ? AND subject_key = ?
              AND observed_at IS NOT NULL AND evidence_json IS NOT NULL AND input_fingerprint = ?
            """,
            (
                ts,
                write.stale_after_sec,
                ts + write.stale_after_sec,
                ts,
                write.next_due_at,
                write.etag,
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


def commit_upstream_evidence(
    conn: sqlite3.Connection,
    writes: Sequence[UpstreamEvidenceWrite],
    *,
    now: int | None = None,
) -> None:
    """Atomically record stream-independent upstream evidence outcomes."""
    if not writes:
        return
    ts = now_sec(now)
    with write_tx(conn, now=ts):
        for item in writes:
            apply_upstream_write(conn, item, ts)


def apply_observation_write(
    conn: sqlite3.Connection,
    pkg_id: int,
    write: ObservationWrite,
    ts: int,
) -> bool:
    """Apply one ObservationWrite and return whether FTS5 search tokens may have changed."""
    is_fts = write.domain in FTS_BEARING_DOMAINS
    if write.kind == "fresh":
        stale_at = ts + write.stale_after_sec if write.stale_after_sec > 0 else None
        conn.execute(
            _UPSERT_OBSERVATION_SQL,
            (
                pkg_id,
                write.domain,
                write.fact_state,
                write.fresh_check_state,
                write.input_fingerprint,
                write.input_fingerprint,
                ts,
                ts,
                write.stale_after_sec,
                stale_at,
                ts,
                0,
                write.next_due_at,
                write.error,
                write.fact_json,
            ),
        )
        return is_fts

    if write.kind == "revalidated":
        cur = conn.execute(
            """
            UPDATE observations
            SET check_state = 'ok', attempt_fingerprint = ?, checked_at = ?,
                stale_after_sec = ?, stale_at = ?, last_attempt_at = ?,
                failure_count = 0, next_due_at = ?, last_error = NULL
            WHERE pkg_id = ? AND domain = ?
              AND observed_at IS NOT NULL AND fact_json IS NOT NULL AND input_fingerprint = ?
            """,
            (
                write.input_fingerprint,
                ts,
                write.stale_after_sec,
                ts + write.stale_after_sec,
                ts,
                write.next_due_at,
                pkg_id,
                write.domain,
                write.input_fingerprint,
            ),
        )
        if cur.rowcount != 1:
            raise StorageError(
                f"cannot revalidate missing or mismatched observation "
                f"({write.stream_id!r}, {write.name!r}, domain={write.domain!r})"
            )
        return False

    if write.kind == "inactive":
        conn.execute(
            _UPSERT_OBSERVATION_SQL,
            (
                pkg_id,
                write.domain,
                write.fact_state,
                write.inactive_state,
                write.input_fingerprint,
                write.input_fingerprint,
                None,
                None,
                0,
                None,
                ts,
                0,
                write.next_due_at,
                None,
                None,
            ),
        )
        return is_fts

    retained = conn.execute(
        """
        UPDATE observations
        SET check_state = 'degraded',
            attempt_fingerprint = ?,
            last_attempt_at = ?,
            failure_count = CASE
                WHEN attempt_fingerprint = ? THEN failure_count + 1
                ELSE 1
            END,
            next_due_at = ?,
            last_error = ?
        WHERE pkg_id = ? AND domain = ? AND fact_json IS NOT NULL
          AND (? OR input_fingerprint = ?)
        """,
        (
            write.input_fingerprint,
            ts,
            write.input_fingerprint,
            write.next_due_at,
            write.error,
            pkg_id,
            write.domain,
            int(write.retain_prior_fact),
            write.input_fingerprint,
        ),
    )
    if retained.rowcount == 1:
        return False

    conn.execute(
        _UPSERT_OBSERVATION_SQL,
        (
            pkg_id,
            write.domain,
            write.fact_state,
            "error",
            write.input_fingerprint,
            write.input_fingerprint,
            None,
            None,
            write.stale_after_sec,
            None,
            ts,
            1,
            write.next_due_at,
            write.error,
            None,
        ),
    )
    return is_fts
