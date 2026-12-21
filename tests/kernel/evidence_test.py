# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for upstream evidence retention and stale in-flight task isolation."""

import json
import sqlite3
from collections.abc import Sequence
from contextlib import closing
from dataclasses import replace
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, TypedDict

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from lookout.config import ResolvedCatalog
from lookout.kernel import (
    ObservationWrite,
    PackageSourceWrite,
    SpecInventory,
    StorageError,
    UpstreamEvidenceWrite,
    commit_package_batch,
    commit_upstream_evidence,
    open_writer,
    read_meta_state,
)
from lookout.kernel.evidence import prune_failed_http_keys


def test_cache_cleanup_only_reclaims_empty_expired_retry_keys(writer: sqlite3.Connection) -> None:
    week = 7 * 86400
    empty = UpstreamEvidenceWrite.failed(
        domain="monitor_http", subject_key="old", input_fingerprint="fp", error="offline",
        stale_after_sec=600, next_due_at=700,
    )
    prior = UpstreamEvidenceWrite.fresh(
        domain="monitor_http", subject_key="has-body", input_fingerprint="fp", evidence_json="{}",
        stale_after_sec=600, next_due_at=700,
    )
    commit_upstream_evidence(writer, [prior], now=50)
    commit_upstream_evidence(writer, [
        empty,
        replace(empty, subject_key="has-body"),
        replace(empty, subject_key="protected"),
        replace(empty, subject_key="pending", next_due_at=week + 102),
        replace(empty, subject_key="long-lease", stale_after_sec=2 * week),
        replace(empty, subject_key="other", domain="upstream_version"),
    ], now=100)
    before = read_meta_state(writer).revision
    assert prune_failed_http_keys(writer, keep="protected", now=week + 100) == 0
    assert read_meta_state(writer).revision == before
    assert prune_failed_http_keys(writer, keep="protected", now=week + 101) == 1
    assert read_meta_state(writer).revision == before + 1
    kept = dict(writer.execute("SELECT subject_key, check_state FROM upstream_evidence"))
    assert set(kept) == {"protected", "has-body", "pending", "long-lease", "other"}
    assert kept["has-body"] == "degraded"


def test_duplicate_upstream_subjects_are_rejected_before_publication(tmp_path: Path) -> None:
    update = UpstreamEvidenceWrite.fresh(
        domain="upstream_version",
        subject_key="github:openssl/openssl",
        input_fingerprint="fp",
        evidence_json="{}",
        stale_after_sec=60,
        next_due_at=200,
    )
    with closing(open_writer(tmp_path / "duplicates.sqlite3")) as writer:
        with pytest.raises(StorageError, match="duplicate UpstreamEvidenceWrite"):
            commit_upstream_evidence(writer, (update, update))
        assert read_meta_state(writer).revision == 0
        assert writer.execute("SELECT 1 FROM upstream_evidence").fetchone() is None


def test_heartbeat_checks_for_a_fact_without_touching_its_payload(
    writer: sqlite3.Connection,
) -> None:
    def guard(action: int, table: str | None, column: str | None, *_: str | None) -> int:
        if table == "observation_facts" and (
            column == "fact_json" or action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_DELETE)
        ):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    fresh = ObservationWrite.fresh(
        stream_id="creek",
        name="openssl",
        domain="obs_build",
        fact_state="succeeded",
        fact_json='{"id":1}',
        input_fingerprint="fp",
        stale_after_sec=60,
        next_due_at=160,
    )
    renew = ObservationWrite.revalidated(
        stream_id="creek",
        name="openssl",
        domain="obs_build",
        input_fingerprint="fp",
        stale_after_sec=60,
        next_due_at=220,
    )
    commit_package_batch(
        writer,
        sources=(PackageSourceWrite(stream_id="creek", name="openssl"),),
        observations=(fresh,),
        now=100,
    )
    writer.set_authorizer(guard)
    commit_package_batch(writer, observations=(renew,), now=160)
    writer.set_authorizer(None)
    row = writer.execute(
        "SELECT observed_at, checked_at, stale_at, fact_json FROM observations"
    ).fetchone()
    assert tuple(row) == (100, 160, 220, fresh.fact_json)

    writer.execute("DELETE FROM observation_facts")
    before = read_meta_state(writer)
    with pytest.raises(StorageError, match="cannot revalidate"):
        commit_package_batch(writer, observations=(renew,), now=220)
    assert read_meta_state(writer) == before


# A response may only reuse evidence for the same input. Columns: absent, present.
_OUTCOMES = {
    "fresh": ("ok", "ok"),
    "304": ("reject", "ok"),
    "failure": ("error", "degraded"),
    "evict": ("error", "error"),
}
_EVENTS = list(product(_OUTCOMES, ("A", "B")))
type Event = tuple[str, str]


class _ProbeKey(TypedDict):
    domain: str
    subject_key: str
    input_fingerprint: str
    stale_after_sec: int
    next_due_at: int


def _probe(action: str, fp: str, now: int) -> UpstreamEvidenceWrite:
    key = _ProbeKey(
        domain="upstream_version",
        subject_key="github:openssl/openssl",
        input_fingerprint=fp,
        stale_after_sec=3600,
        next_due_at=now + 300,
    )
    if action == "fresh":
        return UpstreamEvidenceWrite.fresh(
            **key, evidence_json=f'{{"tags":["v{now}"]}}', etag=f'"etag-{now}"'
        )
    if action == "304":
        return UpstreamEvidenceWrite.revalidated(**key)
    return UpstreamEvidenceWrite.failed(
        **key,
        error="http_502" if action == "failure" else "identity_mismatch",
        retain_prior_evidence=action != "evict",
    )


def _check_history(events: Sequence[Event]) -> None:
    with TemporaryDirectory() as td, closing(open_writer(Path(td) / "test.db", now=100)) as db:

        def snapshot() -> dict[str, Any]:
            rows = db.execute("SELECT * FROM upstream_evidence").fetchall()
            assert len(rows) <= 1
            return dict(rows[0]) if rows else {}

        commit_upstream_evidence(db, (), now=110)
        assert read_meta_state(db).revision == 0
        for now, (action, fp) in enumerate(events, start=1000):
            before, meta = snapshot(), read_meta_state(db)
            same = before.get("input_fingerprint") == fp
            absent, present = _OUTCOMES[action]
            expected = present if same and before["evidence_json"] is not None else absent
            write = _probe(action, fp, now)
            if expected == "reject":
                with pytest.raises(StorageError, match="cannot revalidate"):
                    commit_upstream_evidence(db, [write], now=now)
                assert (snapshot(), read_meta_state(db)) == (before, meta)
                continue

            commit_upstream_evidence(db, [write], now=now)
            row = snapshot()
            assert read_meta_state(db).revision == meta.revision + 1
            assert row["check_state"] == expected, events
            assert (row["domain"], row["subject_key"]) == (
                "upstream_version",
                "github:openssl/openssl",
            )
            assert (row["input_fingerprint"], row["last_attempt_at"]) == (fp, now)
            assert row["next_due_at"] == now + 300
            assert row["last_error"] == write.error, events
            previous_failures = before["failure_count"] if same else 0
            assert row["failure_count"] == (0 if expected == "ok" else previous_failures + 1)

            # A 304 renews the check, not the observation. Failure renews neither.
            if expected == "error":
                assert all(
                    row[k] is None
                    for k in ("observed_at", "checked_at", "stale_at", "etag", "evidence_json")
                )
                continue
            checked = now if expected == "ok" else before["checked_at"]
            observed = now if action == "fresh" else before["observed_at"]
            assert (row["checked_at"], row["stale_at"]) == (checked, checked + 3600)
            assert (row["observed_at"], row["etag"]) == (observed, f'"etag-{observed}"')
            assert json.loads(row["evidence_json"]) == {"tags": [f"v{observed}"]}


def test_304_recovers_from_outage_without_replacing_evidence() -> None:
    _check_history([("fresh", "A"), ("failure", "A"), ("304", "A")])


@settings(max_examples=40, deadline=None)
@example(
    [
        ("fresh", "A"),
        ("304", "A"),
        ("failure", "A"),
        ("304", "B"),
        ("failure", "B"),
        ("failure", "B"),
        ("failure", "C"),
        ("fresh", "C"),
        ("evict", "C"),
        ("failure", "C"),
    ]
)
@given(st.lists(st.sampled_from(_EVENTS), min_size=1, max_size=12))
def test_upstream_evidence_lifetime(events: list[Event]) -> None:
    _check_history(events)


@pytest.mark.exhaustive
def test_all_three_step_histories() -> None:
    for history in product(_EVENTS, repeat=3):
        _check_history(history)


def _security(
    name: str, *, vulnerable: bool = False, commit: str | None = None, in_flight: bool = False
) -> ObservationWrite:
    return ObservationWrite.fresh(
        stream_id="creek",
        name=name,
        domain="security",
        fact_state="vulnerable" if vulnerable else "clean",
        fact_json='{"advisory_ids":["CVE-2026-0001"]}' if vulnerable else "{}",
        input_fingerprint=f"fp-{commit or name}",
        stale_after_sec=900,
        next_due_at=1300,
        in_flight=in_flight,
        expected_spec_commit=commit,
    )


def test_deleted_name_cannot_follow_a_recycled_rowid(
    writer: sqlite3.Connection, shipped_catalog: ResolvedCatalog
) -> None:
    first = commit_package_batch(
        writer, sources=[PackageSourceWrite("creek", "x", spec_commit="c1")], now=200
    )
    second = commit_package_batch(
        writer,
        publication=SpecInventory("creek", shipped_catalog, None, "h1", frozenset({"y"})),
        sources=[PackageSourceWrite("creek", "y", spec_commit="cy-1")],
        now=210,
    )
    assert first.package_ids["creek", "x"] == second.package_ids["creek", "y"]
    before = read_meta_state(writer)
    late = _security("x", vulnerable=True, in_flight=True)
    result = commit_package_batch(writer, observations=[late], now=220)
    assert (result.dropped_stale_count, result.inline_projected_count) == (1, 0)
    assert read_meta_state(writer) == before
    with pytest.raises(StorageError, match="unknown package"):
        commit_package_batch(writer, observations=[_security("x")], now=225)
    assert read_meta_state(writer) == before
    row = writer.execute("SELECT name, security_state FROM package_projection").fetchone()
    assert tuple(row) == ("y", "untracked")


def test_in_flight_results_follow_the_name_and_commit_not_package_lifetime(
    writer: sqlite3.Connection, shipped_catalog: ResolvedCatalog
) -> None:
    source = PackageSourceWrite("creek", "y", spec_commit="cy-2")
    commit_package_batch(writer, sources=[replace(source, spec_commit="cy-1")], now=200)
    commit_package_batch(
        writer, sources=[source], observations=[_security("y", commit="cy-2")], now=230
    )
    before = read_meta_state(writer)
    stale = _security("y", vulnerable=True, commit="cy-1")
    result = commit_package_batch(writer, observations=[stale], now=240)
    assert result.dropped_stale_count == 1
    assert read_meta_state(writer) == before
    assert writer.execute("SELECT security_state FROM package_projection").fetchone()[0] == "clean"

    commit_package_batch(
        writer,
        publication=SpecInventory("creek", shipped_catalog, None, "h2", frozenset()),
        now=249,
    )
    assert writer.execute("SELECT 1 FROM packages").fetchone() is None
    commit_package_batch(
        writer,
        publication=SpecInventory("creek", shipped_catalog, "h2", "h3", frozenset({"y"})),
        sources=[source],
        now=250,
    )
    hit = ObservationWrite.fresh(
        stream_id="creek",
        name="y",
        domain="license",
        fact_state="ok",
        fact_json="{}",
        input_fingerprint="fp-lic",
        stale_after_sec=3600,
        next_due_at=3900,
        expected_spec_commit="cy-2",
    )
    result = commit_package_batch(writer, observations=[hit], now=260)
    assert (result.dropped_stale_count, result.inline_projected_count) == (0, 1)
    assert writer.execute("SELECT license_state FROM package_projection").fetchone()[0] == "ok"


def test_fresh_observation_cannot_request_retention() -> None:
    with pytest.raises(StorageError, match="retain_prior_fact"):
        ObservationWrite(
            stream_id="creek",
            name="openssl",
            domain="rpm_spec",
            input_fingerprint="fp-1",
            next_due_at=500,
            kind="fresh",
            fact_state="ok",
            stale_after_sec=900,
            fact_json="{}",
            retain_prior_fact=True,
        )


def test_only_the_observed_input_can_renew_retained_spec_evidence(
    writer: sqlite3.Connection,
) -> None:
    fresh = ObservationWrite.fresh(
        stream_id="creek",
        name="openssl",
        domain="rpm_spec",
        fact_state="ok",
        fact_json='{"subpackages":[]}',
        input_fingerprint="fp-1",
        stale_after_sec=900,
        next_due_at=1000,
    )
    failure = ObservationWrite.failed(
        stream_id="creek",
        name="openssl",
        domain="rpm_spec",
        fallback_state="parse_error",
        input_fingerprint="fp-4",
        stale_after_sec=900,
        next_due_at=700,
        error="eval_failed",
    )

    def evidence() -> sqlite3.Row:
        return writer.execute(
            "SELECT check_state, input_fingerprint, attempt_fingerprint, "
            "failure_count, fact_json FROM observations WHERE domain = 'rpm_spec'"
        ).fetchone()

    commit_package_batch(
        writer,
        sources=[PackageSourceWrite("creek", "openssl", spec_commit="c1")],
        observations=[fresh],
        now=200,
    )
    # Backoff follows the attempt. Only the original observation owns the retained payload.
    for fp, ts, failures in (("fp-2", 300, 1), ("fp-2", 310, 2), ("fp-3", 320, 1)):
        attempt = replace(
            failure, input_fingerprint=fp, next_due_at=ts + 300, retain_prior_fact=True
        )
        commit_package_batch(writer, observations=[attempt], now=ts)
        assert tuple(evidence()) == ("degraded", "fp-1", fp, failures, fresh.fact_json)

    renewal = ObservationWrite.revalidated(
        stream_id="creek",
        name="openssl",
        domain="rpm_spec",
        input_fingerprint="fp-3",
        stale_after_sec=900,
        next_due_at=900,
    )
    before = read_meta_state(writer), evidence()
    with pytest.raises(StorageError, match="cannot revalidate"):
        commit_package_batch(writer, observations=[renewal], now=330)
    assert (read_meta_state(writer), evidence()) == before

    commit_package_batch(writer, observations=[failure], now=400)
    assert tuple(evidence()) == ("error", "fp-4", "fp-4", 1, None)
