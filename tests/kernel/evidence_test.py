# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for upstream evidence retention and stale in-flight task isolation."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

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
    sync_catalog_streams,
)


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
    tmp_path: Path, shipped_catalog: ResolvedCatalog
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
    with closing(open_writer(tmp_path / "heartbeat.sqlite3")) as writer:
        sync_catalog_streams(writer, shipped_catalog)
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


def test_upstream_evidence_retains_last_known_good_only_for_matching_fingerprint(
    tmp_path: Path,
) -> None:
    writer = open_writer(tmp_path / "upstream.sqlite3", now=100)
    try:
        commit_upstream_evidence(writer, (), now=110)
        assert read_meta_state(writer).revision == 0

        commit_upstream_evidence(
            writer,
            (
                UpstreamEvidenceWrite.fresh(
                    domain="upstream_version",
                    subject_key="github:openssl/openssl",
                    input_fingerprint="fp-v1",
                    evidence_json='{"tags":["3.5.1","3.0.16"]}',
                    stale_after_sec=3600,
                    next_due_at=4600,
                    etag='"etag-1"',
                ),
            ),
            now=1000,
        )
        assert read_meta_state(writer).revision == 1

        # HTTP 304 revalidation advances checked_at and stale_at while preserving observed_at.
        commit_upstream_evidence(
            writer,
            (
                UpstreamEvidenceWrite.revalidated(
                    domain="upstream_version",
                    subject_key="github:openssl/openssl",
                    input_fingerprint="fp-v1",
                    stale_after_sec=3600,
                    next_due_at=5600,
                ),
            ),
            now=2000,
        )
        row = writer.execute(
            "SELECT * FROM upstream_evidence "
            "WHERE domain = 'upstream_version' AND subject_key = 'github:openssl/openssl'"
        ).fetchone()
        assert row["check_state"] == "ok"
        assert int(row["observed_at"]) == 1000
        assert int(row["checked_at"]) == 2000
        assert int(row["stale_at"]) == 5600
        assert row["etag"] == '"etag-1"'

        # Transient failure on matching input_fingerprint degrades health but retains evidence.
        commit_upstream_evidence(
            writer,
            (
                UpstreamEvidenceWrite.failed(
                    domain="upstream_version",
                    subject_key="github:openssl/openssl",
                    input_fingerprint="fp-v1",
                    stale_after_sec=3600,
                    next_due_at=2300,
                    error="http_502",
                ),
            ),
            now=2100,
        )
        degraded = writer.execute(
            "SELECT * FROM upstream_evidence "
            "WHERE domain = 'upstream_version' AND subject_key = 'github:openssl/openssl'"
        ).fetchone()
        assert degraded["check_state"] == "degraded"
        assert int(degraded["failure_count"]) == 1
        assert degraded["last_error"] == "http_502"
        assert int(degraded["observed_at"]) == 1000
        assert int(degraded["stale_at"]) == 5600
        assert degraded["etag"] == '"etag-1"'
        assert json.loads(degraded["evidence_json"]) == {"tags": ["3.5.1", "3.0.16"]}

        # Revalidating against a mismatched fingerprint fails without mutating revision or rows.
        rev_before = read_meta_state(writer).revision
        with pytest.raises(StorageError, match="cannot revalidate"):
            commit_upstream_evidence(
                writer,
                (
                    UpstreamEvidenceWrite.revalidated(
                        domain="upstream_version",
                        subject_key="github:openssl/openssl",
                        input_fingerprint="fp-v2",
                        stale_after_sec=3600,
                        next_due_at=6000,
                    ),
                ),
                now=2200,
            )
        assert read_meta_state(writer).revision == rev_before

        # Failure after input_fingerprint changed must NOT relabel old evidence or inherit backoff.
        commit_upstream_evidence(
            writer,
            (
                UpstreamEvidenceWrite.failed(
                    domain="upstream_version",
                    subject_key="github:openssl/openssl",
                    input_fingerprint="fp-v2",
                    stale_after_sec=3600,
                    next_due_at=2600,
                    error="http_504",
                ),
            ),
            now=2400,
        )
        cleared = writer.execute(
            "SELECT * FROM upstream_evidence "
            "WHERE domain = 'upstream_version' AND subject_key = 'github:openssl/openssl'"
        ).fetchone()
        assert cleared["check_state"] == "error"
        assert cleared["input_fingerprint"] == "fp-v2"
        assert int(cleared["failure_count"]) == 1
        assert cleared["observed_at"] is None
        assert cleared["stale_at"] is None
        assert cleared["etag"] is None
        assert cleared["evidence_json"] is None

        # Repeating a failure on the same fp-v2 increments failure_count to 2, then switching
        # to fp-v3 resets failure_count back to 1.
        for fp, expected_failures, ts in (("fp-v2", 2, 2500), ("fp-v3", 1, 2600)):
            commit_upstream_evidence(
                writer,
                (
                    UpstreamEvidenceWrite.failed(
                        domain="upstream_version",
                        subject_key="github:openssl/openssl",
                        input_fingerprint=fp,
                        stale_after_sec=3600,
                        next_due_at=ts + 300,
                        error="http_504",
                    ),
                ),
                now=ts,
            )
            cur_failures = writer.execute(
                "SELECT failure_count FROM upstream_evidence "
                "WHERE domain = 'upstream_version' AND subject_key = 'github:openssl/openssl'"
            ).fetchone()[0]
            assert int(cur_failures) == expected_failures

        # Explicit cache eviction (retain_prior_evidence=False) clears evidence_json on matching
        # input_fingerprint, and subsequent transient failures cannot resurrect it.
        commit_upstream_evidence(
            writer,
            (
                UpstreamEvidenceWrite.fresh(
                    domain="upstream_version",
                    subject_key="github:openssl/openssl",
                    input_fingerprint="fp-v3",
                    evidence_json='{"tags":["3.5.2"]}',
                    stale_after_sec=3600,
                    next_due_at=6200,
                ),
            ),
            now=2700,
        )
        commit_upstream_evidence(
            writer,
            (
                UpstreamEvidenceWrite.failed(
                    domain="upstream_version",
                    subject_key="github:openssl/openssl",
                    input_fingerprint="fp-v3",
                    stale_after_sec=3600,
                    next_due_at=2900,
                    error="identity_mismatch",
                    retain_prior_evidence=False,
                ),
            ),
            now=2800,
        )
        evicted = writer.execute(
            "SELECT check_state, failure_count, evidence_json FROM upstream_evidence "
            "WHERE domain = 'upstream_version' AND subject_key = 'github:openssl/openssl'"
        ).fetchone()
        assert evicted["check_state"] == "error"
        assert int(evicted["failure_count"]) == 1
        assert evicted["evidence_json"] is None

        commit_upstream_evidence(
            writer,
            (
                UpstreamEvidenceWrite.failed(
                    domain="upstream_version",
                    subject_key="github:openssl/openssl",
                    input_fingerprint="fp-v3",
                    stale_after_sec=3600,
                    next_due_at=3100,
                    error="http_503",
                ),
            ),
            now=2950,
        )
        after_outage = writer.execute(
            "SELECT check_state, failure_count, evidence_json FROM upstream_evidence "
            "WHERE domain = 'upstream_version' AND subject_key = 'github:openssl/openssl'"
        ).fetchone()
        assert after_outage["check_state"] == "error"
        assert int(after_outage["failure_count"]) == 2
        assert after_outage["evidence_json"] is None
    finally:
        writer.close()


def test_rowid_reuse_and_stale_in_flight_tasks_never_pollute_other_or_newer_packages(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "inflight.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)

        # 1. Seed package 'x' (gets pkg_id = 1), then delete 'x' and add 'y' (reuses pkg_id = 1).
        first = commit_package_batch(
            writer,
            sources=(PackageSourceWrite(stream_id="creek", name="x", spec_commit="c1"),),
            now=200,
        )
        x_id = first.package_ids[("creek", "x")]

        second = commit_package_batch(
            writer,
            publication=SpecInventory("creek", shipped_catalog, None, "h1", frozenset({"y"})),
            sources=(PackageSourceWrite(stream_id="creek", name="y", spec_commit="cy-1"),),
            now=210,
        )
        y_id = second.package_ids[("creek", "y")]
        assert y_id == x_id

        # 2. Late in-flight result for deleted 'x' drops cleanly without touching 'y' or revision.
        rev_before_drop = read_meta_state(writer).revision
        late_x = commit_package_batch(
            writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="x",
                    domain="security",
                    fact_state="vulnerable",
                    fact_json='{"advisory_ids":["CVE-2026-0001"]}',
                    input_fingerprint="fp-x",
                    stale_after_sec=900,
                    next_due_at=1200,
                    in_flight=True,
                ),
            ),
            now=220,
        )
        assert late_x.dropped_stale_count == 1
        assert late_x.inline_projected_count == 0
        assert read_meta_state(writer).revision == rev_before_drop

        y_proj = writer.execute(
            "SELECT name, security_state FROM package_projection WHERE pkg_id = ?",
            (y_id,),
        ).fetchone()
        assert y_proj["name"] == "y"
        assert y_proj["security_state"] == "untracked"

        # 3. Direct non-in_flight reference to missing 'x' raises StorageError (invalid reference).
        with pytest.raises(StorageError, match="unknown package"):
            commit_package_batch(
                writer,
                observations=(
                    ObservationWrite.fresh(
                        stream_id="creek",
                        name="x",
                        domain="security",
                        fact_state="clean",
                        fact_json="{}",
                        input_fingerprint="fp-x",
                        stale_after_sec=900,
                        next_due_at=1200,
                    ),
                ),
                now=225,
            )
        assert read_meta_state(writer).revision == rev_before_drop

        # 4. 'y' upgrades SPEC commit cy-1 -> cy-2 and records 'clean'; late cy-1 task is dropped.
        commit_package_batch(
            writer,
            sources=(PackageSourceWrite(stream_id="creek", name="y", spec_commit="cy-2"),),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="y",
                    domain="security",
                    fact_state="clean",
                    fact_json="{}",
                    input_fingerprint="fp-cy-2",
                    stale_after_sec=900,
                    next_due_at=1300,
                    expected_spec_commit="cy-2",
                ),
            ),
            now=230,
        )
        rev_after_cy2 = read_meta_state(writer).revision

        stale_cy1 = commit_package_batch(
            writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="y",
                    domain="security",
                    fact_state="vulnerable",
                    fact_json='{"advisory_ids":["CVE-2026-9999"]}',
                    input_fingerprint="fp-cy-1",
                    stale_after_sec=900,
                    next_due_at=1300,
                    expected_spec_commit="cy-1",
                ),
            ),
            now=240,
        )
        assert stale_cy1.dropped_stale_count == 1
        assert read_meta_state(writer).revision == rev_after_cy2
        assert (
            writer.execute(
                "SELECT security_state FROM package_projection WHERE name = 'y'"
            ).fetchone()[0]
            == "clean"
        )

        # 5. Re-creating 'y' at identical spec_commit='cy-2' still accepts matching cy-2 evidence.
        commit_package_batch(
            writer,
            publication=SpecInventory("creek", shipped_catalog, "h1", "h2", frozenset()),
            now=249,
        )
        assert writer.execute("SELECT 1 FROM packages WHERE name='y'").fetchone() is None
        commit_package_batch(
            writer,
            publication=SpecInventory("creek", shipped_catalog, "h2", "h3", frozenset({"y"})),
            sources=(PackageSourceWrite(stream_id="creek", name="y", spec_commit="cy-2"),),
            now=250,
        )
        recreated_hit = commit_package_batch(
            writer,
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="y",
                    domain="license",
                    fact_state="ok",
                    fact_json="{}",
                    input_fingerprint="fp-lic",
                    stale_after_sec=3600,
                    next_due_at=3900,
                    expected_spec_commit="cy-2",
                ),
            ),
            now=260,
        )
        assert recreated_hit.dropped_stale_count == 0
        assert recreated_hit.inline_projected_count == 1
        assert (
            writer.execute(
                "SELECT license_state FROM package_projection WHERE name = 'y'"
            ).fetchone()[0]
            == "ok"
        )
    finally:
        writer.close()


def test_observation_retain_prior_fact_separates_fact_and_attempt_fingerprints(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "attempt_fp.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)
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

        commit_package_batch(
            writer,
            sources=(PackageSourceWrite(stream_id="creek", name="openssl", spec_commit="c1"),),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="openssl",
                    domain="rpm_spec",
                    fact_state="ok",
                    fact_json='{"subpackages":[]}',
                    input_fingerprint="fp-1",
                    stale_after_sec=900,
                    next_due_at=1000,
                ),
            ),
            now=200,
        )

        # Retain prior fact across fp-1 -> fp-2 failure, then increment backoff on repeated fp-2.
        for fp, ts, expected_failures in (("fp-2", 300, 1), ("fp-2", 310, 2), ("fp-3", 320, 1)):
            commit_package_batch(
                writer,
                observations=(
                    ObservationWrite.failed(
                        stream_id="creek",
                        name="openssl",
                        domain="rpm_spec",
                        fallback_state="parse_error",
                        input_fingerprint=fp,
                        stale_after_sec=900,
                        next_due_at=ts + 300,
                        error="eval_failed",
                        retain_prior_fact=True,
                    ),
                ),
                now=ts,
            )
            row = writer.execute(
                "SELECT check_state, input_fingerprint, attempt_fingerprint, "
                "failure_count, fact_json FROM observations WHERE domain = 'rpm_spec'"
            ).fetchone()
            assert row["check_state"] == "degraded"
            assert row["input_fingerprint"] == "fp-1"
            assert row["attempt_fingerprint"] == fp
            assert int(row["failure_count"]) == expected_failures
            assert row["fact_json"] == '{"subpackages":[]}'

        # A failed attempt fingerprint cannot revalidate prior evidence produced by fp-1.
        rev_before_reval = read_meta_state(writer).revision
        with pytest.raises(StorageError, match="cannot revalidate"):
            commit_package_batch(
                writer,
                observations=(
                    ObservationWrite.revalidated(
                        stream_id="creek",
                        name="openssl",
                        domain="rpm_spec",
                        input_fingerprint="fp-3",
                        stale_after_sec=900,
                        next_due_at=900,
                    ),
                ),
                now=330,
            )
        assert read_meta_state(writer).revision == rev_before_reval

        # Default retain_prior_fact=False clears incompatible fact_json on fingerprint change.
        commit_package_batch(
            writer,
            observations=(
                ObservationWrite.failed(
                    stream_id="creek",
                    name="openssl",
                    domain="rpm_spec",
                    fallback_state="parse_error",
                    input_fingerprint="fp-4",
                    stale_after_sec=900,
                    next_due_at=700,
                    error="eval_failed",
                ),
            ),
            now=400,
        )
        cleared = writer.execute(
            "SELECT check_state, input_fingerprint, attempt_fingerprint, "
            "failure_count, fact_json FROM observations WHERE domain = 'rpm_spec'"
        ).fetchone()
        assert cleared["check_state"] == "error"
        assert cleared["input_fingerprint"] == "fp-4"
        assert cleared["attempt_fingerprint"] == "fp-4"
        assert int(cleared["failure_count"]) == 1
        assert cleared["fact_json"] is None
    finally:
        writer.close()
