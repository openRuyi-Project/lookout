# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract and invariant tests for the SQLite WAL storage kernel."""

import json
import os
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from unittest.mock import patch

import pytest

from lookout.config import ResolvedCatalog
from lookout.config.catalog import assemble_resolved_catalog
from lookout.config.streams import BuildTarget
from lookout.kernel.db import (
    SCHEMA_VERSION,
    StorageError,
    backup_database,
    open_reader,
    open_writer,
    read_meta_state,
    read_tx,
    write_tx,
)
from lookout.kernel.streams import sync_catalog_streams


def test_writer_bootstraps_wal_schema_idempotently_and_reader_enforces_query_only(
    tmp_path: Path,
) -> None:
    # Include URI-sensitive characters ('?', '#', space) to verify RFC 8089 URI escaping.
    db_path = tmp_path / "dir?with#chars" / "lookout.sqlite3"
    missing_path = tmp_path / "does_not_exist.sqlite3"

    with pytest.raises(StorageError, match="cannot open reader"):
        open_reader(missing_path)
    assert not missing_path.exists()

    writer = open_writer(db_path, now=1_700_000_000)
    try:
        assert writer.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert int(writer.execute("PRAGMA busy_timeout").fetchone()[0]) == 5000
        assert int(writer.execute("PRAGMA foreign_keys").fetchone()[0]) == 1
        assert int(writer.execute("PRAGMA trusted_schema").fetchone()[0]) == 0
        assert int(writer.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION

        meta = read_meta_state(writer)
        assert meta.schema_version == SCHEMA_VERSION
        assert meta.revision == 0
        assert meta.catalog_digest == ""
        assert meta.next_stale_at is None
        assert meta.dirty_count == 0
        assert meta.updated_at == 1_700_000_000

        reader = open_reader(db_path)
        try:
            assert int(reader.execute("PRAGMA query_only").fetchone()[0]) == 1
            assert int(reader.execute("PRAGMA busy_timeout").fetchone()[0]) == 2000
            assert int(reader.execute("PRAGMA trusted_schema").fetchone()[0]) == 0
            assert read_meta_state(reader) == meta
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                reader.execute("UPDATE meta_state SET dirty_count = 1 WHERE id = 1")
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                reader.execute("INSERT INTO package_fts(rowid, name) VALUES (1, 'openssl')")
        finally:
            reader.close()
    finally:
        writer.close()

    # Re-opening an initialized database preserves existing state without resetting revision.
    reopened = open_writer(db_path, now=1_700_000_999)
    try:
        assert read_meta_state(reopened).updated_at == 1_700_000_000
    finally:
        reopened.close()


def test_writer_requires_sqlite_json_before_initializing_the_database(tmp_path: Path) -> None:
    path = tmp_path / "no-json.sqlite3"
    raw = sqlite3.connect(path, autocommit=True)
    raw.create_function("json_set", -1, None)
    with (
        patch("lookout.kernel.db._connect_uri", return_value=raw),
        pytest.raises(StorageError, match="writer initialization failed"),
    ):
        open_writer(path)
    assert path.read_bytes() == b""


def test_planner_maintenance_does_not_publish_or_require_an_idle_writer(
    tmp_path: Path, shipped_catalog: ResolvedCatalog
) -> None:
    path = tmp_path / "stats.sqlite3"
    with closing(open_writer(path)) as writer:
        sync_catalog_streams(writer, shipped_catalog)
        published = read_meta_state(writer)
        with write_tx(writer), closing(open_writer(path)) as other:
            assert read_meta_state(other) == published
            assert other.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        published = read_meta_state(writer)

    with closing(open_writer(path)) as reopened:
        assert read_meta_state(reopened) == published
        assert not reopened.in_transaction
        assert reopened.execute("PRAGMA busy_timeout").fetchone()[0] == 5000


def _assert_rejected_db_untouched(db_path: Path, expected_bytes: bytes) -> None:
    assert db_path.read_bytes() == expected_bytes
    assert not Path(f"{db_path}-wal").exists()
    assert not Path(f"{db_path}-shm").exists()
    probe = sqlite3.connect(db_path, autocommit=True)
    try:
        assert probe.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"
    finally:
        probe.close()


def test_schema_guards_reject_corrupt_unversioned_or_future_databases_without_side_effects(
    tmp_path: Path,
) -> None:
    with pytest.raises(StorageError, match="null characters"):
        open_writer(Path("bad\x00db.sqlite3"))

    dir_target = tmp_path / "is_a_dir"
    dir_target.mkdir()
    with pytest.raises(StorageError, match="regular file"):
        open_writer(dir_target)

    for table_name in ("legacy_items", "sqliteXorders"):
        foreign_db = tmp_path / f"{table_name}.sqlite3"
        raw_conn = sqlite3.connect(foreign_db, autocommit=True)
        raw_conn.execute(f"CREATE TABLE {table_name} (id INTEGER PRIMARY KEY AUTOINCREMENT)")
        raw_conn.close()
        foreign_bytes = foreign_db.read_bytes()
        with pytest.raises(StorageError, match="unversioned database already contains table"):
            open_writer(foreign_db)
        _assert_rejected_db_untouched(foreign_db, foreign_bytes)

    tampered_db = tmp_path / "tampered.sqlite3"
    raw_tampered = sqlite3.connect(tampered_db, autocommit=True)
    raw_tampered.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    raw_tampered.close()
    tampered_bytes = tampered_db.read_bytes()
    with pytest.raises(StorageError, match="cannot read meta_state"):
        open_writer(tampered_db)
    with pytest.raises(StorageError, match="cannot read meta_state"):
        open_reader(tampered_db)
    _assert_rejected_db_untouched(tampered_db, tampered_bytes)

    future_db = tmp_path / "future.sqlite3"
    raw_future = sqlite3.connect(future_db, autocommit=True)
    raw_future.execute("PRAGMA user_version = 999")
    raw_future.close()
    future_bytes = future_db.read_bytes()
    with pytest.raises(StorageError, match="unsupported schema version 999"):
        open_writer(future_db)
    with pytest.raises(StorageError, match="unsupported schema version 999"):
        open_reader(future_db)
    _assert_rejected_db_untouched(future_db, future_bytes)

    corrupt_meta_db = tmp_path / "corrupt_meta.sqlite3"
    seed = open_writer(corrupt_meta_db, now=50)
    seed.close()
    raw_corrupt = sqlite3.connect(corrupt_meta_db, autocommit=True)
    raw_corrupt.execute("PRAGMA journal_mode = DELETE")
    raw_corrupt.execute("UPDATE meta_state SET revision = 'oops' WHERE id = 1")
    raw_corrupt.close()
    corrupt_bytes = corrupt_meta_db.read_bytes()
    backup_dir = tmp_path / "rejected_backups"
    backup_dir.mkdir()
    for fn in (
        lambda: open_writer(corrupt_meta_db),
        lambda: open_reader(corrupt_meta_db),
        lambda: backup_database(corrupt_meta_db, backup_dir / "bad.sqlite3"),
    ):
        with pytest.raises(StorageError, match=r"corrupt meta_state\.revision"):
            fn()
    _assert_rejected_db_untouched(corrupt_meta_db, corrupt_bytes)
    assert list(backup_dir.iterdir()) == []


@pytest.mark.parametrize(
    ("ddl", "missing"),
    [
        (
            "DROP TABLE dirty_capabilities; CREATE TABLE dirty_projections(pkg_id INTEGER)",
            "table 'dirty_capabilities'",
        ),
        (
            "DROP TABLE package_projection; CREATE TABLE package_projection(pkg_id INTEGER)",
            r"column 'package_projection\.has_active_observation'",
        ),
        ("DROP INDEX idx_capabilities_consumers", "index 'idx_capabilities_consumers'"),
        (
            "DROP VIEW observations; DROP TABLE observation_facts; "
            "ALTER TABLE observation_checks RENAME TO observations; "
            "ALTER TABLE observations ADD COLUMN fact_json TEXT",
            "table 'observation_checks'",
        ),
        (
            "DROP VIEW observations",
            "view 'observations'",
        ),
        (
            "ALTER TABLE streams ADD COLUMN version_policy TEXT NOT NULL DEFAULT 'latest'",
            r"column 'streams\.version_policy'",
        ),
    ],
)
def test_incompatible_prerelease_layout_is_rejected_before_any_write(
    tmp_path: Path, ddl: str, missing: str
) -> None:
    db = tmp_path / "prerelease.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    open_writer(db, now=50).close()
    with closing(sqlite3.connect(db, autocommit=True)) as raw:
        raw.execute("PRAGMA journal_mode = DELETE")
        raw.executescript(ddl)
    pristine = db.read_bytes()
    for fn in (
        lambda: open_writer(db),
        lambda: open_reader(db),
        lambda: backup_database(db, backup),
    ):
        with pytest.raises(StorageError, match=f"(?:missing|obsolete) {missing}"):
            fn()
    _assert_rejected_db_untouched(db, pristine)
    assert not backup.exists()


def test_write_tx_advances_revision_atomically_and_read_tx_holds_wal_snapshot(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    db_path = tmp_path / "tx.sqlite3"
    writer = open_writer(db_path, now=100)
    reader = open_reader(db_path)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)
        assert read_meta_state(writer).revision == 1

        with write_tx(writer, now=120):
            writer.execute(
                "INSERT INTO packages (pkg_id, stream_id, name) VALUES (1, 'creek', 'openssl')"
            )
            with pytest.raises(StorageError, match="cannot nest write_tx"), write_tx(writer):
                pass
        assert read_meta_state(writer).revision == 2

        # Failed transaction rolls back both row mutations and revision increment,
        # and the same connection recovers cleanly on the next transaction.
        with pytest.raises(RuntimeError, match="simulated failure"), write_tx(writer, now=130):
            writer.execute(
                "INSERT INTO packages (pkg_id, stream_id, name) VALUES (2, 'creek', 'glibc')"
            )
            raise RuntimeError("simulated failure")

        assert read_meta_state(writer).revision == 2
        count = writer.execute("SELECT COUNT(*) FROM packages").fetchone()[0]
        assert count == 1

        # Pin a read_tx snapshot before writer commits pkg_id=2; reader continues seeing
        # revision 2 and 1 package until read_tx exits, without blocking the writer.
        with read_tx(reader):
            assert read_meta_state(reader).revision == 2
            with pytest.raises(StorageError, match="cannot nest read_tx"), read_tx(reader):
                pass

            with write_tx(writer, now=140):
                writer.execute(
                    "INSERT INTO packages (pkg_id, stream_id, name) VALUES (2, 'creek', 'glibc')"
                )

            assert read_meta_state(reader).revision == 2
            assert reader.execute("SELECT COUNT(*) FROM packages").fetchone()[0] == 1

        assert read_meta_state(reader).revision == 3
        assert reader.execute("SELECT COUNT(*) FROM packages").fetchone()[0] == 2
    finally:
        reader.close()
        writer.close()


def test_sync_streams_preserves_target_order_git_head_and_cascades_fts_on_prune(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    db_path = tmp_path / "cascade.sqlite3"
    writer = open_writer(db_path, now=200)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=210)
        meta = read_meta_state(writer)
        assert meta.catalog_digest == shipped_catalog.catalog_digest
        assert meta.revision == 1

        # Re-syncing an unchanged catalog is idempotent: neither revision nor updated_at churns.
        sync_catalog_streams(writer, shipped_catalog, now=215)
        assert read_meta_state(writer).revision == 1

        creek_row = writer.execute(
            "SELECT targets_json, updated_at FROM streams WHERE stream_id = 'creek'"
        ).fetchone()
        assert int(creek_row["updated_at"]) == 210
        assert list(json.loads(creek_row["targets_json"])) == list(
            shipped_catalog.streams["creek"].targets
        )

        # Record a Git commit and populate dependent rows on both 'creek' and '2027' so
        # prune_missing=True must reconcile derived meta_state(dirty_count, next_stale_at).
        with write_tx(writer, now=220):
            writer.execute(
                "UPDATE streams SET git_head_commit = 'abc1234' WHERE stream_id = 'creek'"
            )
            writer.execute(
                "INSERT INTO packages (pkg_id, stream_id, name) VALUES (9, 'creek', 'zlib')"
            )
            writer.execute(
                "INSERT INTO dirty_capabilities (stream_id, capability_name, target_id, queued_at) "
                "VALUES ('creek', 'libz.so.1', 'rva23', 220)"
            )
            writer.execute(
                """
                INSERT INTO package_projection (
                    pkg_id, stream_id, name, name_sort, source_state, build_state,
                    version_state, security_state, eol_state, license_state,
                    yanked_state, requires_state, upstream_requirements_state,
                    min_stale_at, updated_at, summary_json
                ) VALUES (
                    9, 'creek', 'zlib', 'zlib', 'ok', 'succeeded',
                    'current', 'clean', 'active', 'ok', 'ok', 'satisfied',
                    'not_applicable', 5000, 220, '{}'
                )
                """
            )
            writer.execute(
                "INSERT INTO packages (pkg_id, stream_id, name) VALUES (10, '2027', 'openssl')"
            )
            writer.execute(
                """
                INSERT INTO observation_checks (
                    pkg_id, domain, fact_state, check_state, input_fingerprint,
                    attempt_fingerprint, stale_after_sec, last_attempt_at, next_due_at, observed_at
                ) VALUES (10, 'security', 'clean', 'ok', 'fp1', 'fp1', 3600, 220, 3820, 220)
                """
            )
            writer.execute("INSERT INTO observation_facts VALUES (10, 'security', '{}')")
            writer.execute(
                "INSERT INTO package_builds (pkg_id, stream_id, target_id, build_state) "
                "VALUES (10, '2027', 'rva23', 'succeeded')"
            )
            writer.execute(
                "INSERT INTO dirty_capabilities (stream_id, capability_name, target_id, queued_at) "
                "VALUES ('2027', 'libcrypto.so.3', 'rva23', 220)"
            )
            writer.execute(
                """
                INSERT INTO package_projection (
                    pkg_id, stream_id, name, name_sort, source_state, build_state,
                    version_state, security_state, eol_state, license_state,
                    yanked_state, requires_state, upstream_requirements_state,
                    min_stale_at, updated_at, summary_json
                ) VALUES (
                    10, '2027', 'openssl', 'openssl', 'ok', 'succeeded',
                    'current', 'clean', 'active', 'ok', 'ok', 'satisfied',
                    'not_applicable', 3000, 220, '{}'
                )
                """
            )
            writer.execute(
                "INSERT INTO package_fts (rowid, name, subpackages, upstream_id, advisory_ids) "
                "VALUES (10, 'openssl', 'openssl-libs', 'openssl/openssl', '')"
            )
            writer.execute(
                "UPDATE meta_state SET dirty_count = 2, next_stale_at = 3000 WHERE id = 1"
            )

        fts_hits = writer.execute(
            "SELECT rowid FROM package_fts WHERE package_fts MATCH ?", ('"ssl"',)
        ).fetchall()
        assert [int(r[0]) for r in fts_hits] == [10]

        # Re-syncing a filtered catalog with prune_missing=False preserves both creek's
        # git_head_commit and 2027's historical package rows.
        creek_only_catalog = assemble_resolved_catalog(
            MappingProxyType({"creek": shipped_catalog.streams["creek"]}),
            shipped_catalog.packages,
            shipped_catalog.tracks,
            shipped_catalog.track_options,
        )
        sync_catalog_streams(writer, creek_only_catalog, now=230, prune_missing=False)
        head_row = writer.execute(
            "SELECT git_head_commit, updated_at FROM streams WHERE stream_id = 'creek'"
        ).fetchone()
        assert head_row["git_head_commit"] == "abc1234"
        assert int(head_row["updated_at"]) == 210
        assert (
            writer.execute("SELECT COUNT(*) FROM packages WHERE stream_id = '2027'").fetchone()[0]
            == 1
        )

        # Updating non-Git metadata preserves git_head_commit; populated streams cannot be rebound.
        renamed_creek = replace(shipped_catalog.streams["creek"], display_name="openRuyi Dev")
        renamed_catalog = assemble_resolved_catalog(
            MappingProxyType({"creek": renamed_creek}),
            shipped_catalog.packages,
            shipped_catalog.tracks,
            shipped_catalog.track_options,
        )
        sync_catalog_streams(writer, renamed_catalog, now=235, prune_missing=False)
        renamed_row = writer.execute(
            "SELECT display_name, git_head_commit, updated_at FROM streams "
            "WHERE stream_id = 'creek'"
        ).fetchone()
        assert renamed_row["display_name"] == "openRuyi Dev"
        assert renamed_row["git_head_commit"] == "abc1234"
        assert int(renamed_row["updated_at"]) == 235

        rebranched_creek = replace(renamed_creek, git_branch="next-test")
        rebranched_catalog = assemble_resolved_catalog(
            MappingProxyType({"creek": rebranched_creek}),
            shipped_catalog.packages,
            shipped_catalog.tracks,
            shipped_catalog.track_options,
        )
        before = read_meta_state(writer)
        with pytest.raises(StorageError, match="cannot rebind Git source"):
            sync_catalog_streams(writer, rebranched_catalog, now=238, prune_missing=True)
        assert read_meta_state(writer) == before
        assert writer.execute(
            "SELECT git_head_commit FROM streams WHERE stream_id = 'creek'"
        ).fetchone()[0] == "abc1234"

        # Explicit prune_missing=True cascades deletion across relational tables and package_fts,
        # and reconciles derived meta_state(dirty_count, next_stale_at) with surviving creek rows.
        sync_catalog_streams(writer, renamed_catalog, now=240, prune_missing=True)
        for table in ("observation_checks", "observation_facts", "package_builds", "package_fts"):
            remaining = writer.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            assert remaining == 0, f"expected {table} to be empty after cascade"
        for table in ("packages", "package_projection"):
            surviving = [
                int(r[0]) for r in writer.execute(f"SELECT pkg_id FROM {table}").fetchall()
            ]
            assert surviving == [9], f"expected only creek pkg_id=9 in {table}"
        surviving_dirty = [
            str(r[0]) for r in writer.execute("SELECT stream_id FROM dirty_capabilities").fetchall()
        ]
        assert surviving_dirty == ["creek"]
        after_prune = read_meta_state(writer)
        assert after_prune.dirty_count == 1
        assert after_prune.next_stale_at == 5000
    finally:
        writer.close()


def test_backup_database_creates_verified_online_snapshot_without_overwriting(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    db_path = tmp_path / "live.sqlite3"
    backup_path = tmp_path / "backups" / "snap-001.sqlite3"
    backup_path.parent.mkdir()

    writer = open_writer(db_path, now=500)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=510)
        with write_tx(writer, now=520):
            writer.execute(
                "INSERT INTO upstream_evidence ("
                "domain, subject_key, check_state, input_fingerprint, observed_at, checked_at, "
                "stale_after_sec, stale_at, last_attempt_at, next_due_at, evidence_json"
                ") VALUES ("
                "'upstream_version', 'openssl', 'ok', 'fp', 520, 520, "
                '3600, 4120, 520, 4120, \'{"v":"3.5.1"}\''
                ")"
            )

        # Hot backup succeeds while writer still holds an open WAL connection.
        created = backup_database(db_path, backup_path)
        assert created == backup_path.resolve()
        assert writer.execute("PRAGMA journal_mode").fetchone()[0] == "wal"

        snap_reader = open_reader(backup_path)
        try:
            # A snapshot must open without a writable directory for WAL sidecars.
            assert snap_reader.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
            assert list(backup_path.parent.iterdir()) == [backup_path]
            assert read_meta_state(snap_reader) == read_meta_state(writer)
            ev = snap_reader.execute(
                "SELECT evidence_json FROM upstream_evidence "
                "WHERE domain = 'upstream_version' AND subject_key = 'openssl'"
            ).fetchone()
            assert json.loads(ev["evidence_json"]) == {"v": "3.5.1"}
        finally:
            snap_reader.close()

        # Refuses overwriting an existing backup, same-file backup, or a dangling symlink.
        with pytest.raises(StorageError, match="refusing to overwrite"):
            backup_database(db_path, backup_path)
        with pytest.raises(StorageError, match="refusing to overwrite"):
            backup_database(db_path, db_path)
        with pytest.raises(StorageError, match="finite and positive"):
            backup_database(db_path, tmp_path / "backups" / "bad.sqlite3", timeout_sec=0)

        if os.name == "posix":
            dangling = tmp_path / "backups" / "dangling.sqlite3"
            dangling.symlink_to(tmp_path / "nonexistent_target")
            with pytest.raises(StorageError, match="refusing to overwrite"):
                backup_database(db_path, dangling)
    finally:
        writer.close()


def test_sync_streams_rejects_target_arch_rebind_and_uncleaned_target_reenable(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    writer = open_writer(tmp_path / "lookout.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=110)
        creek = shipped_catalog.streams["creek"]

        def _with_creek_targets(targets: dict[str, BuildTarget]) -> ResolvedCatalog:
            updated_creek = replace(creek, targets=MappingProxyType(targets))
            streams = dict(shipped_catalog.streams)
            streams["creek"] = updated_creek
            return assemble_resolved_catalog(
                streams,
                shipped_catalog.packages,
                shipped_catalog.tracks,
                shipped_catalog.track_options,
            )

        # 1. Rebinding an existing target_id to another architecture is rejected even on empty DB.
        rebound_targets = dict(creek.targets)
        rebound_targets["rva23"] = replace(
            creek.targets["rva23"],
            architecture="aarch64",
            repository="arm64",
            label="ARM64",
        )
        rev_before = read_meta_state(writer).revision
        with pytest.raises(StorageError, match="cannot rebind architecture"):
            sync_catalog_streams(writer, _with_creek_targets(rebound_targets), now=120)
        assert read_meta_state(writer).revision == rev_before
        stored_targets = json.loads(
            writer.execute("SELECT targets_json FROM streams WHERE stream_id = 'creek'").fetchone()[
                0
            ]
        )
        assert stored_targets["rva23"]["architecture"] == "riscv64"

        # 2. Retiring rva23 succeeds, but re-enabling rva23 before target cleanup is rejected.
        with write_tx(writer, now=130):
            cur = writer.execute("INSERT INTO packages (stream_id, name) VALUES ('creek', 'hub')")
            assert cur.lastrowid is not None
            pkg_id = int(cur.lastrowid)
            writer.execute(
                "INSERT INTO package_capabilities (pkg_id, stream_id, relation, capability_name, "
                "target_id) VALUES (?, 'creek', 'provides', 'libhub', 'rva23')",
                (pkg_id,),
            )
            writer.execute(
                "INSERT INTO package_builds (pkg_id, stream_id, target_id, build_state) "
                "VALUES (?, 'creek', 'rva23', 'succeeded')",
                (pkg_id,),
            )

        x86_only = _with_creek_targets({"x86_64": creek.targets["x86_64"]})
        sync_catalog_streams(writer, x86_only, now=140)

        rev_after_retire = read_meta_state(writer).revision
        with pytest.raises(StorageError, match="uncleaned target capabilities or builds"):
            sync_catalog_streams(writer, shipped_catalog, now=150)
        assert read_meta_state(writer).revision == rev_after_retire

        # Cleaning only capabilities while stale package_builds rows remain still blocks re-enable.
        with write_tx(writer, now=160):
            writer.execute(
                "DELETE FROM package_capabilities WHERE stream_id = 'creek' AND target_id = 'rva23'"
            )
        rev_after_partial = read_meta_state(writer).revision
        with pytest.raises(StorageError, match="uncleaned target capabilities or builds"):
            sync_catalog_streams(writer, shipped_catalog, now=170)
        assert read_meta_state(writer).revision == rev_after_partial

        # 3. Once retired target capabilities and builds are cleaned, re-enabling rva23 succeeds.
        with write_tx(writer, now=180):
            writer.execute(
                "DELETE FROM package_builds WHERE stream_id = 'creek' AND target_id = 'rva23'"
            )
        sync_catalog_streams(writer, shipped_catalog, now=190)
        restored_targets = json.loads(
            writer.execute("SELECT targets_json FROM streams WHERE stream_id = 'creek'").fetchone()[
                0
            ]
        )
        assert "rva23" in restored_targets
    finally:
        writer.close()
