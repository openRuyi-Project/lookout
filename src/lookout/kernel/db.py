# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""SQLite WAL connection factories, explicit transactions, schema bootstrap, and hot backup."""

import json
import math
import os
import sqlite3
import stat
import tempfile
import time
from collections.abc import Generator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

from lookout.config import ResolvedCatalog, StreamConfig

SCHEMA_VERSION: Final[int] = 1
SQL_CHUNK_SIZE: Final[int] = 500

_REQUIRED_SCHEMA: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        ("table", "meta_state"),
        ("table", "streams"),
        ("table", "packages"),
        ("table", "upstream_evidence"),
        ("table", "observation_checks"),
        ("table", "observation_facts"),
        ("view", "observations"),
        ("table", "package_capabilities"),
        ("table", "dirty_capabilities"),
        ("table", "package_projection"),
        ("table", "package_builds"),
        ("table", "package_fts"),
        ("index", "idx_capabilities_providers"),
        ("index", "idx_capabilities_consumers"),
        ("index", "idx_capabilities_pkg"),
    }
)

# Keep fixed-width filter columns ahead of trailing variable-length JSON payloads
# on standard ROWID tables to minimize B-tree overflow and metadata scan offsets.
_SCHEMA_STATEMENTS: Final[tuple[str, ...]] = (
    """
    CREATE TABLE meta_state (
        id              INTEGER PRIMARY KEY CHECK (id = 1),
        schema_version  INTEGER NOT NULL,
        revision        INTEGER NOT NULL CHECK (revision >= 0),
        catalog_digest  TEXT NOT NULL,
        next_stale_at   INTEGER,
        dirty_count     INTEGER NOT NULL DEFAULT 0 CHECK (dirty_count >= 0),
        updated_at      INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE streams (
        stream_id           TEXT PRIMARY KEY,
        display_name        TEXT NOT NULL,
        version_policy      TEXT NOT NULL CHECK (version_policy IN ('latest', 'same_minor')),
        git_repo_url        TEXT NOT NULL,
        git_branch          TEXT NOT NULL,
        git_head_commit     TEXT,
        obs_api_url         TEXT NOT NULL,
        obs_project         TEXT NOT NULL,
        obs_web_url         TEXT,
        stream_fingerprint  TEXT NOT NULL,
        updated_at          INTEGER NOT NULL,
        targets_json        TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE packages (
        pkg_id              INTEGER PRIMARY KEY,
        stream_id           TEXT NOT NULL REFERENCES streams(stream_id) ON DELETE CASCADE,
        name                TEXT NOT NULL,
        has_bundled_vendor  INTEGER NOT NULL DEFAULT 0 CHECK (has_bundled_vendor IN (0, 1)),
        buildsystem         TEXT,
        spec_commit         TEXT,
        packaged_version    TEXT,
        packaged_release    TEXT,
        UNIQUE (stream_id, name)
    )
    """,
    """
    CREATE TABLE upstream_evidence (
        domain              TEXT NOT NULL,
        subject_key         TEXT NOT NULL,
        check_state         TEXT NOT NULL CHECK (check_state IN ('ok', 'degraded', 'error')),
        input_fingerprint   TEXT NOT NULL,
        observed_at         INTEGER,
        checked_at          INTEGER,
        stale_after_sec     INTEGER NOT NULL CHECK (stale_after_sec > 0),
        stale_at            INTEGER,
        last_attempt_at     INTEGER NOT NULL,
        failure_count       INTEGER NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
        next_due_at         INTEGER NOT NULL,
        etag                TEXT,
        last_error          TEXT,
        evidence_json       TEXT,
        PRIMARY KEY (domain, subject_key)
    )
    """,
    "CREATE INDEX idx_upstream_evidence_due ON upstream_evidence (domain, next_due_at)",
    # Heartbeats advance deadlines without dirtying pages holding immutable fact payloads.
    """
    CREATE TABLE observation_checks (
        pkg_id              INTEGER NOT NULL REFERENCES packages(pkg_id) ON DELETE CASCADE,
        domain              TEXT NOT NULL,
        fact_state          TEXT NOT NULL,
        check_state         TEXT NOT NULL CHECK (
                                check_state IN (
                                    'ok', 'degraded', 'error', 'untracked', 'not_applicable'
                                )
                            ),
        input_fingerprint   TEXT NOT NULL,
        attempt_fingerprint TEXT NOT NULL,
        observed_at         INTEGER,
        checked_at          INTEGER,
        stale_after_sec     INTEGER NOT NULL CHECK (stale_after_sec >= 0),
        stale_at            INTEGER,
        last_attempt_at     INTEGER NOT NULL,
        failure_count       INTEGER NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
        next_due_at         INTEGER NOT NULL,
        last_error          TEXT,
        PRIMARY KEY (pkg_id, domain)
    )
    """,
    "CREATE INDEX idx_observations_due ON observation_checks (domain, next_due_at)",
    """
    CREATE TABLE observation_facts (
        pkg_id       INTEGER NOT NULL,
        domain       TEXT NOT NULL,
        fact_json    TEXT NOT NULL,
        PRIMARY KEY (pkg_id, domain),
        FOREIGN KEY (pkg_id, domain) REFERENCES observation_checks(pkg_id, domain) ON DELETE CASCADE
    )
    """,
    """
    CREATE VIEW observations AS
    SELECT c.*, f.fact_json FROM observation_checks AS c
    LEFT JOIN observation_facts AS f USING (pkg_id, domain)
    """,
    """
    CREATE TABLE package_capabilities (
        stream_id           TEXT NOT NULL REFERENCES streams(stream_id) ON DELETE CASCADE,
        target_id           TEXT NOT NULL,
        capability_name     TEXT NOT NULL,
        pkg_id              INTEGER NOT NULL REFERENCES packages(pkg_id) ON DELETE CASCADE,
        relation            TEXT NOT NULL CHECK (
                                relation IN ('provides', 'requires_build', 'requires_run')
                            ),
        version_constraint  TEXT
    )
    """,
    (
        "CREATE INDEX idx_capabilities_providers "
        "ON package_capabilities (stream_id, capability_name, target_id, pkg_id) "
        "WHERE relation = 'provides'"
    ),
    (
        "CREATE INDEX idx_capabilities_consumers "
        "ON package_capabilities (stream_id, capability_name, target_id, pkg_id, relation) "
        "WHERE relation IN ('requires_build', 'requires_run')"
    ),
    (
        "CREATE INDEX idx_capabilities_pkg "
        "ON package_capabilities (pkg_id, relation, stream_id, capability_name, target_id)"
    ),
    """
    CREATE TABLE dirty_capabilities (
        stream_id       TEXT NOT NULL REFERENCES streams(stream_id) ON DELETE CASCADE,
        capability_name TEXT NOT NULL,
        target_id       TEXT NOT NULL,
        cursor_pkg_id   INTEGER NOT NULL DEFAULT 0 CHECK (cursor_pkg_id >= 0),
        replay_required INTEGER NOT NULL DEFAULT 0 CHECK (replay_required IN (0, 1)),
        queued_at       INTEGER NOT NULL,
        PRIMARY KEY (stream_id, capability_name, target_id)
    )
    """,
    """
    CREATE TABLE package_projection (
        pkg_id              INTEGER PRIMARY KEY REFERENCES packages(pkg_id) ON DELETE CASCADE,
        stream_id           TEXT NOT NULL,
        name                TEXT NOT NULL,
        name_sort           TEXT NOT NULL,
        buildsystem         TEXT NOT NULL DEFAULT 'unknown',
        source_state        TEXT NOT NULL,
        build_state         TEXT NOT NULL,
        version_state       TEXT NOT NULL,
        security_state      TEXT NOT NULL,
        eol_state           TEXT NOT NULL,
        license_state       TEXT NOT NULL,
        yanked_state        TEXT NOT NULL,
        requires_state      TEXT NOT NULL,
        reverse_dep_count   INTEGER NOT NULL DEFAULT 0 CHECK (reverse_dep_count >= 0),
        has_active_observation INTEGER NOT NULL DEFAULT 0 CHECK (has_active_observation IN (0, 1)),
        has_check_error     INTEGER NOT NULL DEFAULT 0 CHECK (has_check_error IN (0, 1)),
        min_stale_at        INTEGER,
        updated_at          INTEGER NOT NULL,
        summary_json        TEXT NOT NULL
    )
    """,
    "CREATE INDEX idx_proj_stream_sort ON package_projection (stream_id, name_sort)",
    (
        "CREATE INDEX idx_proj_stream_impact "
        "ON package_projection (stream_id, reverse_dep_count DESC, name_sort)"
    ),
    "CREATE INDEX idx_proj_source ON package_projection (stream_id, source_state)",
    "CREATE INDEX idx_proj_build ON package_projection (stream_id, build_state)",
    "CREATE INDEX idx_proj_version ON package_projection (stream_id, version_state)",
    "CREATE INDEX idx_proj_security ON package_projection (stream_id, security_state)",
    "CREATE INDEX idx_proj_eol ON package_projection (stream_id, eol_state)",
    "CREATE INDEX idx_proj_license ON package_projection (stream_id, license_state)",
    "CREATE INDEX idx_proj_yanked ON package_projection (stream_id, yanked_state)",
    "CREATE INDEX idx_proj_requires ON package_projection (stream_id, requires_state)",
    "CREATE INDEX idx_proj_buildsystem ON package_projection (stream_id, buildsystem)",
    (
        "CREATE INDEX idx_proj_check ON package_projection "
        "(stream_id, has_check_error, has_active_observation, min_stale_at)"
    ),
    "CREATE INDEX idx_proj_stale ON package_projection (stream_id, min_stale_at)",
    """
    CREATE TABLE package_builds (
        pkg_id      INTEGER NOT NULL REFERENCES packages(pkg_id) ON DELETE CASCADE,
        stream_id   TEXT NOT NULL,
        target_id   TEXT NOT NULL,
        build_state TEXT NOT NULL,
        PRIMARY KEY (pkg_id, target_id)
    )
    """,
    ("CREATE INDEX idx_package_builds_facet ON package_builds (stream_id, target_id, build_state)"),
    """
    CREATE VIRTUAL TABLE package_fts USING fts5(
        name,
        subpackages,
        upstream_id,
        advisory_ids,
        tokenize='trigram case_sensitive 0'
    )
    """,
    # FTS5 virtual tables cannot declare FOREIGN KEY ON DELETE CASCADE; keep rowids aligned
    # so freed package rowids never collide or surface deleted search tokens.
    """
    CREATE TRIGGER trg_packages_fts_delete
    AFTER DELETE ON packages
    BEGIN
        DELETE FROM package_fts WHERE rowid = OLD.pkg_id;
    END
    """,
)


class StorageError(RuntimeError):
    """Raised when SQLite storage invariants, schema versions, or backups fail."""


@dataclass(frozen=True, slots=True)
class MetaState:
    """Singleton database clock, catalog digest, and pending capability-invalidation count."""

    schema_version: int
    revision: int
    catalog_digest: str
    next_stale_at: int | None
    dirty_count: int
    updated_at: int


def now_sec(now: int | None) -> int:
    """Resolve an explicit Unix timestamp in seconds or sample the wall clock."""
    return int(time.time()) if now is None else now


def require_token(value: str, field_name: str) -> str:
    """Return trimmed non-empty text without embedded null bytes or raise StorageError."""
    cleaned = value.strip()
    if not cleaned or "\x00" in cleaned:
        raise StorageError(f"{field_name} must be a non-empty string without null characters")
    return cleaned


def clean_optional_text(value: str | None, field_name: str) -> str | None:
    """Normalize optional text fields via require_token when non-None."""
    if value is None:
        return None
    return require_token(value, field_name)


def parse_finite_json_float(token: str) -> float:
    """Decode a JSON float literal and reject values overflowing IEEE-754 finite range."""
    value = float(token)
    if not math.isfinite(value):
        raise StorageError(f"JSON number out of finite float range: {token!r}")
    return value


def reject_nonfinite_json(constant: str) -> Any:
    """Reject NaN and Infinity constants while validating JSON payloads."""
    raise StorageError(f"JSON payload must not contain {constant}")


def validate_json_text(raw: str, field_name: str, *, require_object: bool) -> str:
    """Verify UTF-8 JSON syntax, finite numbers, and optional top-level object shape."""
    if "\x00" in raw:
        raise StorageError(f"{field_name} must not contain null characters")
    try:
        parsed = json.loads(
            raw,
            parse_float=parse_finite_json_float,
            parse_constant=reject_nonfinite_json,
        )
    except json.JSONDecodeError as err:
        raise StorageError(f"{field_name} must be valid JSON: {err}") from err
    if require_object and not isinstance(parsed, dict):
        raise StorageError(f"{field_name} must decode to a JSON object")
    return raw


def _validate_db_path(path: Path) -> Path:
    if "\x00" in str(path):
        raise StorageError(f"{path!r}: database path must not contain null characters")
    return path


def _connect_uri(path: Path, mode: str, *, timeout: float) -> sqlite3.Connection:
    # CPython 3.12+ autocommit=False opens an implicit DEFERRED transaction on connect,
    # blocking WAL mode switches and causing lock-upgrade SQLITE_BUSY; autocommit=True
    # delegates transaction boundaries strictly to explicit BEGIN / COMMIT SQL.
    uri = f"{path.resolve().as_uri()}?mode={mode}"
    conn = sqlite3.connect(uri, uri=True, timeout=timeout, autocommit=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA trusted_schema = OFF")
    return conn


def _inspect_database_state(conn: sqlite3.Connection, db_path: Path) -> bool:
    version_row = conn.execute("PRAGMA user_version").fetchone()
    raw_version = version_row[0] if version_row is not None else 0
    if not isinstance(raw_version, int) or isinstance(raw_version, bool):
        raise StorageError(f"{db_path}: corrupt PRAGMA user_version {raw_version!r}")
    if raw_version == 0:
        existing = conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') "
            "AND name NOT GLOB 'sqlite_*' LIMIT 1"
        ).fetchone()
        if existing is not None:
            raise StorageError(
                f"{db_path}: unversioned database already contains table {existing[0]!r}"
            )
        return False
    if raw_version != SCHEMA_VERSION:
        raise StorageError(
            f"{db_path}: unsupported schema version {raw_version} (expected {SCHEMA_VERSION})"
        )
    meta = read_meta_state(conn)
    if meta.schema_version != SCHEMA_VERSION:
        raise StorageError(f"{db_path}: missing or mismatched meta_state singleton row")
    present = {(row[0], row[1]) for row in conn.execute("SELECT type, name FROM sqlite_master")}
    if missing := _REQUIRED_SCHEMA - present:
        kind, name = min(missing)
        raise StorageError(
            f"{db_path}: incompatible schema v{SCHEMA_VERSION} layout "
            f"(missing {kind} {name!r}); recreate database"
        )
    _verify_required_columns(conn, db_path)
    return True


def _verify_required_columns(conn: sqlite3.Connection, db_path: Path) -> None:
    for table, column in (
        ("package_projection", "has_active_observation"),
        ("observation_checks", "attempt_fingerprint"),
        ("observation_facts", "fact_json"),
    ):
        present = {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in present:
            raise StorageError(
                f"{db_path}: incompatible schema v{SCHEMA_VERSION} layout "
                f"(missing column '{table}.{column}'); recreate database"
            )


def _verify_initialized_schema(conn: sqlite3.Connection, db_path: Path) -> None:
    if not _inspect_database_state(conn, db_path):
        raise StorageError(f"{db_path}: unsupported schema version 0 (expected {SCHEMA_VERSION})")


def _bootstrap_schema(conn: sqlite3.Connection, db_path: Path, ts: int) -> None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        if not _inspect_database_state(conn, db_path):
            for stmt in _SCHEMA_STATEMENTS:
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO meta_state ("
                "id, schema_version, revision, catalog_digest, "
                "next_stale_at, dirty_count, updated_at"
                ") VALUES (1, ?, 0, '', NULL, 0, ?)",
                (SCHEMA_VERSION, ts),
            )
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _stat_or_none(path: Path, *, follow_symlinks: bool = True) -> os.stat_result | None:
    # Avoid Path.exists(), which swallows non-ENOENT OSError such as ELOOP or EACCES.
    try:
        return path.stat() if follow_symlinks else path.lstat()
    except FileNotFoundError:
        return None


def _optimize_on_open(conn: sqlite3.Connection) -> None:
    # Include tables this connection has not queried, with SQLite's temporary ANALYZE limit.
    timeout = int(conn.execute("PRAGMA busy_timeout").fetchone()[0])
    conn.execute("PRAGMA busy_timeout = 0")
    try:
        conn.execute("PRAGMA optimize = 0x10012")
    except sqlite3.OperationalError as err:
        if (err.sqlite_errorcode & 0xFF) not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise
    finally:
        conn.execute(f"PRAGMA busy_timeout = {timeout}")


def open_writer(db_path: Path, *, now: int | None = None) -> sqlite3.Connection:
    """Open or initialize the single-writer WAL SQLite connection."""
    clean_path = _validate_db_path(db_path)
    ts = now_sec(now)
    try:
        clean_path.parent.mkdir(parents=True, exist_ok=True)
        existing_stat = _stat_or_none(clean_path)
        if existing_stat is not None and not stat.S_ISREG(existing_stat.st_mode):
            raise StorageError(f"{clean_path}: expected a regular file")
        conn = _connect_uri(clean_path, "rwc", timeout=5.0)
    except (OSError, sqlite3.Error) as err:
        raise StorageError(f"{clean_path}: cannot open writer database: {err}") from err

    try:
        # Clock-only projection writes require SQLite JSON; never change plans mid-batch.
        conn.execute("SELECT json_extract(json_set('{}', '$.a', 1), '$.a')")
        # Verify ownership and schema compatibility before WAL mode mutates page 1 on disk.
        initialized = _inspect_database_state(conn, clean_path)
        mode_row = conn.execute("PRAGMA journal_mode = WAL").fetchone()
        if mode_row is None or str(mode_row[0]).lower() != "wal":
            raise StorageError(f"{clean_path}: failed to enable WAL journal mode")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA wal_autocheckpoint = 1000")
        conn.execute("PRAGMA temp_store = MEMORY")
        if initialized:
            _optimize_on_open(conn)
        else:
            _bootstrap_schema(conn, clean_path, ts)
    except BaseException as err:
        conn.close()
        if isinstance(err, StorageError):
            raise
        if isinstance(err, sqlite3.Error):
            raise StorageError(f"{clean_path}: writer initialization failed: {err}") from err
        raise
    return conn


def open_reader(db_path: Path) -> sqlite3.Connection:
    """Open an engine-enforced read-only SQLite connection against an existing WAL database."""
    clean_path = _validate_db_path(db_path)
    try:
        conn = _connect_uri(clean_path, "ro", timeout=2.0)
    except (OSError, sqlite3.Error) as err:
        raise StorageError(f"{clean_path}: cannot open reader database: {err}") from err

    try:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA mmap_size = 268435456")
        conn.execute("PRAGMA cache_size = -65536")
        conn.execute("PRAGMA temp_store = MEMORY")
        _verify_initialized_schema(conn, clean_path)
    except BaseException as err:
        conn.close()
        if isinstance(err, StorageError):
            raise
        if isinstance(err, sqlite3.Error):
            raise StorageError(f"{clean_path}: reader initialization failed: {err}") from err
        raise
    return conn


@contextmanager
def write_tx(
    conn: sqlite3.Connection,
    *,
    now: int | None = None,
) -> Generator[sqlite3.Connection]:
    """Run an explicit BEGIN IMMEDIATE write transaction and advance meta_state.revision."""
    if conn.in_transaction:
        raise StorageError("cannot nest write_tx inside an active SQLite transaction")
    ts = now_sec(now)
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.Error as err:
        raise StorageError(f"cannot begin write transaction: {err}") from err

    try:
        yield conn
        cur = conn.execute(
            "UPDATE meta_state SET revision = revision + 1, updated_at = ? WHERE id = 1",
            (ts,),
        )
        if cur.rowcount != 1:
            raise StorageError("meta_state singleton row is missing during commit")
        conn.execute("COMMIT")
    except BaseException as err:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        if isinstance(err, StorageError):
            raise
        if isinstance(err, sqlite3.Error):
            raise StorageError(f"write transaction failed: {err}") from err
        raise


@contextmanager
def read_tx(conn: sqlite3.Connection) -> Generator[sqlite3.Connection]:
    """Pin multiple read queries to one consistent WAL point-in-time snapshot."""
    if conn.in_transaction:
        raise StorageError("cannot nest read_tx inside an active SQLite transaction")
    try:
        conn.execute("BEGIN DEFERRED")
    except sqlite3.Error as err:
        raise StorageError(f"cannot begin read transaction: {err}") from err

    try:
        yield conn
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")


def _require_meta_int(row: sqlite3.Row, column: str, *, min_value: int | None = None) -> int:
    value = row[column]
    if not isinstance(value, int) or isinstance(value, bool):
        raise StorageError(f"corrupt meta_state.{column}: expected integer, got {value!r}")
    if min_value is not None and value < min_value:
        raise StorageError(f"corrupt meta_state.{column}: {value} < {min_value}")
    return value


def read_meta_state(conn: sqlite3.Connection) -> MetaState:
    """Read and validate the singleton meta_state row in O(1)."""
    try:
        row = conn.execute(
            "SELECT schema_version, revision, catalog_digest, "
            "next_stale_at, dirty_count, updated_at "
            "FROM meta_state WHERE id = 1"
        ).fetchone()
    except sqlite3.Error as err:
        raise StorageError(f"cannot read meta_state: {err}") from err
    if row is None:
        raise StorageError("meta_state singleton row is missing")
    digest = row["catalog_digest"]
    if not isinstance(digest, str):
        raise StorageError(f"corrupt meta_state.catalog_digest: expected text, got {digest!r}")
    raw_stale = row["next_stale_at"]
    if raw_stale is not None and (not isinstance(raw_stale, int) or isinstance(raw_stale, bool)):
        raise StorageError(
            f"corrupt meta_state.next_stale_at: expected integer or NULL, got {raw_stale!r}"
        )
    return MetaState(
        schema_version=_require_meta_int(row, "schema_version", min_value=1),
        revision=_require_meta_int(row, "revision", min_value=0),
        catalog_digest=digest,
        next_stale_at=raw_stale,
        dirty_count=_require_meta_int(row, "dirty_count", min_value=0),
        updated_at=_require_meta_int(row, "updated_at"),
    )


def _encode_targets_json(stream: StreamConfig) -> str:
    # Preserve target declaration order without sort_keys so UI column order survives round-trip.
    payload = {tid: asdict(target) for tid, target in stream.targets.items()}
    return json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _streams_already_synced(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    *,
    prune_missing: bool,
) -> bool:
    if read_meta_state(conn).catalog_digest != catalog.catalog_digest:
        return False
    try:
        rows = conn.execute("SELECT stream_id, stream_fingerprint FROM streams").fetchall()
    except sqlite3.Error as err:
        raise StorageError(f"cannot read streams: {err}") from err
    existing = {str(row["stream_id"]): str(row["stream_fingerprint"]) for row in rows}
    if any(existing.get(sid) != stream.fingerprint for sid, stream in catalog.streams.items()):
        return False
    return not (prune_missing and (existing.keys() - catalog.streams.keys()))


def _verify_stream_target_transitions(conn: sqlite3.Connection, stream: StreamConfig) -> None:
    row = conn.execute(
        "SELECT targets_json FROM streams WHERE stream_id = ?",
        (stream.stream_id,),
    ).fetchone()
    if row is None:
        return
    previous = json.loads(str(row[0]))
    for tid, target in stream.targets.items():
        if tid in previous:
            prev_arch = previous[tid].get("architecture")
            if prev_arch != target.architecture:
                raise StorageError(
                    f"target_id {tid!r} on stream {stream.stream_id!r} cannot rebind "
                    f"architecture from {prev_arch!r} to {target.architecture!r}"
                )
            continue
        has_stale_rows = (
            conn.execute(
                "SELECT 1 FROM package_capabilities WHERE stream_id = ? AND target_id = ? LIMIT 1",
                (stream.stream_id, tid),
            ).fetchone()
            is not None
            or conn.execute(
                "SELECT 1 FROM package_builds WHERE stream_id = ? AND target_id = ? LIMIT 1",
                (stream.stream_id, tid),
            ).fetchone()
            is not None
        )
        if has_stale_rows:
            raise StorageError(
                f"cannot enable target_id {tid!r} on stream {stream.stream_id!r} while uncleaned "
                f"target capabilities or builds remain; complete target cleanup first"
            )


def sync_catalog_streams(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    *,
    now: int | None = None,
    prune_missing: bool = False,
) -> None:
    """Reconcile active catalog streams idempotently without dropping disabled stream history."""
    if _streams_already_synced(conn, catalog, prune_missing=prune_missing):
        return
    ts = now_sec(now)
    with write_tx(conn, now=ts):
        for stream in catalog.streams.values():
            _verify_stream_target_transitions(conn, stream)
            conn.execute(
                """
                INSERT INTO streams (
                    stream_id, display_name, version_policy, git_repo_url, git_branch,
                    obs_api_url, obs_project, obs_web_url, stream_fingerprint,
                    updated_at, targets_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(stream_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    version_policy = excluded.version_policy,
                    git_repo_url = excluded.git_repo_url,
                    git_branch = excluded.git_branch,
                    git_head_commit = CASE
                        WHEN streams.git_repo_url = excluded.git_repo_url
                         AND streams.git_branch = excluded.git_branch
                        THEN streams.git_head_commit
                        ELSE NULL
                    END,
                    obs_api_url = excluded.obs_api_url,
                    obs_project = excluded.obs_project,
                    obs_web_url = excluded.obs_web_url,
                    stream_fingerprint = excluded.stream_fingerprint,
                    updated_at = excluded.updated_at,
                    targets_json = excluded.targets_json
                WHERE streams.stream_fingerprint != excluded.stream_fingerprint
                """,
                (
                    stream.stream_id,
                    stream.display_name,
                    stream.version_policy,
                    stream.git_repo_url,
                    stream.git_branch,
                    stream.obs_api_url,
                    stream.obs_project,
                    stream.obs_web_url,
                    stream.fingerprint,
                    ts,
                    _encode_targets_json(stream),
                ),
            )
        pruned_rows = 0
        if prune_missing:
            if catalog.streams:
                placeholders = ",".join("?" for _ in catalog.streams)
                cur = conn.execute(
                    f"DELETE FROM streams WHERE stream_id NOT IN ({placeholders})",
                    tuple(catalog.streams.keys()),
                )
            else:
                cur = conn.execute("DELETE FROM streams")
            pruned_rows = cur.rowcount
        conn.execute(
            "UPDATE meta_state SET catalog_digest = ? WHERE id = 1",
            (catalog.catalog_digest,),
        )
        if pruned_rows > 0:
            reconcile_meta_watermarks(conn)


def reconcile_meta_watermarks(conn: sqlite3.Connection) -> None:
    """Recompute derived dirty_count (pending capability events) and next_stale_at watermarks."""
    conn.execute(
        """
        UPDATE meta_state
        SET dirty_count = (SELECT COUNT(*) FROM dirty_capabilities),
            next_stale_at = (
                SELECT MIN(stream_min)
                FROM (
                    SELECT (
                        SELECT MIN(p.min_stale_at)
                        FROM package_projection AS p
                        WHERE p.stream_id = s.stream_id AND p.min_stale_at IS NOT NULL
                    ) AS stream_min
                    FROM streams AS s
                )
            )
        WHERE id = 1
        """
    )


def _fsync_dir(directory: Path) -> None:
    if hasattr(os, "O_DIRECTORY"):
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def _prepare_backup_paths(source_path: Path, output_path: Path) -> tuple[Path, Path]:
    src = _validate_db_path(source_path).resolve()
    raw_out = _validate_db_path(output_path).absolute()
    try:
        # Check lstat before resolving leaf symlinks so even a dangling output link is rejected.
        if _stat_or_none(raw_out, follow_symlinks=False) is not None:
            raise StorageError(f"{output_path}: refusing to overwrite existing backup path")
        parent_stat = _stat_or_none(raw_out.parent)
        if parent_stat is None or not stat.S_ISDIR(parent_stat.st_mode):
            raise StorageError(f"{output_path}: backup parent directory does not exist")
        src_stat = _stat_or_none(src)
        if src_stat is None or not stat.S_ISREG(src_stat.st_mode):
            raise StorageError(f"{source_path}: source database does not exist")
    except OSError as err:
        raise StorageError(f"{output_path}: cannot inspect backup paths: {err}") from err
    return src, raw_out.parent.resolve() / raw_out.name


def backup_database(
    source_path: Path,
    output_path: Path,
    *,
    timeout_sec: float = 30.0,
) -> Path:
    """Create an online, integrity-checked, non-overwriting SQLite snapshot backup."""
    if not math.isfinite(timeout_sec) or timeout_sec <= 0:
        raise StorageError("backup timeout_sec must be finite and positive")
    src, dst = _prepare_backup_paths(source_path, output_path)
    deadline = time.monotonic() + timeout_sec

    def check_deadline(*_args: object) -> None:
        if time.monotonic() >= deadline:
            raise StorageError(f"{output_path}: backup exceeded {timeout_sec}s deadline")

    tmp: Path | None = None
    try:
        with closing(_connect_uri(src, "ro", timeout=min(5.0, timeout_sec))) as source:
            _verify_initialized_schema(source, src)
            fd, tmp_name = tempfile.mkstemp(prefix=".snapshot-", suffix=".tmp", dir=dst.parent)
            os.close(fd)
            tmp = Path(tmp_name)
            with closing(sqlite3.connect(tmp, autocommit=True)) as target:
                target.row_factory = sqlite3.Row
                target.execute("PRAGMA trusted_schema = OFF")
                source.backup(target, pages=256, progress=check_deadline, sleep=0.01)
                target.set_progress_handler(
                    lambda: int(time.monotonic() >= deadline),
                    1000,
                )
                integrity_rows = target.execute("PRAGMA integrity_check").fetchall()
                if [str(row[0]) for row in integrity_rows] != ["ok"]:
                    raise StorageError(f"{output_path}: backup integrity_check failed")
                target.set_progress_handler(None, 0)
                _verify_initialized_schema(target, tmp)
        check_deadline()
        with tmp.open("rb") as stream:
            os.fsync(stream.fileno())
        # os.link publishes atomically and fails with FileExistsError if a concurrent writer won.
        os.link(tmp, dst)
        tmp.unlink()
        tmp = None
        _fsync_dir(dst.parent)
        return dst
    except BaseException as err:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
        if isinstance(err, StorageError):
            raise
        if isinstance(err, (OSError, sqlite3.Error)):
            raise StorageError(f"{output_path}: backup failed: {err}") from err
        raise
