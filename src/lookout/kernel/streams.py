# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Reconcile stream configuration and build target identities against the live inventory."""

import json
import sqlite3
from dataclasses import asdict

from lookout.config import ResolvedCatalog, StreamConfig
from lookout.kernel.db import (
    StorageError,
    now_sec,
    read_meta_state,
    reconcile_meta_watermarks,
    write_tx,
)
from lookout.kernel.dependency import enqueue_dirty_capabilities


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


def _stored_targets(
    conn: sqlite3.Connection, stream: StreamConfig
) -> tuple[bool, dict[str, dict[str, str]]]:
    row = conn.execute(
        "SELECT git_repo_url, git_branch, obs_api_url, obs_project, targets_json "
        "FROM streams WHERE stream_id = ?",
        (stream.stream_id,),
    ).fetchone()
    if row is None:
        return False, {}
    # A hot-reloaded reader can see a new source before the first writer does.
    source = row["git_repo_url"], row["git_branch"]
    if source != (stream.git_repo_url, stream.git_branch) and conn.execute(
        "SELECT 1 FROM packages WHERE stream_id = ? LIMIT 1", (stream.stream_id,)
    ).fetchone():
        raise StorageError(f"{stream.stream_id!r}: cannot rebind Git source; use a new stream_id")
    same_service = (
        row["obs_api_url"].rstrip("/") == stream.obs_api_url.rstrip("/")
        and row["obs_project"] == stream.obs_project
    )
    try:
        return same_service, json.loads(row["targets_json"])
    except json.JSONDecodeError as exc:
        raise StorageError(f"invalid targets for {stream.stream_id!r}") from exc


def _matching_targets(
    stream: StreamConfig, same_service: bool, previous: dict[str, dict[str, str]]
) -> set[str]:
    return {
        tid
        for tid, target in stream.targets.items()
        if same_service
        and tid in previous
        and previous[tid]["repository"] == target.repository
        and previous[tid]["architecture"] == target.architecture
    }


def bound_build_targets(conn: sqlite3.Connection, stream: StreamConfig) -> set[str]:
    """A reloaded catalog may precede the writer's stream reconciliation."""
    return _matching_targets(stream, *_stored_targets(conn, stream))


def _reconcile_stream_targets(conn: sqlite3.Connection, stream: StreamConfig, ts: int) -> None:
    same_service, previous = _stored_targets(conn, stream)
    if not previous:
        return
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

    # Retain historical OBS facts. Only current matrix cells and facet buckets lose their binding.
    matched = _matching_targets(stream, same_service, previous)
    for tid in (previous.keys() & stream.targets.keys()) - matched:
        _invalidate_build_target(conn, stream.stream_id, tid, ts)


def _invalidate_build_target(conn: sqlite3.Connection, stream_id: str, tid: str, ts: int) -> None:
    # A lost provider build changes dependency inputs even before the next OBS poll.
    edges = {
        (stream_id, r[0], tid)
        for r in conn.execute(
            """
            SELECT DISTINCT c.capability_name
            FROM package_builds AS b JOIN package_capabilities AS c
              ON c.pkg_id = b.pkg_id AND c.target_id = b.target_id
            WHERE b.stream_id = ? AND b.target_id = ? AND c.relation = 'provides'
            """,
            (stream_id, tid),
        )
    }
    enqueue_dirty_capabilities(conn, edges, ts)
    conn.execute(
        """
        UPDATE package_projection SET summary_json = json_remove(summary_json, ?)
        WHERE pkg_id IN (
            SELECT pkg_id FROM package_builds WHERE stream_id = ? AND target_id = ?
        )
        """,
        (f'$.targets."{tid}"', stream_id, tid),
    )
    conn.execute(
        "DELETE FROM package_builds WHERE stream_id = ? AND target_id = ?",
        (stream_id, tid),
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
            _reconcile_stream_targets(conn, stream, ts)
            conn.execute(
                """
                INSERT INTO streams (
                    stream_id, display_name, git_repo_url, git_branch,
                    obs_api_url, obs_project, obs_web_url, stream_fingerprint,
                    updated_at, targets_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(stream_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    git_repo_url = excluded.git_repo_url,
                    git_branch = excluded.git_branch,
                    git_head_commit = CASE
                        WHEN streams.git_repo_url = excluded.git_repo_url
                         AND streams.git_branch = excluded.git_branch
                        THEN streams.git_head_commit
                        ELSE NULL
                    END,
                    spec_catalog_digest = NULL,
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
        if prune_missing:
            if catalog.streams:
                placeholders = ",".join("?" for _ in catalog.streams)
                conn.execute(
                    f"DELETE FROM streams WHERE stream_id NOT IN ({placeholders})",
                    tuple(catalog.streams.keys()),
                )
            else:
                conn.execute("DELETE FROM streams")
        conn.execute(
            "UPDATE meta_state SET catalog_digest = ? WHERE id = 1",
            (catalog.catalog_digest,),
        )
        reconcile_meta_watermarks(conn)
