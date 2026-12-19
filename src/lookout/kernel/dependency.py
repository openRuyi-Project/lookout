# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Capability degree invariants, non-starving cursor fan-out, and dependency due scheduling."""

import sqlite3
from collections.abc import Sequence
from itertools import batched, chain
from typing import Final

from lookout.kernel.db import (
    SQL_CHUNK_SIZE,
    StorageError,
    now_sec,
    reconcile_meta_watermarks,
    require_token,
    write_tx,
)

type CapabilityEdge = tuple[str, str, str]

FANOUT_INLINE_LIMIT: Final[int] = 64
DIRTY_DRAIN_BATCH_SIZE: Final[int] = 500


def collect_package_capabilities(
    conn: sqlite3.Connection,
    pkg_ids: Sequence[int],
    changed_provides: set[CapabilityEdge],
    changed_requires: set[CapabilityEdge] | None = None,
) -> None:
    """Collect provides and optional requires edges for pkg_ids via covering index."""
    relation_filter = " AND relation = 'provides'" if changed_requires is None else ""
    for chunk in batched(pkg_ids, SQL_CHUNK_SIZE, strict=False):
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"SELECT relation, stream_id, capability_name, target_id "
            f"FROM package_capabilities WHERE pkg_id IN ({placeholders}){relation_filter}",
            chunk,
        )
        for row in rows:
            tid = str(row["target_id"])
            edge = (str(row["stream_id"]), str(row["capability_name"]), tid)
            if str(row["relation"]) == "provides":
                changed_provides.add(edge)
            elif changed_requires is not None:
                changed_requires.add(edge)


def query_reverse_dep_counts(
    conn: sqlite3.Connection,
    chunk_ids: Sequence[int],
) -> dict[int, int]:
    """Count distinct external consumer packages requiring any capability provided by chunk_ids."""
    placeholders = ",".join("?" for _ in chunk_ids)
    return {
        int(row[0]): int(row[1])
        for row in conn.execute(
            f"""
            SELECT prov.pkg_id, COUNT(DISTINCT req.pkg_id)
            FROM package_capabilities AS prov
            JOIN package_capabilities AS req
              ON req.stream_id = prov.stream_id
             AND req.capability_name = prov.capability_name
             AND req.target_id = prov.target_id
             AND req.relation IN ('requires_build', 'requires_run')
            WHERE prov.pkg_id IN ({placeholders})
              AND prov.relation = 'provides' AND req.pkg_id != prov.pkg_id
            GROUP BY prov.pkg_id
            """,
            tuple(chunk_ids),
        )
    }


def _scan_consumer_slice(
    conn: sqlite3.Connection,
    stream_id: str,
    cap_name: str,
    prov_target: str,
    *,
    after_pkg_id: int,
    limit: int,
) -> list[int]:
    """Page sorted distinct consumer pkg_ids via covering index idx_capabilities_consumers."""
    rows = conn.execute(
        "SELECT DISTINCT pkg_id FROM package_capabilities "
        "WHERE stream_id = ? AND capability_name = ? AND target_id = ? "
        "AND relation IN ('requires_build', 'requires_run') "
        "AND pkg_id > ? ORDER BY pkg_id ASC LIMIT ?",
        (stream_id, cap_name, prov_target, after_pkg_id, limit),
    ).fetchall()
    return [int(r[0]) for r in rows]


def probe_downstream_dependents(
    conn: sqlite3.Connection,
    changed_provides: set[CapabilityEdge],
    limit: int,
) -> set[int]:
    """Discover up to limit + 1 distinct consumer packages without filtering unrelated writes."""
    fetch_cap = limit + 1
    if len(changed_provides) == 1:
        edge = next(iter(changed_provides))
        return set(_scan_consumer_slice(conn, *edge, after_pkg_id=0, limit=fetch_cap))

    downstream: set[int] = set()
    # Each batch needs the full cap: its first consumers may all repeat earlier batches.
    for edges in batched(changed_provides, (SQL_CHUNK_SIZE - 1) // 3, strict=False):
        rows = conn.execute(
            f"""
            WITH changed(stream_id, capability_name, target_id) AS (
                VALUES {",".join("(?,?,?)" for _ in edges)}
            )
            SELECT DISTINCT c.pkg_id FROM changed CROSS JOIN package_capabilities AS c
            USING (stream_id, capability_name, target_id)
            WHERE c.relation IN ('requires_build', 'requires_run') AND c.pkg_id > 0
            LIMIT ?
            """,
            (*chain.from_iterable(edges), fetch_cap),
        )
        for (pid,) in rows:
            downstream.add(pid)
            if len(downstream) > limit:
                return downstream
    return downstream


def invalidate_downstream_requires(
    conn: sqlite3.Connection,
    pkg_ids: set[int] | Sequence[int],
    ts: int,
) -> int:
    """Pull active future 'requires' observations forward to ts and return rows advanced."""
    advanced = 0
    for chunk in batched(sorted(pkg_ids), SQL_CHUNK_SIZE, strict=False):
        placeholders = ",".join("?" for _ in chunk)
        cur = conn.execute(
            f"UPDATE observation_checks SET next_due_at = ? "
            f"WHERE domain = 'requires' AND check_state NOT IN ('untracked', 'not_applicable') "
            f"AND next_due_at > ? AND pkg_id IN ({placeholders})",
            (ts, ts, *chunk),
        )
        advanced += cur.rowcount
    return advanced


def enqueue_dirty_capabilities(
    conn: sqlite3.Connection,
    changed_provides: set[CapabilityEdge],
    ts: int,
) -> int:
    """Record capability invalidation cursors in O(|changed_provides|) without starving tails."""
    if not changed_provides:
        return 0
    rows = [(sid, cap, tid, ts) for sid, cap, tid in sorted(changed_provides)]
    conn.executemany(
        """
        INSERT INTO dirty_capabilities (
            stream_id, capability_name, target_id, cursor_pkg_id, replay_required, queued_at
        ) VALUES (?, ?, ?, 0, 0, ?)
        ON CONFLICT(stream_id, capability_name, target_id) DO UPDATE SET
            replay_required = CASE
                WHEN dirty_capabilities.cursor_pkg_id > 0 THEN 1
                ELSE dirty_capabilities.replay_required
            END,
            queued_at = excluded.queued_at
        """,
        rows,
    )
    return len(rows)


def refresh_upstream_reverse_dep_counts(
    conn: sqlite3.Connection,
    changed_requires_topo: set[CapabilityEdge],
    rev_count_computed_pkgs: set[int],
) -> None:
    """Recompute reverse_dep_count on upstream providers affected by requirement topology edits."""
    # Drive the covering index from changed coordinates, not the entire package graph.
    provider_ids: set[int] = set()
    for edges in batched(changed_requires_topo, SQL_CHUNK_SIZE // 3, strict=False):
        rows = conn.execute(
            f"""
            WITH changed(stream_id, capability_name, target_id) AS (
                VALUES {",".join("(?,?,?)" for _ in edges)}
            )
            SELECT c.pkg_id FROM changed CROSS JOIN package_capabilities AS c
            USING (stream_id, capability_name, target_id)
            WHERE c.relation = 'provides'
            """,
            tuple(chain.from_iterable(edges)),
        )
        provider_ids.update(row[0] for row in rows)
    provider_ids.difference_update(rev_count_computed_pkgs)
    for chunk in batched(sorted(provider_ids), SQL_CHUNK_SIZE, strict=False):
        rev_counts = query_reverse_dep_counts(conn, chunk)
        conn.executemany(
            "UPDATE package_projection SET reverse_dep_count = ? WHERE pkg_id = ?",
            [(rev_counts.get(pid, 0), pid) for pid in chunk],
        )


def _advance_or_retire_capability_cursor(
    conn: sqlite3.Connection,
    key: CapabilityEdge,
    *,
    has_more: bool,
    last_pkg_id: int | None,
    replay_required: bool,
) -> None:
    sid, cap, tid = key
    if has_more and last_pkg_id is not None:
        conn.execute(
            "UPDATE dirty_capabilities SET cursor_pkg_id = ? "
            "WHERE stream_id = ? AND capability_name = ? AND target_id = ?",
            (last_pkg_id, sid, cap, tid),
        )
    elif replay_required:
        conn.execute(
            "UPDATE dirty_capabilities SET cursor_pkg_id = 0, replay_required = 0 "
            "WHERE stream_id = ? AND capability_name = ? AND target_id = ?",
            (sid, cap, tid),
        )
    else:
        conn.execute(
            "DELETE FROM dirty_capabilities "
            "WHERE stream_id = ? AND capability_name = ? AND target_id = ?",
            (sid, cap, tid),
        )


def drain_dirty_capabilities(
    conn: sqlite3.Connection,
    *,
    batch_size: int = DIRTY_DRAIN_BATCH_SIZE,
    now: int | None = None,
) -> int:
    """Drain up to batch_size downstream consumers from dirty_capabilities in one write_tx."""
    if batch_size <= 0:
        raise StorageError("batch_size must be positive")
    try:
        has_work = conn.execute("SELECT 1 FROM dirty_capabilities LIMIT 1").fetchone()
    except sqlite3.Error as err:
        raise StorageError(f"cannot inspect dirty_capabilities: {err}") from err
    if has_work is None:
        return 0

    ts = now_sec(now)
    scanned = 0
    with write_tx(conn, now=ts):
        while scanned == 0:
            q_row = conn.execute(
                "SELECT stream_id, capability_name, target_id, cursor_pkg_id, replay_required "
                "FROM dirty_capabilities "
                "ORDER BY queued_at ASC, stream_id ASC, capability_name ASC, target_id ASC LIMIT 1"
            ).fetchone()
            if q_row is None:
                break
            sid, cap, tid = str(q_row[0]), str(q_row[1]), str(q_row[2])
            cur_id, replay_req = int(q_row[3]), bool(q_row[4])

            fetched = _scan_consumer_slice(
                conn, sid, cap, tid, after_pkg_id=cur_id, limit=batch_size + 1
            )
            has_more = len(fetched) > batch_size
            batch_ids = fetched[:batch_size]
            if batch_ids:
                invalidate_downstream_requires(conn, batch_ids, ts)
                scanned = len(batch_ids)

            # Guard against infinite replay if all consumers of a capability disappeared.
            allow_replay = replay_req and (bool(batch_ids) or cur_id > 0)
            _advance_or_retire_capability_cursor(
                conn,
                (sid, cap, tid),
                has_more=has_more,
                last_pkg_id=batch_ids[-1] if batch_ids else None,
                replay_required=allow_replay,
            )
        reconcile_meta_watermarks(conn)
    return scanned


def query_due_dependency_checks(
    conn: sqlite3.Connection,
    *,
    stream_id: str | None = None,
    now: int | None = None,
    limit: int = DIRTY_DRAIN_BATCH_SIZE,
) -> list[tuple[str, str]]:
    """Return (stream_id, name) packages needing first-time or invalidated 'requires' checks."""
    if limit <= 0:
        raise StorageError("limit must be positive")
    ts = now_sec(now)
    clean_stream = None if stream_id is None else require_token(stream_id, "stream_id")
    stream_filter = "" if clean_stream is None else "AND p.stream_id = ? "
    unseeded_params: tuple[object, ...] = (
        (limit,) if clean_stream is None else (clean_stream, limit)
    )
    due = [
        (str(row[0]), str(row[1]))
        for row in conn.execute(
            f"SELECT p.stream_id, p.name FROM packages AS p "
            f"WHERE EXISTS ("
            f"    SELECT 1 FROM package_capabilities AS c "
            f"    WHERE c.pkg_id = p.pkg_id AND c.relation IN ('requires_build', 'requires_run')"
            f") AND NOT EXISTS ("
            f"    SELECT 1 FROM observation_checks AS o "
            f"    WHERE o.pkg_id = p.pkg_id AND o.domain = 'requires' "
            f"    AND o.check_state != 'not_applicable'"
            f") {stream_filter}ORDER BY p.pkg_id ASC LIMIT ?",
            unseeded_params,
        ).fetchall()
    ]
    remaining = limit - len(due)
    if remaining <= 0:
        return due

    due_params: tuple[object, ...] = (
        (ts, remaining) if clean_stream is None else (ts, clean_stream, remaining)
    )
    due.extend(
        (str(row[0]), str(row[1]))
        for row in conn.execute(
            f"SELECT p.stream_id, p.name FROM observation_checks AS o "
            f"JOIN packages AS p ON p.pkg_id = o.pkg_id "
            f"WHERE o.domain = 'requires' AND o.next_due_at <= ? "
            f"AND o.check_state NOT IN ('untracked', 'not_applicable') "
            f"{stream_filter}ORDER BY o.next_due_at ASC, o.pkg_id ASC LIMIT ?",
            due_params,
        ).fetchall()
    )
    return due
