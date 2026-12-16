# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Current OBS source matches, evaluated without fetching or mutating evidence."""

import sqlite3
from collections.abc import Iterable
from contextlib import nullcontext
from itertools import batched

from lookout.config import StreamConfig
from lookout.domains.obs_build._evidence import (
    ProjectMetadataSnapshot,
    StoredUpstreamCheckpoint,
    decode_metadata,
    history_subject_key,
    meta_subject_key,
    read_checkpoints,
)
from lookout.domains.obs_build.models import ObsBuildFact, decode_obs_build_fact
from lookout.kernel.db import SQL_CHUNK_SIZE, StorageError, now_sec, read_tx


def _matches_inventory(
    stream: StreamConfig, meta: ProjectMetadataSnapshot, fact: ObsBuildFact
) -> bool:
    # A project refresh can commit while an in-flight package write is dropped.
    flavors = meta.inventory.get(fact.name)
    if not fact.in_obs_inventory or not flavors or fact.targets.keys() != stream.targets.keys():
        return False
    for target in stream.targets.values():
        saved = fact.reusable_target(
            obs_api_url=stream.obs_api_url, obs_project=stream.obs_project, target=target
        )
        if saved is None or tuple(f.package for f in saved.flavors) != flavors:
            return False
        for flavor in saved.flavors:
            source = meta.source_index.get(flavor.package)
            if flavor.srcmd5 != (source.srcmd5 if source else None):
                return False
    return True


def _read_facts(
    conn: sqlite3.Connection,
    stream: StreamConfig,
    names: Iterable[str],
    ts: int,
) -> list[sqlite3.Row]:
    rows: list[sqlite3.Row] = []
    for chunk in batched(names, SQL_CHUNK_SIZE, strict=False):
        placeholders = ",".join("?" for _ in chunk)
        # Retained facts after a failed poll are history, not current status.
        rows.extend(
            conn.execute(
                f"""
                SELECT p.name, o.fact_json FROM packages p
                JOIN streams s ON s.stream_id = p.stream_id
                JOIN observations o ON o.pkg_id = p.pkg_id
                WHERE p.stream_id = ? AND s.stream_fingerprint = ?
                  AND p.name IN ({placeholders}) AND o.domain = 'obs_build'
                  AND o.stale_at > ? AND o.fact_json IS NOT NULL
                  AND o.attempt_fingerprint = o.input_fingerprint
                """,
                (stream.stream_id, stream.fingerprint, *chunk, ts),
            )
        )
    return rows


def _read_fresh_checks(
    conn: sqlite3.Connection, stream: StreamConfig, ts: int
) -> tuple[StoredUpstreamCheckpoint, set[str]] | None:
    checkpoints = read_checkpoints(conn, stream)
    project = checkpoints.get(meta_subject_key(stream))
    if project is None or not project.fresh_at(ts):
        return None
    fresh = {
        tid
        for tid, target in stream.targets.items()
        if (cp := checkpoints.get(history_subject_key(stream, target))) is not None
        and cp.fresh_at(ts)
    }
    return project, fresh


def _source_matches(
    stream: StreamConfig,
    checks: tuple[StoredUpstreamCheckpoint, set[str]],
    facts: Iterable[ObsBuildFact],
    ts: int,
) -> dict[str, bool | None]:
    project, fresh = checks
    meta = decode_metadata(project.evidence_json)
    if meta is None or not meta.source_fresh_at(ts, project.stale_after_sec):
        return {}
    return {
        fact.name: fact.source_success_at(history_fresh=fresh)
        for fact in facts
        if _matches_inventory(stream, meta, fact)
    }


def read_source_match(
    conn: sqlite3.Connection, stream: StreamConfig, fact: ObsBuildFact, *, now: int
) -> bool | None:
    """Resolve an already decoded, current status from the caller's active snapshot.

    The caller checks the observation deadline and attempt/input fingerprints.
    """
    if not conn.in_transaction:
        raise StorageError("read_source_match requires the transaction that read the OBS fact")
    if (
        conn.execute(
            "SELECT 1 FROM streams WHERE stream_id = ? AND stream_fingerprint = ?",
            (stream.stream_id, stream.fingerprint),
        ).fetchone()
        is None
    ):
        return None
    checks = _read_fresh_checks(conn, stream, now)
    if checks is None:
        return None
    return _source_matches(stream, checks, (fact,), now).get(fact.name)


def read_source_matches(
    conn: sqlite3.Connection,
    stream: StreamConfig,
    names: Iterable[str],
    *,
    now: int | None = None,
) -> dict[str, bool | None]:
    """Read one page in a single snapshot. Missing or unverified evidence is unknown."""
    ts = now_sec(now)
    matches: dict[str, bool | None] = dict.fromkeys(names)
    if not matches:
        return matches
    with nullcontext(conn) if conn.in_transaction else read_tx(conn):
        checks = _read_fresh_checks(conn, stream, ts)
        if checks is None:
            return matches
        rows = _read_facts(conn, stream, matches, ts)

    if rows:
        facts = (decode_obs_build_fact(row["fact_json"], expected_name=row["name"]) for row in rows)
        matches.update(_source_matches(stream, checks, facts, ts))
    return matches
