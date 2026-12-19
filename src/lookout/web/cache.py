# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Staleness-aware HTTP ETag computation and RFC 9110 If-None-Match evaluation."""

import hashlib
import json
import sqlite3

from lookout import __version__
from lookout.config import ResolvedCatalog
from lookout.kernel import MetaState

CACHE_CONTROL_REVALIDATE = "private, no-cache"


def entity_tag(
    revision: int,
    catalog: ResolvedCatalog,
    stream_id: str,
    representation: str,
    theme: str,
    *inputs: object,
) -> str:
    # The business digest canonicalizes maps, but tab order is visible on the wire.
    parts = (
        __version__,
        revision,
        catalog.catalog_digest,
        tuple(catalog.streams),
        stream_id,
        representation,
        theme,
        inputs,
    )
    encoded = json.dumps(parts, ensure_ascii=False, separators=(",", ":")).encode()
    return f'"v2-{hashlib.sha256(encoded).hexdigest()[:24]}"'


def stream_projection_stale_marker(
    conn: sqlite3.Connection, meta: MetaState, stream_id: str, ts: int
) -> tuple[int, int] | None:
    """Track both the latest expired deadline and total expired domain checks."""
    if meta.next_stale_at is None or ts < meta.next_stale_at:
        return None
    row = conn.execute(
        """
        SELECT MAX(c.stale_at), COUNT(*)
        FROM package_projection v JOIN observation_checks c USING (pkg_id)
        WHERE v.stream_id = ? AND v.min_stale_at <= ? AND c.stale_at <= ?
        """,
        (stream_id, ts, ts),
    ).fetchone()
    return None if row[0] is None else (int(row[0]), int(row[1]))


def _strip_weak_prefix(token: str) -> str:
    cleaned = token.strip()
    if cleaned.startswith("W/"):
        return cleaned[2:].strip()
    return cleaned


def if_none_match_satisfied(header_value: str | None, current_etag: str) -> bool:
    """Evaluate RFC 9110 Section 13.1.2 weak comparison for GET/HEAD If-None-Match."""
    if not header_value:
        return False
    raw = header_value.strip()
    if raw == "*":
        return True
    target = _strip_weak_prefix(current_etag)
    if not (len(target) >= 2 and target.startswith('"') and target.endswith('"')):
        return False
    return any(_strip_weak_prefix(candidate) == target for candidate in raw.split(","))
