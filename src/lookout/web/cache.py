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
) -> int | None:
    """At fixed revision the expired set is a prefix, identified by its last deadline."""
    if meta.next_stale_at is None or ts < meta.next_stale_at:
        return None
    return conn.execute(
        "SELECT MAX(min_stale_at) FROM package_projection "
        "WHERE stream_id = ? AND min_stale_at <= ?",
        (stream_id, ts),
    ).fetchone()[0]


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
