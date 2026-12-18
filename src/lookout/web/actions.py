# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Current maintenance queues. Projection facets alone only represent last-known states."""

import re
import sqlite3
from dataclasses import replace

from fastapi import HTTPException

from lookout.config import ResolvedCatalog, StreamConfig
from lookout.domains.monitoring.models import REVIEW_STATES
from lookout.domains.rpm_spec.models import decode_spec_fact
from lookout.kernel import StorageError, read_published_head
from lookout.kernel.query import PackageQuery
from lookout.web.detail import MonitoringView, worklist_monitoring
from lookout.web.listing import Action

_GITHUB = re.compile(
    r"https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9_-][A-Za-z0-9_.-]*/(pull|issues)/[1-9][0-9]*"
)


def github_link(value: str) -> str | None:
    match = _GITHUB.fullmatch(value)
    return match[1] if match else None


def _matches(action: Action, signal: MonitoringView) -> bool:
    if signal.historical or signal.state != REVIEW_STATES[signal.domain]:
        return False
    if action == "kev":
        return bool(signal.kev_ids)
    if action in ("open_pr", "open_issue"):
        kind = "pull" if action == "open_pr" else "issues"
        return any(github_link(note) == kind for note in signal.details)
    return True


def _disabled_tests(conn: sqlite3.Connection, stream: StreamConfig, now: int) -> tuple[str, ...]:
    # The key is sparse. Check it before decoding large changelogs, but never trust a
    # text match as proof. One failed architecture cannot erase a successful sibling.
    rows = conn.execute(
        """
        SELECT p.name, p.spec_commit, p.packaged_version, f.fact_json
        FROM packages p JOIN observation_checks c USING(pkg_id)
        JOIN observation_facts f USING(pkg_id, domain)
        WHERE p.stream_id=? AND c.domain='rpm_spec' AND c.stale_at>?
          AND c.check_state IN ('ok','degraded') AND c.input_fingerprint=c.attempt_fingerprint
          AND instr(f.fact_json, '"disabled_by"')>0
        ORDER BY p.name
        """,
        (stream.stream_id, now),
    )
    names: list[str] = []
    for row in rows:
        try:
            fact = decode_spec_fact(row["fact_json"])
        except ValueError as exc:
            raise StorageError(f"invalid rpm_spec evidence for {row['name']!r}") from exc
        if (
            fact.spec_commit != row["spec_commit"]
            or fact.name != row["name"]
            or fact.version != row["packaged_version"]
        ):
            continue
        if any(
            target.disabled_by
            and tid in stream.targets
            and target.architecture == stream.targets[tid].architecture
            for tid, target in fact.targets.items()
        ):
            names.append(fact.name)
    return tuple(names)


def action_scope(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    query: PackageQuery,
    action: Action | None,
    now: int,
) -> PackageQuery:
    """Resolve just the selected queue inside the listing or export's read transaction."""
    if not action:
        return query
    stream = catalog.streams[query.stream_id]
    if not read_published_head(conn, catalog, stream.stream_id):
        raise HTTPException(503, "No SPEC inventory published for the active catalog")
    if action == "tests_disabled":
        return replace(query, names=_disabled_tests(conn, stream, now))

    domain = {"kev": "security", "open_pr": "github", "open_issue": "github"}.get(action, action)
    candidates = tuple(
        row[0]
        for row in conn.execute(
            """
            SELECT p.name FROM packages p JOIN observation_checks c USING(pkg_id)
            WHERE p.stream_id=? AND c.domain=? AND c.fact_state=?
              AND c.check_state='ok' AND c.stale_at>?
            """,
            (stream.stream_id, domain, REVIEW_STATES[domain], now),
        )
    )
    evidence = worklist_monitoring(
        conn, catalog, query.stream_id, candidates, now, domains=frozenset({domain})
    )
    names = tuple(name for name, checks in evidence.items() if _matches(action, checks[domain]))
    return replace(query, names=names)
