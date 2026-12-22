# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Offline rule inspection and opt-in, budgeted release checks."""

import argparse
import json
import os
import sqlite3
import sys
from contextlib import closing
from dataclasses import asdict
from typing import Any
from urllib.parse import urlsplit

from lookout.cli._common import add_catalog_arguments
from lookout.cli.collect import CollectorBusy, collection_writer, exclusive_run
from lookout.config import CatalogManager, ResolvedCatalog
from lookout.config.runtime import load_secret_file
from lookout.domains.monitoring.inventory import (
    Entry,
    load_inventory,
    monitor_scope,
    track_proposal,
)
from lookout.domains.monitoring.models import SCOPES, effective_disabled
from lookout.kernel import (
    StalePublicationError,
    StorageError,
    open_reader,
    read_meta_state,
    read_published_head,
    read_tx,
)
from lookout.kernel.db import now_sec
from lookout.kernel.projection import MONITOR_DOMAINS


def _row(entry: Entry, catalog: ResolvedCatalog, stream: str) -> dict[str, Any]:
    s = entry.subject
    policy = catalog.policy_for(s.name, stream)
    return {
        "tracking_mode": catalog.tracking_mode(s.name, stream),
        "watch": [track.track_id for track in catalog.active_watches(policy)],
        "source_review": asdict(entry.review) if entry.review else None,
        "package": s.name,
        "reverse_dep_count": entry.dependents,
        "packaged_version": s.rpm_version,
        "version_state": entry.version_state,
        "track": entry.track,
        "origin": entry.origin,
        "source_deadline": entry.deadline or None,
        "candidate_deadline": entry.candidate_deadline if s.candidate else None,
        "ecosystem": s.ecosystem,
        "project": s.project,
        "exact_version": s.version if s.project else None,
        "source_commit": s.source_commit,
        "source_repository": s.source_repository,
        "candidate": s.candidate,
        "targets": {
            target.target_id: {
                "evaluation": target.status,
                "check_section": target.check_state,
                **({"disabled_by": asdict(target.disabled_by)} if target.disabled_by else {}),
            }
            for target in entry.tests
        },
        "bundled": entry.bundled,
    }


def _inspect(
    conn: sqlite3.Connection, manager: CatalogManager, args: argparse.Namespace, now: int
) -> dict[str, Any]:
    catalog = manager.current
    stream = str(args.stream)
    gaps = args.command == "gaps"
    inv = load_inventory(
        conn,
        catalog,
        stream,
        now,
        gaps=gaps,
        limit=args.limit if gaps else 0,
        explain=None if gaps else args.package,
    )
    data: dict[str, Any] = {
        "stream": stream,
        "revision": inv.revision,
        "git_head_commit": inv.head,
        "catalog_digest": catalog.catalog_digest,
    }
    if gaps:
        items: list[dict[str, Any]] = []
        for name, entry in inv.entries.items():
            proposal = track_proposal(
                entry, catalog.policy_for(name, stream),
                known=catalog.tracks.keys(), removed=manager.removed_tracks,
            )
            items.append(_row(entry, catalog, stream) | asdict(proposal))
        return data | {"total": inv.total, "items": items}
    name = str(args.package)
    entry = inv.entries.get(name)
    if entry is None:
        raise ValueError("Package not in inventory")
    policy = catalog.policy_for(name, stream)
    disabled = effective_disabled(policy.disabled_monitors)
    with read_tx(conn):
        if read_meta_state(conn).revision != inv.revision:
            raise StorageError("Inventory changed during inspection")
        observations = [
            dict(row)
            for row in conn.execute(
                """
            SELECT o.domain, o.check_state, o.fact_state, o.observed_at, o.checked_at,
                   o.stale_at, o.next_due_at
            FROM observation_checks o JOIN packages p USING(pkg_id)
            WHERE p.stream_id=? AND p.name=? ORDER BY o.domain
        """,
                (stream, name),
            )
        ]
    return (
        data
        | _row(entry, catalog, stream)
        | {
            "comparison_track": policy.comparison_track,
            "declared_watch": policy.watch,
            "declared_monitors": sorted(policy.monitors),
            "declared_disabled": sorted(policy.disabled_monitors),
            "disabled": sorted(disabled),
            "track_status": (
                "off" if policy.comparison_track is None else "bound" if entry.track else "missing"
            ),
            "not_run": sorted(MONITOR_DOMAINS - disabled - {r["domain"] for r in observations}),
            "checks": observations,
        }
    )


def _poll(manager: CatalogManager, args: argparse.Namespace) -> dict[str, Any]:
    from lookout.domains.monitoring.collector import refresh_kev, run_checks
    from lookout.domains.monitoring.collector.http import DEFAULT_TIMEOUT, EvidenceClient
    from lookout.kernel.http import open_client

    catalog = manager.current
    stream = catalog.streams[args.stream]
    feed_only = args.check == "kev"
    if feed_only and args.package:
        raise ValueError("--check kev refreshes a global catalog; omit --package")
    token = None
    if args.github_token_file is not None:
        if args.check != "github":
            raise ValueError("--github-token-file requires --check github")
        token = load_secret_file(args.github_token_file, "--github-token-file")
    # Only overlap probes that cannot replace each other's HTTP cache entries.
    scope_key = {"license": "registry", "kev": "security"}.get(args.check, args.check)
    db = manager.settings.db_path
    publish = collection_writer(db, catalog, [] if feed_only else [stream], status_only=True)
    with (
        closing(open_reader(db)) as conn,
        exclusive_run(db, f"monitor-{scope_key}"),
        open_client(DEFAULT_TIMEOUT) as http,
    ):
        now = now_sec(None)
        client = EvidenceClient(
            conn, http, now, args.max_requests, args.max_seconds, github_token=token
        )
        if feed_only:
            return refresh_kev(client, publish=publish)
        selected: frozenset[str] = frozenset(args.package)
        scope = monitor_scope(args.check, selected, catalog)
        inv = load_inventory(conn, catalog, stream.stream_id, now, selected=scope)
        return run_checks(conn, inv, catalog, args.check, selected, client, publish=publish)


def _repository(manager: CatalogManager, args: argparse.Namespace) -> dict[str, Any]:
    from lookout.domains.requires.collector.repository import TIMEOUT, check_repositories
    from lookout.domains.requires.repository import repository_url
    from lookout.kernel.http import open_client, open_host_client

    catalog = manager.current
    stream = catalog.streams[args.stream]
    base = repository_url(args.base_url)
    db = manager.settings.db_path
    with (
        closing(open_reader(db)) as conn,
        exclusive_run(db, "repo-check"),
        (open_host_client(TIMEOUT, urlsplit(base)) if args.host_proxy else open_client(TIMEOUT))
        as client,
    ):
        if not read_published_head(conn, catalog, stream.stream_id):
            raise StorageError(f"{stream.stream_id}: no published SPEC inventory")
        reports = check_repositories(
            conn, client, stream, base, now_sec(None),
            publish=collection_writer(db, catalog, [stream], status_only=True),
        )
        return {
            "stream": stream.stream_id,
            "revision": read_meta_state(conn).revision,
            "targets": {tid: asdict(report) for tid, report in reports.items()},
        }


def run(manager: CatalogManager, args: argparse.Namespace) -> int:
    try:
        if args.stream not in manager.current.streams:
            raise ValueError("Unknown or disabled stream")
        if args.command == "repo-check":
            data = _repository(manager, args)
        elif args.command == "monitor":
            data = _poll(manager, args)
            if args.summary:
                # Large review lists need not fit a single journal record.
                data.pop("review", None)
        else:
            with closing(open_reader(manager.settings.db_path)) as conn:
                data = _inspect(conn, manager, args, now_sec(None))
        print(json.dumps(data, ensure_ascii=False))
        if args.command == "repo-check":
            return int(any(t["state"] == "error" for t in data["targets"].values()))
        return (
            1
            if data.get("interrupted")
            or data.get("catalog_state", "current") != "current"
            or any(key.endswith((":error", ":partial")) for key in data.get("outcomes", {}))
            else 0
        )
    except (CollectorBusy, StalePublicationError) as exc:
        print(exc, file=sys.stderr)
        return os.EX_TEMPFAIL
    except (StorageError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _budget(raw: str) -> int:
    value = int(raw)
    if not 0 <= value <= 10000:
        raise argparse.ArgumentTypeError("expected 0..10000")
    return value


def configure_parsers(sub: Any) -> None:
    for command, help_text in (
        ("explain", "Inspect one published package and its rule provenance offline"),
        ("gaps", "Rank comparison gaps, distinguishing absent bindings from watch-only rules"),
        ("repo-check", "Index published RPM versions, providers and requirement owners"),
        ("monitor", "Check a published inventory against a bounded public provider"),
    ):
        parser = sub.add_parser(command, help=help_text)
        add_catalog_arguments(parser)
        parser.add_argument("--stream", required=True)
        if command == "repo-check":
            parser.description = (
                "Check target delivery and direct dependency evidence. "
                "Review the grouped results at /dependencies or /api/v1/dependencies."
            )
            parser.add_argument(
                "--host-proxy", action="store_true", help="Use the host HTTPS proxy and bypass list"
            )
            parser.add_argument(
                "--base-url", required=True, help="HTTPS stream root with <target_id>/repodata"
            )
        elif command == "explain":
            parser.add_argument("package")
        elif command == "gaps":
            parser.add_argument("--limit", type=_budget, default=0, help="Zero lists all matches")
        else:
            parser.add_argument(
                "--github-token-file", help="Dedicated read-only credential for --check github"
            )
            parser.add_argument("--check", choices=(*SCOPES, "kev"), required=True)
            parser.add_argument(
                "--package", action="append", default=[], help="Repeat for a sample"
            )
            parser.add_argument(
                "--max-requests", type=_budget, default=100, help="Zero uses cache only"
            )
            parser.add_argument(
                "--summary", action="store_true", help="Omit the package review list from JSON"
            )
            parser.add_argument("--max-seconds", type=_budget, default=45)
        parser.set_defaults(handler=run)
