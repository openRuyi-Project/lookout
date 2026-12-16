# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Single-pass CLI collector wiring Git SPEC evaluation, OBS polling, and SQLite WAL."""

import argparse
import hashlib
import json
import sqlite3
import sys
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager, closing
from dataclasses import dataclass, fields
from pathlib import Path

from lookout.cli._common import add_catalog_arguments
from lookout.config import CatalogManager, ConfigError, ResolvedCatalog, StreamConfig
from lookout.domains.obs_build.collector import (
    ObsCollectError,
    ObsCollectionSummary,
    ObsTransport,
    ObsTransportError,
    UrllibObsClient,
    collect_stream_obs,
)
from lookout.domains.rpm_spec.collector import (
    SpecCollectError,
    SpecCollectionSummary,
    collect_stream_specs,
)
from lookout.kernel import (
    StorageError,
    drain_dirty_capabilities,
    open_writer,
    read_meta_state,
    read_synced_head,
    sync_catalog_streams,
)
from lookout.kernel.sandbox import SandboxError, SandboxPool

HELP = "Run one synchronous SPEC and OBS collection pass"


@dataclass(frozen=True, slots=True)
class StreamCollectReport:
    """Per-stream SPEC and OBS stage outcomes from a single collection pass."""

    stream_id: str
    rpm_spec: SpecCollectionSummary | None
    rpm_spec_error: str | None
    obs_build: ObsCollectionSummary | None
    obs_build_error: str | None

    @property
    def has_stage_error(self) -> bool:
        return self.rpm_spec_error is not None or self.obs_build_error is not None


@dataclass(frozen=True, slots=True)
class CollectRunReport:
    """Aggregate outcome of one synchronous collection invocation."""

    revision: int
    catalog_digest: str
    drained_dirty_packages: int
    streams: tuple[StreamCollectReport, ...]

    @property
    def has_stage_error(self) -> bool:
        return any(item.has_stage_error for item in self.streams)


def _public_fields(value: object) -> dict[str, object]:
    # Never deep-copy commit_result: it holds the private package-to-rowid map.
    if isinstance(value, (SpecCollectionSummary, ObsCollectionSummary)):
        payload = {
            f.name: getattr(value, f.name)
            for f in fields(value)
            if f.name not in {"stream_id", "commit_result"}
        }
        commit = value.commit_result
        payload["committed"] = commit is not None
        payload["dropped_stale_count"] = commit.dropped_stale_count if commit else 0
        return payload
    if isinstance(value, (CollectRunReport, StreamCollectReport)):
        return {f.name: getattr(value, f.name) for f in fields(value)}
    raise TypeError(f"Unexpected collection report type: {type(value).__name__}")


def select_target_streams(
    catalog: ResolvedCatalog, requested: Sequence[str] | None
) -> tuple[StreamConfig, ...]:
    if not catalog.streams:
        raise ConfigError("no active streams configured in catalog")
    ids = dict.fromkeys(requested) if requested else catalog.streams
    for sid in ids:
        if sid not in catalog.streams:
            raise ConfigError(f"unknown stream {sid!r} (available: {', '.join(catalog.streams)})")
    return tuple(catalog.streams[sid] for sid in ids)


def _collect_one_stream(
    writer: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream: StreamConfig,
    data_dir: Path,
    sandbox: SandboxPool,
    obs_client_factory: Callable[[str], ObsTransport],
) -> StreamCollectReport:
    sid = stream.stream_id
    # Branches share Git objects, never their publication checkpoints.
    repo = data_dir / "git" / (hashlib.sha256(stream.git_repo_url.encode()).hexdigest() + ".git")
    spec = None
    spec_error = None
    try:
        spec = collect_stream_specs(writer, catalog, sid, repo, sandbox, fetch_remote=True)
        if spec.failed_packages + spec.retry_pending_packages == spec.authoritative_packages:
            spec_error = "all SPEC evaluations failed or are waiting for retry"
    except (SpecCollectError, SandboxError) as err:
        spec_error = str(err)
        # Only an outage on a previously published source permits OBS to run on old names.
        if read_synced_head(writer, catalog, sid) is None:
            return StreamCollectReport(
                sid, None, spec_error, None, "skipped: no published inventory for this Git source"
            )

    obs = None
    obs_error = None
    try:
        client = obs_client_factory(stream.obs_api_url)
        obs = collect_stream_obs(writer, catalog, sid, client)
        if (
            obs.total_packages
            and obs.failed_packages + obs.retry_pending_packages == obs.total_packages
        ):
            obs_error = "all OBS checks failed or are waiting for retry"
    except (ObsCollectError, ObsTransportError) as err:
        obs_error = str(err)
    except ValueError:
        obs_error = "invalid OBS client configuration or stored evidence"
    return StreamCollectReport(sid, spec, spec_error, obs, obs_error)


def _drain_all_dirty_capabilities(writer: sqlite3.Connection) -> int:
    total = 0
    while drained := drain_dirty_capabilities(writer):
        total += drained
    return total


def collect_once(
    manager: CatalogManager,
    *,
    streams: Sequence[str] | None = None,
    sandbox_factory: Callable[[], AbstractContextManager[SandboxPool]] = SandboxPool,
    obs_client_factory: Callable[[str], ObsTransport] = UrllibObsClient,
) -> CollectRunReport:
    """Synchronize catalog streams, run SPEC and OBS passes, and drain dirty capabilities."""
    catalog = manager.current
    settings = manager.settings
    targets = select_target_streams(catalog, streams)

    with closing(open_writer(settings.db_path)) as writer:
        sync_catalog_streams(writer, catalog)
        with sandbox_factory() as sandbox:
            reports = tuple(
                _collect_one_stream(
                    writer, catalog, stream, settings.data_dir, sandbox, obs_client_factory
                )
                for stream in targets
            )
        drained = _drain_all_dirty_capabilities(writer)
        meta = read_meta_state(writer)

    return CollectRunReport(
        revision=meta.revision,
        catalog_digest=meta.catalog_digest,
        drained_dirty_packages=drained,
        streams=reports,
    )


def run(manager: CatalogManager, args: argparse.Namespace) -> int:
    """Execute one CLI collection pass and print a JSON summary to stdout."""
    try:
        report = collect_once(manager, streams=args.streams)
    except (StorageError, sqlite3.Error, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    for item in report.streams:
        if item.rpm_spec_error is not None:
            print(f"error: [{item.stream_id}/rpm_spec] {item.rpm_spec_error}", file=sys.stderr)
        if item.obs_build_error is not None:
            print(f"error: [{item.stream_id}/obs_build] {item.obs_build_error}", file=sys.stderr)

    print(json.dumps(report, default=_public_fields, indent=2, ensure_ascii=False))
    return 1 if report.has_stage_error else 0


def configure_parser(parser: argparse.ArgumentParser) -> None:
    """Register CLI arguments for `lookout collect`."""
    add_catalog_arguments(parser)
    parser.add_argument(
        "--stream",
        dest="streams",
        action="append",
        default=None,
        metavar="STREAM",
        help="Collect only the named stream (repeatable; defaults to all active streams)",
    )
    parser.set_defaults(handler=run)
