# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Publish SPEC inventories, OBS results, upstream probes, and direct dependency checks."""

import argparse
import fcntl
import hashlib
import json
import os
import sqlite3
import sys
from collections.abc import Callable, Generator, Sequence
from contextlib import AbstractContextManager, closing, contextmanager
from dataclasses import dataclass, fields, replace
from pathlib import Path

from lookout.cli._common import add_catalog_arguments
from lookout.config import CatalogManager, ConfigError, ResolvedCatalog, SecretToken, StreamConfig
from lookout.domains.obs_build.collector import (
    ObsClient,
    ObsCollectError,
    ObsCollectionSummary,
    ObsTransport,
    ObsTransportError,
    collect_stream_obs,
)
from lookout.domains.requires.collector import (
    RequiresCollectError,
    RequiresCollectionSummary,
    collect_stream_requires,
    drain_pending_requires,
)
from lookout.domains.rpm_spec.collector import (
    SpecCollectError,
    SpecCollectionSummary,
    collect_stream_specs,
)
from lookout.domains.upstream_requirements.collector import (
    UpstreamRequirementsCollectError,
    UpstreamRequirementsCollectionSummary,
    collect_upstream_requirements,
)
from lookout.domains.upstream_version.collector import (
    NvcheckerRunner,
    TrackRunner,
    VersionCollectError,
    VersionCollectionSummary,
    collect_upstream_versions,
)
from lookout.kernel import (
    StorageError,
    open_reader,
    open_writer,
    read_meta_state,
    read_published_head,
    sync_catalog_streams,
)
from lookout.kernel.evidence import prune_failed_http_keys
from lookout.kernel.sandbox import SandboxError, SandboxPool

HELP = "Collect SPEC, OBS, upstream versions, and direct dependencies once"


@dataclass(frozen=True, slots=True)
class StreamCollectReport:
    """Per-stream SPEC, OBS, upstream version, and dependency stage outcomes."""

    stream_id: str
    rpm_spec: SpecCollectionSummary | None = None
    rpm_spec_error: str | None = None
    obs_build: ObsCollectionSummary | None = None
    obs_build_error: str | None = None
    upstream_version: VersionCollectionSummary | None = None
    upstream_version_error: str | None = None
    requires: RequiresCollectionSummary | None = None
    requires_error: str | None = None
    upstream_requirements: UpstreamRequirementsCollectionSummary | None = None
    upstream_requirements_error: str | None = None

    @property
    def has_stage_error(self) -> bool:
        return (
            self.rpm_spec_error is not None
            or self.obs_build_error is not None
            or self.upstream_version_error is not None
            or self.requires_error is not None
            or self.upstream_requirements_error is not None
        )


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
    if isinstance(
        value,
        (
            SpecCollectionSummary,
            ObsCollectionSummary,
            VersionCollectionSummary,
            RequiresCollectionSummary,
            UpstreamRequirementsCollectionSummary,
        ),
    ):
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


def _collect_spec(
    writer: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream: StreamConfig,
    data_dir: Path,
    sandbox: SandboxPool,
) -> StreamCollectReport:
    sid = stream.stream_id
    # Branches share Git objects, never their publication checkpoints.
    repo = data_dir / "git" / (hashlib.sha256(stream.git_repo_url.encode()).hexdigest() + ".git")
    spec = None
    error = None
    try:
        spec = collect_stream_specs(writer, catalog, sid, repo, sandbox, fetch_remote=True)
    except (SpecCollectError, SandboxError) as err:
        error = str(err)

    # A Git outage can reuse a published inventory, but not under changed rules.
    if read_published_head(writer, catalog, sid) is not None:
        return StreamCollectReport(sid, spec, error)
    skipped = "skipped: no published inventory for this catalog"
    return StreamCollectReport(
        sid,
        spec,
        error or "no usable SPEC inventory published",
        obs_build_error=skipped,
        upstream_version_error=skipped,
        requires_error=skipped,
        upstream_requirements_error=skipped,
    )


def _collect_obs(
    writer: sqlite3.Connection,
    catalog: ResolvedCatalog,
    report: StreamCollectReport,
    obs_client_factory: Callable[[str], AbstractContextManager[ObsTransport]],
    *,
    status_only: bool,
) -> StreamCollectReport:
    if report.obs_build_error is not None:
        return report
    sid = report.stream_id
    obs = None
    obs_error = None
    try:
        with obs_client_factory(catalog.streams[sid].obs_api_url) as client:
            obs = collect_stream_obs(writer, catalog, sid, client, status_only=status_only)
        if obs.awaiting_metadata:
            obs_error = "no usable OBS metadata; run a full collection first"
        elif (
            obs.total_packages
            and obs.failed_packages + obs.retry_pending_packages == obs.total_packages
        ):
            obs_error = "all OBS checks failed or are waiting for retry"
    except (ObsCollectError, ObsTransportError) as err:
        obs_error = str(err)
    except ValueError:
        obs_error = "invalid OBS client configuration or stored evidence"
    return replace(report, obs_build=obs, obs_build_error=obs_error)


def _attach_upstream_versions(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    reports: Sequence[StreamCollectReport],
    version_runner_factory: Callable[[], TrackRunner],
    github_token: SecretToken | None,
    *,
    publish: AbstractContextManager[sqlite3.Connection] | None = None,
) -> tuple[StreamCollectReport, ...]:
    authorized = [r.stream_id for r in reports if r.upstream_version_error is None]
    if not authorized:
        return tuple(reports)
    try:
        summaries = collect_upstream_versions(
            conn,
            catalog,
            version_runner_factory(),
            stream_ids=authorized,
            github_token=github_token,
            publish=publish,
        )
    except VersionCollectError as err:
        err_text = str(err)
        return tuple(
            replace(r, upstream_version_error=err_text) if r.upstream_version_error is None else r
            for r in reports
        )

    merged: list[StreamCollectReport] = []
    for item in reports:
        ver = summaries.get(item.stream_id)
        if ver is None:
            merged.append(item)
            continue
        ver_err: str | None = None
        if (
            ver.tracked_packages
            and ver.failed_packages + ver.retry_pending_packages == ver.tracked_packages
        ):
            ver_err = "all upstream version checks failed or are waiting for retry"
        merged.append(replace(item, upstream_version=ver, upstream_version_error=ver_err))
    return tuple(merged)


def _attach_requires(
    writer: sqlite3.Connection,
    catalog: ResolvedCatalog,
    reports: Sequence[StreamCollectReport],
) -> tuple[StreamCollectReport, ...]:
    merged: list[StreamCollectReport] = []
    for item in reports:
        if item.requires_error is not None:
            merged.append(item)
            continue
        try:
            summary = collect_stream_requires(writer, catalog, item.stream_id)
            merged.append(replace(item, requires=summary))
        except RequiresCollectError as err:
            merged.append(replace(item, requires_error=str(err)))
    return tuple(merged)


def _attach_upstream_requirements(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    reports: Sequence[StreamCollectReport],
    *,
    publish: AbstractContextManager[sqlite3.Connection] | None = None,
) -> tuple[StreamCollectReport, ...]:
    authorized = [r.stream_id for r in reports if r.upstream_requirements_error is None]
    if not authorized:
        return tuple(reports)
    try:
        summaries = collect_upstream_requirements(
            conn, catalog, stream_ids=authorized, publish=publish
        )
    except UpstreamRequirementsCollectError as err:
        err_text = str(err)
        return tuple(
            replace(r, upstream_requirements_error=err_text)
            if r.upstream_requirements_error is None
            else r
            for r in reports
        )
    return tuple(
        replace(item, upstream_requirements=summaries[item.stream_id])
        if item.stream_id in summaries
        else item
        for item in reports
    )


class CollectorBusy(RuntimeError):
    """A minute tick must not queue behind a long inventory refresh."""


@contextmanager
def exclusive_run(db: Path, scope: str, *, wait: bool = False) -> Generator[None]:
    # Never unlink the inode: another process may already be waiting on it.
    with Path(f"{db.resolve()}.{scope}.lock").open("ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError as err:
            raise CollectorBusy("collection in progress") from err
        yield


@contextmanager
def collection_writer(
    db: Path,
    catalog: ResolvedCatalog,
    targets: Sequence[StreamConfig],
    *,
    status_only: bool,
) -> Generator[sqlite3.Connection]:
    # SQLite only serializes individual transactions, not the requests between them.
    db = db.resolve()
    if status_only:
        try:
            db.stat()
        except FileNotFoundError as err:
            raise StorageError(f"{db}: no inventory database; run a full collection first") from err
    else:
        db.parent.mkdir(parents=True, exist_ok=True)
    with exclusive_run(db, "collect", wait=not status_only):
        if status_only:
            # The fast path must not bootstrap a database or advance catalog watermarks.
            with closing(open_reader(db)) as reader:
                for stream in targets:
                    if read_published_head(reader, catalog, stream.stream_id) is None:
                        raise StorageError(f"{stream.stream_id}: no published SPEC inventory")
        with closing(open_writer(db)) as writer:
            yield writer


def _collect_full(
    db: Path,
    data_dir: Path,
    catalog: ResolvedCatalog,
    targets: tuple[StreamConfig, ...],
    github_token: SecretToken | None,
    sandbox_factory: Callable[[], AbstractContextManager[SandboxPool]],
    obs_client_factory: Callable[[str], AbstractContextManager[ObsTransport]],
    version_runner_factory: Callable[[], TrackRunner],
) -> CollectRunReport:
    from lookout.domains.monitoring.kev import KEV_KEY

    db.resolve().parent.mkdir(parents=True, exist_ok=True)
    # Serialize full passes without blocking minute OBS ticks or monitors during upstream probes.
    with exclusive_run(db, "collect-pipeline", wait=True):
        drained = 0
        with collection_writer(db, catalog, targets, status_only=False) as writer:
            sync_catalog_streams(writer, catalog)
            with sandbox_factory() as sandbox:
                reports = tuple(
                    _collect_spec(writer, catalog, stream, data_dir, sandbox)
                    for stream in targets
                )
            reports = tuple(
                _collect_obs(writer, catalog, r, obs_client_factory, status_only=False)
                for r in reports
            )
            if any(r.requires_error is None for r in reports):
                drained = drain_pending_requires(writer)
                reports = _attach_requires(writer, catalog, reports)

        with closing(open_reader(db)) as reader:
            reports = _attach_upstream_versions(
                reader,
                catalog,
                reports,
                version_runner_factory,
                github_token,
                publish=collection_writer(db, catalog, (), status_only=False),
            )
            reports = _attach_upstream_requirements(
                reader,
                catalog,
                reports,
                publish=collection_writer(db, catalog, (), status_only=False),
            )

        with collection_writer(db, catalog, (), status_only=False) as writer:
            # The KEV bulletin reads even an empty failed key to distinguish missing from failed.
            prune_failed_http_keys(writer, keep=KEV_KEY)
            meta = read_meta_state(writer)

    return CollectRunReport(
        revision=meta.revision,
        catalog_digest=meta.catalog_digest,
        drained_dirty_packages=drained,
        streams=reports,
    )


def collect_once(
    manager: CatalogManager,
    *,
    streams: Sequence[str] | None = None,
    obs_status_only: bool = False,
    sandbox_factory: Callable[[], AbstractContextManager[SandboxPool]] = SandboxPool,
    obs_client_factory: Callable[[str], AbstractContextManager[ObsTransport]] = ObsClient.open,
    version_runner_factory: Callable[[], TrackRunner] = NvcheckerRunner,
) -> CollectRunReport:
    """Run the complete pipeline or poll only OBS statuses."""
    catalog = manager.current
    settings = manager.settings
    targets = select_target_streams(catalog, streams)
    if not obs_status_only:
        return _collect_full(
            settings.db_path,
            settings.data_dir,
            catalog,
            targets,
            settings.github_token,
            sandbox_factory,
            obs_client_factory,
            version_runner_factory,
        )

    with collection_writer(settings.db_path, catalog, targets, status_only=True) as writer:
        reports = tuple(
            _collect_obs(
                writer, catalog, StreamCollectReport(t.stream_id), obs_client_factory,
                status_only=True,
            )
            for t in targets
        )
        meta = read_meta_state(writer)

    return CollectRunReport(
        revision=meta.revision,
        catalog_digest=meta.catalog_digest,
        drained_dirty_packages=0,
        streams=reports,
    )


def run(manager: CatalogManager, args: argparse.Namespace) -> int:
    """Execute one CLI collection pass and print a JSON summary to stdout."""
    try:
        report = collect_once(manager, streams=args.streams, obs_status_only=args.obs_status_only)
    except CollectorBusy as err:
        print(err, file=sys.stderr)
        return os.EX_TEMPFAIL
    except (StorageError, sqlite3.Error, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    for item in report.streams:
        for domain, error in (
            ("rpm_spec", item.rpm_spec_error),
            ("obs_build", item.obs_build_error),
            ("upstream_version", item.upstream_version_error),
            ("requires", item.requires_error),
            ("upstream_requirements", item.upstream_requirements_error),
        ):
            if error is not None:
                print(f"error: [{item.stream_id}/{domain}] {error}", file=sys.stderr)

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
    parser.add_argument(
        "--obs-status-only",
        action="store_true",
        help="Refresh only OBS build statuses on a published inventory",
    )
    parser.set_defaults(handler=run)
