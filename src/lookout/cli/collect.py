# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Publish SPEC inventories, OBS results, upstream probes, and direct dependency checks."""

import argparse
import hashlib
import json
import sqlite3
import sys
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager, closing
from dataclasses import dataclass, fields, replace
from pathlib import Path

from lookout.cli._common import add_catalog_arguments
from lookout.config import CatalogManager, ConfigError, ResolvedCatalog, SecretToken, StreamConfig
from lookout.domains.obs_build.collector import (
    ObsCollectError,
    ObsCollectionSummary,
    ObsTransport,
    ObsTransportError,
    UrllibObsClient,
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
    PyPiTransport,
    UpstreamRequirementsCollectError,
    UpstreamRequirementsCollectionSummary,
    UrllibPyPiClient,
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
    open_writer,
    read_meta_state,
    read_synced_head,
    sync_catalog_streams,
)
from lookout.kernel.sandbox import SandboxError, SandboxPool

HELP = "Collect SPEC, OBS, upstream versions, and direct dependencies once"


@dataclass(frozen=True, slots=True)
class StreamCollectReport:
    """Per-stream SPEC, OBS, upstream version, and dependency stage outcomes."""

    stream_id: str
    rpm_spec: SpecCollectionSummary | None
    rpm_spec_error: str | None
    obs_build: ObsCollectionSummary | None
    obs_build_error: str | None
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
        # Only a previously published source permits OBS or version checks on old names.
        if read_synced_head(writer, catalog, sid) is None:
            skipped = "skipped: no published inventory for this Git source"
            return StreamCollectReport(
                sid,
                None,
                spec_error,
                None,
                skipped,
                upstream_version_error=skipped,
                requires_error=skipped,
                upstream_requirements_error=skipped,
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


def _attach_upstream_versions(
    writer: sqlite3.Connection,
    catalog: ResolvedCatalog,
    reports: Sequence[StreamCollectReport],
    version_runner_factory: Callable[[], TrackRunner],
    github_token: SecretToken | None,
) -> tuple[StreamCollectReport, ...]:
    authorized = [r.stream_id for r in reports if r.upstream_version_error is None]
    if not authorized:
        return tuple(reports)
    try:
        summaries = collect_upstream_versions(
            writer,
            catalog,
            version_runner_factory(),
            stream_ids=authorized,
            github_token=github_token,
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
    writer: sqlite3.Connection,
    catalog: ResolvedCatalog,
    reports: Sequence[StreamCollectReport],
    pypi_client_factory: Callable[[], PyPiTransport],
) -> tuple[StreamCollectReport, ...]:
    authorized = [r.stream_id for r in reports if r.upstream_requirements_error is None]
    if not authorized:
        return tuple(reports)
    try:
        summaries = collect_upstream_requirements(
            writer, catalog, pypi_client_factory(), stream_ids=authorized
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


def collect_once(
    manager: CatalogManager,
    *,
    streams: Sequence[str] | None = None,
    sandbox_factory: Callable[[], AbstractContextManager[SandboxPool]] = SandboxPool,
    obs_client_factory: Callable[[str], ObsTransport] = UrllibObsClient,
    version_runner_factory: Callable[[], TrackRunner] = NvcheckerRunner,
    pypi_client_factory: Callable[[], PyPiTransport] = UrllibPyPiClient,
) -> CollectRunReport:
    """Synchronize catalog streams, run SPEC, OBS, and version passes, and drain dirty edges."""
    catalog = manager.current
    settings = manager.settings
    targets = select_target_streams(catalog, streams)

    with closing(open_writer(settings.db_path)) as writer:
        sync_catalog_streams(writer, catalog)
        with sandbox_factory() as sandbox:
            initial_reports = tuple(
                _collect_one_stream(
                    writer, catalog, stream, settings.data_dir, sandbox, obs_client_factory
                )
                for stream in targets
            )
        reports = _attach_upstream_versions(
            writer,
            catalog,
            initial_reports,
            version_runner_factory,
            settings.github_token,
        )
        drained = drain_pending_requires(writer)
        reports = _attach_requires(writer, catalog, reports)
        reports = _attach_upstream_requirements(writer, catalog, reports, pypi_client_factory)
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
    parser.set_defaults(handler=run)
