# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""P1 host and transport probes. Never open the configured database for writing."""

import argparse
import json
import platform
import shutil
import sqlite3
import sys
import time
from collections import Counter
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import asdict, dataclass
from functools import wraps
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal
from urllib.parse import quote

from httpx2 import Response

from lookout.config import CatalogManager, ConfigError, StreamConfig, VersionTrack
from lookout.domains.obs_build.collector import ObsClient, ObsTransportError
from lookout.domains.obs_build.collector._xml import ObsParseError, validate_obs_project_targets
from lookout.domains.rpm_spec.collector import build_sandbox_targets
from lookout.domains.rpm_spec.collector._git import SpecCollectError, resolve_remote_head
from lookout.domains.upstream_requirements.collector._pypi import (
    fetch_pypi_release_requirements,
    open_pypi_client,
)
from lookout.domains.upstream_version.collector import NvcheckerRunner, VersionCollectError
from lookout.kernel import SCHEMA_VERSION, StorageError, open_reader, open_writer
from lookout.kernel.sandbox import (
    SandboxError,
    SandboxPool,
    SpecEvalRequest,
    TargetSpecEvaluation,
)

_PROBE_SPEC = (
    b"Name: lookout-preflight\n"
    b"Version: 1.0\n"
    b"Release: 1%{?dist}\n"
    b"Summary: Preflight %{__python}\n"
    b"License: MIT\n"
    b"%description\n"
    b"Preflight probe.\n"
)
_PYPI_SAMPLE: tuple[tuple[str, str], ...] = (
    ("requests", "2.32.3"),
    ("urllib3", "2.2.3"),
    ("pytest", "8.3.4"),
)


@dataclass(frozen=True, slots=True)
class ProbeOutcome:
    """Single preflight check outcome."""

    name: str
    status: Literal["ok", "fail"]
    duration_ms: float
    detail: str


class _Failure(Exception):
    """Probe-owned diagnostic safe for the deployment log."""


def _probe[**P](check: Callable[P, str]) -> Callable[P, ProbeOutcome]:
    @wraps(check)
    def run(*args: P.args, **kwargs: P.kwargs) -> ProbeOutcome:
        name = check.__name__.removeprefix("probe_")
        start = time.perf_counter()
        status: Literal["ok", "fail"] = "fail"
        try:
            detail = check(*args, **kwargs)
            status = "ok"
        except _Failure as exc:
            detail = str(exc)
        except (
            OSError,
            ValueError,
            sqlite3.Error,
            StorageError,
            SandboxError,
            SpecCollectError,
            ObsTransportError,
            VersionCollectError,
        ) as exc:
            # External diagnostics may contain credentials, paths or response payloads.
            detail = type(exc).__name__
        return ProbeOutcome(name, status, round((time.perf_counter() - start) * 1000, 1), detail)

    return run


@_probe
def probe_host_and_paths(db_path: Path, data_dir: Path, *, expect_empty_db: bool) -> str:
    """Exercise actual WAL/schema setup on the same filesystem, never on the target."""
    if expect_empty_db:
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                db_path.with_name(db_path.name + suffix).lstat()
            except FileNotFoundError:
                continue
            raise _Failure("non-empty database location: main file or sidecar already exists")

    else:
        try:
            db_path.lstat()
        except FileNotFoundError:
            pass
        else:
            with closing(open_reader(db_path)):
                pass
    for directory in {data_dir, db_path.parent}:
        with TemporaryDirectory(dir=directory) as scratch:
            if directory == db_path.parent:
                with closing(open_writer(Path(scratch) / "probe.sqlite3")):
                    pass
    return (
        f"python={platform.python_version()} sqlite={sqlite3.sqlite_version} "
        f"os={platform.system()}/{platform.machine()} "
        f"schema={SCHEMA_VERSION} "
        f"db_free_gib={shutil.disk_usage(db_path.parent).free / 1024**3:.2f}"
    )


@_probe
def probe_rpm_sandbox(stream: StreamConfig) -> str:
    profile = stream.spec_macros
    if not {"dist", "__python"} <= profile.keys():
        raise _Failure("Declare dist and __python in the stream SPEC profile before deployment")
    targets = build_sandbox_targets(stream, None)
    with SandboxPool() as pool:
        result = pool.evaluate(SpecEvalRequest(_PROBE_SPEC, targets))
        runtime = pool.runtime_digest
    for t in targets:
        outcome = result.targets.get(t.target_id)
        if not isinstance(outcome, TargetSpecEvaluation) or (
            outcome.architecture,
            outcome.name,
            outcome.version,
            outcome.release,
            outcome.summary,
        ) != (
            t.architecture, "lookout-preflight", "1.0",
            "1" + profile["dist"], "Preflight " + profile["__python"],
        ):
            raise _Failure(f"SPEC evaluation failed for {t.target_id}")
    return f"evaluated_targets={len(targets)} parser_digest={runtime}"


@_probe
def probe_git_remote(stream: StreamConfig) -> str:
    """Use the collector's clean Git environment, not the invoking shell's proxy or repo."""
    try:
        head = resolve_remote_head(stream)
    except SpecCollectError as exc:
        raise _Failure(str(exc)) from None
    return f"head={head[:12]}"


@_probe
def probe_obs_api(stream: StreamConfig) -> str:
    with ObsClient.open(stream.obs_api_url, timeout_sec=15.0, attempts=1) as client:
        payload = client.get_bytes(f"/source/{quote(stream.obs_project, safe='')}/_meta")
    try:
        validate_obs_project_targets(payload, stream.obs_project, stream.targets.values())
    except ObsParseError:
        raise _Failure("invalid OBS metadata or missing configured target") from None
    return f"verified_targets={len(stream.targets)}"


@_probe
def probe_nvchecker(manager: CatalogManager) -> str:
    catalog = manager.current
    by_source: dict[str, VersionTrack] = {}
    for track in catalog.tracks.values():
        by_source.setdefault(track.source, track)
    if not by_source:
        raise _Failure("no tracks configured")
    # TOML order must not push the GitHub credential path out of the sample.
    sources = sorted(by_source, key=lambda source: source != "github")[:3]
    picked = {by_source[source].track_id: by_source[source] for source in sources}
    outcomes = NvcheckerRunner(timeout_sec=60.0).probe_tracks(
        picked, track_options=catalog.track_options, github_token=manager.settings.github_token
    )
    if outcomes.keys() != picked.keys():
        raise _Failure("incomplete nvchecker result set")
    failed = [track.source for key, track in picked.items() if outcomes[key].evidence is None]
    if failed:
        raise _Failure("no evidence from: " + ", ".join(failed))
    return "sources=" + ",".join(sources)


@_probe
def probe_pypi_pool() -> str:
    statuses: Counter[int] = Counter()
    validators = 0

    def record(response: Response) -> None:
        statuses[response.status_code] += 1

    with open_pypi_client() as client:
        client.event_hooks["response"].append(record)
        for name, version in _PYPI_SAMPLE:
            first = fetch_pypi_release_requirements(client, name, version)
            if first.release is None or first.release.status != "ok":
                raise _Failure(f"{name}: {first.error or 'unsupported release metadata'}")
            if first.etag:
                validators += 1
                second = fetch_pypi_release_requirements(
                    client, name, version, previous=first.release, etag=first.etag
                )
                # A conditional 200 is a valid replacement; only the wire status proves a 304.
                if second.release is None or second.release.status != "ok":
                    raise _Failure(f"{name}: conditional request failed")
    return (
        f"sample={len(_PYPI_SAMPLE)} etags={validators} "
        f"http_200={statuses[200]} revalidated_304={statuses[304]}"
    )


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Lookout NG P1.0 target-host preflight")
    parser.add_argument("--catalog-dir", type=Path, required=True, help="Base catalog directory")
    parser.add_argument("--overlay", type=Path, default=None, help="Optional host lookout.toml")
    parser.add_argument("--stream", default="creek", help="Stream ID to verify (default: creek)")
    parser.add_argument(
        "--expect-empty-db",
        action="store_true",
        help="Require that db_path and all SQLite sidecars are absent",
    )
    parser.add_argument(
        "--skip-network",
        action="store_true",
        help="Run only local host and RPM sandbox checks",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Execute P1.0 preflight probes and exit non-zero on any failure."""
    args = _parse_args(argv)
    try:
        manager = CatalogManager(args.catalog_dir, overlay_path=args.overlay)
        stream = manager.current.streams[args.stream]
    except ConfigError, KeyError:
        print("error: invalid configuration or disabled stream", file=sys.stderr)
        return 2

    host = probe_host_and_paths(
        manager.settings.db_path, manager.settings.data_dir, expect_empty_db=args.expect_empty_db
    )
    results = [host, probe_rpm_sandbox(stream)]
    network = not args.skip_network and all(item.status == "ok" for item in results)
    if network:
        results.extend(
            (
                probe_git_remote(stream),
                probe_obs_api(stream),
                probe_nvchecker(manager),
                probe_pypi_pool(),
            )
        )

    scope = "full" if network else "local"
    if args.json:
        report = {
            "stream": args.stream,
            "stream_fingerprint": stream.fingerprint,
            "catalog_digest": manager.current.catalog_digest,
            "scope": scope,
            "checks": [asdict(r) for r in results],
        }
        print(json.dumps(report, indent=2))
    else:
        print(f"scope={scope}")
        for item in results:
            tag = item.status.upper()
            print(f"[{tag:4}] {item.name:16} {item.duration_ms:7.1f} ms  {item.detail}")
    return 0 if all(item.status == "ok" for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
