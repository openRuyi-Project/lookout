# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Shared Git, SQLite WAL, and fixture sandbox infrastructure for rpm_spec tests."""

import ctypes
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
from collections.abc import Generator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from lookout.config import PackagePolicy, PackageRules, ResolvedCatalog, StreamConfig
from lookout.config.catalog import assemble_resolved_catalog
from lookout.domains.rpm_spec.collector import (
    SpecCollectionSummary,
    SpecScheduleConfig,
    collect_stream_specs,
)
from lookout.domains.rpm_spec.models import SpecFact, decode_spec_fact
from lookout.kernel import open_writer, sync_catalog_streams
from lookout.kernel._sandbox_linux import MIN_LANDLOCK_ABI
from lookout.kernel.sandbox import SandboxConfig, SandboxPool

DEFAULT_SCHEDULE = SpecScheduleConfig(
    stale_after_sec=3600,
    recheck_interval_sec=1800,
    retry_base_sec=300,
    retry_max_sec=3600,
)


def has_native_linux_librpm_sandbox() -> bool:
    """Return whether the host supports unprivileged Landlock, seccomp, and python3-rpm."""
    if sys.platform != "linux" or importlib.util.find_spec("rpm") is None:
        return False
    try:
        ctypes.CDLL("libseccomp.so.2")
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        abi = int(libc.syscall(444, ctypes.c_void_p(), ctypes.c_size_t(0), ctypes.c_uint(1)))
        return abi >= MIN_LANDLOCK_ABI and os.getuid() != 0
    except OSError:
        return False


def fixture_spec_bytes(doc: Mapping[str, object]) -> bytes:
    """Encode a canned fixture_test SPEC document as compact UTF-8 JSON bytes."""
    return json.dumps(dict(doc), separators=(",", ":")).encode("utf-8")


def run_git(repo: Path, *args: str) -> str:
    """Run a deterministic isolated git command inside repo."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_AUTHOR_NAME": "Lookout Test",
        "GIT_AUTHOR_EMAIL": "test@openruyi.cn",
        "GIT_COMMITTER_NAME": "Lookout Test",
        "GIT_COMMITTER_EMAIL": "test@openruyi.cn",
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": str(repo.parent),
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        encoding="utf-8",
        env=env,
        check=True,
    )
    return proc.stdout.strip()


def init_origin_repo(origin: Path, branch: str = "main") -> None:
    """Initialize a quiet local origin repository checked out on branch."""
    origin.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "-q", "-b", branch, str(origin)],
        check=True,
        capture_output=True,
    )


def write_repo_files(repo: Path, files: Mapping[str, bytes]) -> None:
    """Write relative POSIX file paths into a local Git working tree."""
    for rel, content in files.items():
        full = repo / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(content)


def build_test_catalog(
    shipped_catalog: ResolvedCatalog,
    origin: Path,
    *,
    extra_policies: Mapping[str, PackagePolicy] | None = None,
    macro_packages: tuple[str, ...] = (),
    streams: Mapping[str, StreamConfig] | None = None,
) -> ResolvedCatalog:
    """Build a ResolvedCatalog pointing stream Git URLs at a local test origin."""
    if streams is None:
        stream_map: dict[str, StreamConfig] = {
            sid: replace(
                shipped_catalog.streams[sid],
                git_repo_url=str(origin),
                spec_macro_packages=macro_packages,
            )
            for sid in ("creek", "2027")
        }
    else:
        stream_map = {
            sid: replace(stream, git_repo_url=str(origin)) for sid, stream in streams.items()
        }
    packages = dict(shipped_catalog.packages)
    for pkg_name, policy in (extra_policies or {}).items():
        packages[pkg_name] = PackageRules(shared=policy)
    return assemble_resolved_catalog(
        stream_map,
        packages,
        shipped_catalog.tracks,
        shipped_catalog.track_options,
    )


@dataclass
class SpecTestEnv:
    """Explicit harness managing origin Git, bare clone, SQLite writer, and fixture sandbox."""

    tmp_path: Path
    shipped_catalog: ResolvedCatalog
    origin: Path
    bare_repo: Path
    writer: sqlite3.Connection
    pool: SandboxPool
    catalog: ResolvedCatalog
    schedule: SpecScheduleConfig = DEFAULT_SCHEDULE

    def configure(
        self,
        *,
        extra_policies: Mapping[str, PackagePolicy] | None = None,
        macro_packages: tuple[str, ...] = (),
        streams: Mapping[str, StreamConfig] | None = None,
        now: int = 100,
    ) -> None:
        self.catalog = build_test_catalog(
            self.shipped_catalog,
            self.origin,
            extra_policies=extra_policies,
            macro_packages=macro_packages,
            streams=streams,
        )
        sync_catalog_streams(self.writer, self.catalog, now=now)

    def git(self, *args: str) -> str:
        return run_git(self.origin, *args)

    def write_files(self, files: Mapping[str, bytes]) -> None:
        write_repo_files(self.origin, files)

    def write_spec(self, pkg: str, doc: Mapping[str, object]) -> None:
        self.write_files({f"SPECS/{pkg}/{pkg}.spec": fixture_spec_bytes(doc)})

    def commit(self, message: str, *, signoff: bool = True) -> str:
        self.git("add", "-A")
        args = ["commit", "-q", "--allow-empty", "-m", message]
        if signoff:
            args.append("-s")
        self.git(*args)
        return self.git("rev-parse", "HEAD")

    def collect(
        self,
        stream_id: str = "creek",
        *,
        now: int,
        use_bare: bool = False,
        fetch_remote: bool = False,
        target_macros: Mapping[str, Mapping[str, str]] | None = None,
    ) -> SpecCollectionSummary:
        repo = self.bare_repo if use_bare else self.origin
        return collect_stream_specs(
            self.writer,
            self.catalog,
            stream_id,
            repo,
            self.pool,
            fetch_remote=fetch_remote,
            target_macros=target_macros,
            schedule=self.schedule,
            now=now,
        )

    def pkg_row(self, name: str, *, stream_id: str = "creek") -> sqlite3.Row:
        row = self.writer.execute(
            "SELECT * FROM packages WHERE stream_id = ? AND name = ?",
            (stream_id, name),
        ).fetchone()
        assert isinstance(row, sqlite3.Row)
        return row

    def obs_row(
        self,
        name: str,
        *,
        stream_id: str = "creek",
        domain: str = "rpm_spec",
    ) -> sqlite3.Row:
        row = self.writer.execute(
            """
            SELECT o.* FROM observations AS o
            JOIN packages AS p ON p.pkg_id = o.pkg_id
            WHERE p.stream_id = ? AND p.name = ? AND o.domain = ?
            """,
            (stream_id, name, domain),
        ).fetchone()
        assert isinstance(row, sqlite3.Row)
        return row

    def fact(self, name: str, *, stream_id: str = "creek") -> SpecFact:
        raw_json = self.obs_row(name, stream_id=stream_id)["fact_json"]
        assert isinstance(raw_json, str)
        return decode_spec_fact(raw_json)

    def capability_targets(self, name: str, *, stream_id: str = "creek") -> list[str]:
        return [
            str(r[0])
            for r in self.writer.execute(
                """
                SELECT pc.target_id FROM package_capabilities AS pc
                JOIN packages AS p ON p.pkg_id = pc.pkg_id
                WHERE p.stream_id = ? AND p.name = ? ORDER BY pc.target_id
                """,
                (stream_id, name),
            )
        ]


@pytest.fixture
def spec_env(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> Generator[SpecTestEnv]:
    """Provide an initialized local Git origin, SQLite WAL writer, and fixture sandbox."""
    origin = tmp_path / "origin"
    init_origin_repo(origin, "main")
    bare_repo = tmp_path / "managed.git"
    catalog = build_test_catalog(shipped_catalog, origin)
    writer = open_writer(tmp_path / "spec.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, catalog, now=100)
        with SandboxPool(
            SandboxConfig(max_workers=2, strict_confinement=False, backend="fixture_test")
        ) as pool:
            yield SpecTestEnv(
                tmp_path=tmp_path,
                shipped_catalog=shipped_catalog,
                origin=origin,
                bare_repo=bare_repo,
                writer=writer,
                pool=pool,
                catalog=catalog,
            )
    finally:
        writer.close()
