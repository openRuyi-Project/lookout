# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Shared in-memory OBS transport fake and SQLite harness for obs_build contract tests."""

import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from urllib.parse import unquote

import pytest

from lookout.config import ResolvedCatalog
from lookout.config.catalog import assemble_resolved_catalog
from lookout.config.streams import BuildTarget
from lookout.domains.obs_build import OBS_DOMAIN_ID, ObsBuildFact, decode_obs_build_fact
from lookout.domains.obs_build.collector import (
    ObsCollectionSummary,
    ObsScheduleConfig,
    ObsTransportError,
    collect_stream_obs,
)
from lookout.kernel import (
    CapabilitySpec,
    FilterQuery,
    PackageSourceWrite,
    commit_package_batch,
    open_writer,
    query_packages,
    sync_catalog_streams,
)

DEFAULT_OBS_SCHEDULE = ObsScheduleConfig(
    stale_after_sec=3600,
    status_interval_sec=60,
    metadata_interval_sec=300,
    history_interval_sec=300,
    retry_base_sec=120,
    retry_max_sec=1800,
    history_version_batch_size=12,
)


def make_jobhist_xml(entries: Sequence[Mapping[str, str]]) -> bytes:
    """Encode a <jobhistlist> XML payload from attribute dictionaries."""
    parts = ["<jobhistlist>"]
    for item in entries:
        attrs = " ".join(f'{k}="{v}"' for k, v in item.items())
        parts.append(f"<jobhist {attrs}/>")
    parts.append("</jobhistlist>")
    return "".join(parts).encode()


def make_fileinfo_xml(
    *,
    filename: str,
    version: str,
    release: str,
    arch: str,
    project: str,
    repository: str,
    srcmd5: str,
    package: str,
    mtime: str | int | None = 1_788_813_624,
) -> bytes:
    """Encode a verified OBS <fileinfo> XML payload bound to project/repo/srcmd5-package."""
    mtime_xml = "" if mtime is None else f"<mtime>{mtime}</mtime>"
    disturl = f"obs://private/{project}/{repository}/{srcmd5}-{package}"
    return (
        f'<fileinfo filename="{filename}">'
        f"<version>{version}</version>"
        f"<release>{release}</release>"
        f"<arch>{arch}</arch>"
        f"<disturl>{disturl}</disturl>"
        f"{mtime_xml}"
        f"</fileinfo>"
    ).encode()


def _new_inventory() -> dict[str, tuple[str, ...]]:
    return {}


def _new_source_index() -> dict[str, tuple[str, str]]:
    return {}


def _new_statuses() -> dict[str, dict[str, tuple[str, str | None]]]:
    return {}


def _new_bytes_map() -> dict[str, bytes]:
    return {}


def _new_binaries() -> dict[tuple[str, str], tuple[str, ...]]:
    return {}


def _new_fileinfos() -> dict[tuple[str, str, str], bytes]:
    return {}


def _new_str_set() -> set[str]:
    return set()


def _new_str_list() -> list[str]:
    return []


@dataclass
class FakeObsServer:
    """Deterministic in-memory OBS endpoint fake implementing ObsTransport."""

    project: str
    targets: dict[str, BuildTarget]
    inventory: dict[str, tuple[str, ...]] = field(default_factory=_new_inventory)
    source_index: dict[str, tuple[str, str]] = field(default_factory=_new_source_index)
    statuses: dict[str, dict[str, tuple[str, str | None]]] = field(default_factory=_new_statuses)
    histories: dict[str, bytes] = field(default_factory=_new_bytes_map)
    binaries: dict[tuple[str, str], tuple[str, ...]] = field(default_factory=_new_binaries)
    fileinfos: dict[tuple[str, str, str], bytes] = field(default_factory=_new_fileinfos)
    fail_substrings: set[str] = field(default_factory=_new_str_set)
    omit_result_targets: set[str] = field(default_factory=_new_str_set)
    raw_overrides: dict[str, bytes] = field(default_factory=_new_bytes_map)
    on_get: object = None
    requests: list[str] = field(default_factory=_new_str_list)

    def seed_package(
        self,
        owner: str,
        *,
        flavors: Sequence[str] | None = None,
        srcmd5: str | None = None,
        rev: str = "1",
        status: str = "succeeded",
        details: str | None = None,
    ) -> None:
        """Register an OBS package (with optional multibuild flavors) across all targets."""
        fl_tuple = tuple(flavors) if flavors is not None else (owner,)
        self.inventory[owner] = fl_tuple
        self.source_index[owner] = (rev, srcmd5 if srcmd5 is not None else f"md5-{owner}")
        for tid in self.targets:
            t_map = self.statuses.setdefault(tid, {})
            for fl in fl_tuple:
                t_map[fl] = (status, details)

    def set_status(
        self,
        target_id: str,
        flavor: str,
        code: str,
        details: str | None = None,
    ) -> None:
        self.statuses.setdefault(target_id, {})[flavor] = (code, details)

    def get_bytes(self, path: str) -> bytes:
        self.requests.append(path)
        if callable(self.on_get):
            self.on_get(path)
        for token in self.fail_substrings:
            if token in path:
                raise ObsTransportError(f"simulated OBS failure for {token}")
        if path in self.raw_overrides:
            return self.raw_overrides[path]

        if path == f"/source/{self.project}/_meta":
            repos = "".join(
                f'<repository name="{t.repository}"><arch>{t.architecture}</arch></repository>'
                for t in self.targets.values()
            )
            return f'<project name="{self.project}">{repos}</project>'.encode()

        if path == f"/source/{self.project}":
            entries: list[str] = []
            for owner, fl_list in self.inventory.items():
                for fl in fl_list:
                    origin_attr = "" if fl == owner else f' originpackage="{owner}"'
                    entries.append(f'<entry name="{fl}"{origin_attr}/>')
            return f"<directory>{''.join(entries)}</directory>".encode()

        if path == f"/source/{self.project}?view=info&parse=1":
            items = "".join(
                f'<sourceinfo package="{pkg}" rev="{rev}" srcmd5="{md5}"/>'
                for pkg, (rev, md5) in self.source_index.items()
            )
            return f"<sourceinfolist>{items}</sourceinfolist>".encode()

        if path == f"/build/{self.project}/_result":
            blocks: list[str] = []
            for tid, target in self.targets.items():
                if tid in self.omit_result_targets:
                    continue
                st_items: list[str] = []
                for fl, (code, details) in self.statuses.get(tid, {}).items():
                    det_xml = "" if not details else f"<details>{details}</details>"
                    st_items.append(f'<status package="{fl}" code="{code}">{det_xml}</status>')
                blocks.append(
                    f'<result project="{self.project}" repository="{target.repository}" '
                    f'arch="{target.architecture}">{"".join(st_items)}</result>'
                )
            return f"<resultlist>{''.join(blocks)}</resultlist>".encode()

        if path.endswith("/_jobhistory?code=lastfailures"):
            parts = path.split("/")
            repo, arch = unquote(parts[3]), unquote(parts[4])
            tid = next(
                t_id
                for t_id, t in self.targets.items()
                if (t.repository, t.architecture) == (repo, arch)
            )
            return self.histories.get(tid, b"<jobhistlist/>")

        if path.endswith("?view=binaryversions"):
            parts = path.removesuffix("?view=binaryversions").split("/")
            repo, arch, flavor = unquote(parts[3]), unquote(parts[4]), unquote(parts[5])
            tid = next(
                t_id
                for t_id, t in self.targets.items()
                if (t.repository, t.architecture) == (repo, arch)
            )
            bins = "".join(f'<binary name="{b}"/>' for b in self.binaries.get((tid, flavor), ()))
            return f"<binaryversionlist>{bins}</binaryversionlist>".encode()

        if path.endswith("?view=fileinfo"):
            parts = path.removesuffix("?view=fileinfo").split("/")
            repo, arch = unquote(parts[3]), unquote(parts[4])
            flavor, fname = unquote(parts[5]), unquote(parts[6])
            tid = next(
                t_id
                for t_id, t in self.targets.items()
                if (t.repository, t.architecture) == (repo, arch)
            )
            payload = self.fileinfos.get((tid, flavor, fname))
            if payload is None:
                raise ObsTransportError("OBS HTTP 404", status_code=404)
            return payload

        raise ObsTransportError("OBS HTTP 404", status_code=404)


@dataclass
class ObsTestEnv:
    """SQLite writer, catalog, and FakeObsServer harness for obs_build collector tests."""

    tmp_path: Path
    shipped_catalog: ResolvedCatalog
    writer: sqlite3.Connection
    catalog: ResolvedCatalog
    obs: FakeObsServer
    schedule: ObsScheduleConfig = DEFAULT_OBS_SCHEDULE

    def seed_spec_packages(
        self,
        packages: Sequence[tuple[str, str | None, str | None]],
        *,
        capabilities: Mapping[str, Sequence[CapabilitySpec]] | None = None,
        now: int = 50,
    ) -> None:
        """Insert SPEC-owned packages into SQLite without touching OBS tables."""
        cap_map = capabilities or {}
        sources = [
            PackageSourceWrite(
                stream_id="creek",
                name=name,
                spec_commit=commit,
                packaged_version=ver,
                capabilities=tuple(cap_map[name]) if name in cap_map else None,
            )
            for name, commit, ver in packages
        ]
        commit_package_batch(self.writer, sources=sources, now=now)

    def configure_creek_targets(
        self,
        targets: Mapping[str, BuildTarget],
        *,
        now: int,
    ) -> None:
        """Update creek targets in catalog and sync_catalog_streams in SQLite."""
        self.reconfigure_creek(targets=targets, now=now)

    def reconfigure_creek(
        self,
        *,
        obs_api_url: str | None = None,
        obs_project: str | None = None,
        obs_web_url: str | None = None,
        targets: Mapping[str, BuildTarget] | None = None,
        now: int,
    ) -> None:
        """Update creek OBS service or target settings and sync_catalog_streams in SQLite."""
        creek = self.catalog.streams["creek"]
        next_targets = dict(targets) if targets is not None else dict(creek.targets)
        updated_creek = replace(
            creek,
            obs_api_url=creek.obs_api_url if obs_api_url is None else obs_api_url,
            obs_project=creek.obs_project if obs_project is None else obs_project,
            obs_web_url=creek.obs_web_url if obs_web_url is None else obs_web_url,
            targets=MappingProxyType(next_targets),
        )
        streams = dict(self.catalog.streams)
        streams["creek"] = updated_creek
        self.catalog = assemble_resolved_catalog(
            streams,
            self.catalog.packages,
            self.catalog.tracks,
            self.catalog.track_options,
        )
        if obs_project is not None:
            self.obs.project = obs_project
        if targets is not None:
            self.obs.targets = next_targets
        sync_catalog_streams(self.writer, self.catalog, now=now)

    def query_facet_names(self, select_param: str, *, now: int) -> list[str]:
        """Return matching package names for a single read-plane facet filter."""
        page = query_packages(
            self.writer,
            stream_id="creek",
            filters=FilterQuery.from_select_params([select_param]),
            now=now,
        )
        return [item.name for item in page.items]

    def collect(
        self,
        *,
        now: int,
        status_only: bool = False,
        schedule: ObsScheduleConfig | None = None,
    ) -> ObsCollectionSummary:
        return collect_stream_obs(
            self.writer,
            self.catalog,
            "creek",
            self.obs,
            schedule=schedule or self.schedule,
            status_only=status_only,
            now=now,
        )

    def read_fact(self, name: str) -> ObsBuildFact:
        row = self.writer.execute(
            "SELECT o.fact_json FROM observations AS o "
            "JOIN packages AS p USING (pkg_id) "
            "WHERE p.stream_id = 'creek' AND p.name = ? AND o.domain = ?",
            (name, OBS_DOMAIN_ID),
        ).fetchone()
        assert row is not None and row["fact_json"] is not None
        return decode_obs_build_fact(str(row["fact_json"]))

    def read_obs_row(self, name: str) -> sqlite3.Row:
        row = self.writer.execute(
            "SELECT o.* FROM observations AS o "
            "JOIN packages AS p USING (pkg_id) "
            "WHERE p.stream_id = 'creek' AND p.name = ? AND o.domain = ?",
            (name, OBS_DOMAIN_ID),
        ).fetchone()
        assert row is not None
        return row

    def read_target_builds(self, name: str) -> dict[str, str]:
        rows = self.writer.execute(
            "SELECT b.target_id, b.build_state FROM package_builds AS b "
            "JOIN packages AS p USING (pkg_id) "
            "WHERE p.stream_id = 'creek' AND p.name = ? ORDER BY b.target_id",
            (name,),
        ).fetchall()
        return {str(r["target_id"]): str(r["build_state"]) for r in rows}


@pytest.fixture
def obs_env(tmp_path: Path, shipped_catalog: ResolvedCatalog) -> Iterator[ObsTestEnv]:
    writer = open_writer(tmp_path / "lookout.sqlite3", now=10)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=20)
        creek = shipped_catalog.streams["creek"]
        fake_obs = FakeObsServer(project=creek.obs_project, targets=dict(creek.targets))
        yield ObsTestEnv(
            tmp_path=tmp_path,
            shipped_catalog=shipped_catalog,
            writer=writer,
            catalog=shipped_catalog,
            obs=fake_obs,
        )
    finally:
        writer.close()
