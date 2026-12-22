# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""M1 multi-process Linux acceptance suite exercising `lookout collect` and `lookout serve`."""

import http.server
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Generator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

import httpx2
import pytest
from djlint.lint import linter as djlint_linter
from djlint.settings import Config as DjlintConfig

from lookout.config import ResolvedCatalog
from lookout.domains.obs_build.collector import ObsTransportError
from tests.domains.obs_build.conftest import FakeObsServer, make_fileinfo_xml, make_jobhist_xml
from tests.domains.rpm_spec.conftest import (
    has_native_linux_librpm_sandbox,
    init_origin_repo,
    run_git,
    write_repo_files,
)

_MACRO_BOOTSTRAP = (
    b"%openruyi_tag %{dist}1\n"
    b"%buildsystem_cmake_conf() %nil\n"
    b"%buildsystem_cmake_build() %nil\n"
    b"%buildsystem_cmake_install() %nil\n"
    b"%buildsystem_cmake_check() %nil\n"
)

_MACRO_PKG_SPEC_TEMPLATE = """\
Name:           {name}
Version:        1.0
Release:        1
Summary:        openRuyi RPM build macros ({name})
License:        MulanPSL-2.0

%description
Macro definitions for openRuyi SPEC evaluation.
"""

_OPENSSL_SPEC = b"""\
Name:           openssl
Version:        @VERSION@
Release:        1%{?openruyi_tag}
Summary:        Cryptography and TLS toolkit
License:        Apache-2.0
URL:            https://www.openssl.org/
BuildSystem:    cmake
Source0:        https://example.invalid/openssl-%{version}.tar.gz
Patch0:         0001-cve-fix.patch
Provides:       libssl.so.3 = %{version}
%ifarch riscv64
Requires:       glibc >= 2.38
%else
@X86_REQUIREMENT@
%endif

%package devel
Summary:        Development files for openssl
Requires:       %{name} = %{version}-%{release}

%description
OpenSSL toolkit evaluated inside confined librpm worker.

%changelog
* Tue Dec 15 2026 openRuyi Team <maintainers@openruyi.cn> - 3.3.2-1
- Backport upstream fix for CVE-2026-5555
"""

_OPENSBI_SPEC = b"""\
Name:           opensbi
Version:        1.5
Release:        1%{?openruyi_tag}
Summary:        RISC-V Open Source Supervisor Binary Interface
License:        BSD-2-Clause
ExclusiveArch:  riscv64
Requires:       libssl.so.3

%description
RISC-V exclusive firmware package.
"""


_RESULT = "/build/openruyi/_result"
_LISTING = "/api/v1/packages?sort=impact"
_OPENSSL = "/api/v1/packages/openssl"


def _openssl_spec(version: str, *, broken_x86: bool = False) -> bytes:
    x86 = b"%include missing-x86-only.inc" if broken_x86 else b"Requires: glibc >= 2.34"
    return _OPENSSL_SPEC.replace(b"@VERSION@", version.encode()).replace(b"@X86_REQUIREMENT@", x86)


def _commit(origin: Path, files: dict[str, bytes], title: str) -> None:
    write_repo_files(origin, files)
    run_git(origin, "add", "-A")
    run_git(origin, "commit", "-q", "-s", "-m", title)


def _seed_git_and_obs(origin: Path, obs: FakeObsServer) -> None:
    init_origin_repo(origin, "main")
    macros = ("rpm-config-openruyi", "openruyi-linux-build")
    _commit(
        origin,
        {
            "SPECS/rpm-config-openruyi/macros.aaa-bootstrap": _MACRO_BOOTSTRAP,
            **{
                f"SPECS/{pkg}/{pkg}.spec": _MACRO_PKG_SPEC_TEMPLATE.format(name=pkg).encode()
                for pkg in macros
            },
            "SPECS/openssl/openssl.spec": _openssl_spec("3.3.2"),
            "SPECS/openssl/0001-cve-fix.patch": (
                b"Subject: [PATCH] Mitigate CVE-2026-4444\n@@ -1 +1 @@\n-old\n+new\n"
            ),
            "SPECS/opensbi/opensbi.spec": _OPENSBI_SPEC,
        },
        "Initial openRuyi M1 package set",
    )
    versions = {"openssl": "MACRO-1.or1", "opensbi": "1.5-1", **dict.fromkeys(macros, "1.0-1")}
    for name in versions:
        obs.seed_package(name)
    obs.set_status("x86_64", "opensbi", "excluded")
    for tid, target in obs.targets.items():
        obs.histories[tid] = make_jobhist_xml(
            [
                dict(
                    package=name,
                    rev="1",
                    srcmd5=obs.source_index[name][1],
                    versrel=version,
                    bcnt="1",
                    endtime="1700000100",
                    code="succeeded",
                )
                for name, version in versions.items()
                if obs.statuses[tid][name][0] == "succeeded"
            ]
        )
        # An unresolved MACRO version requires verified binary headers on each target.
        rpm = f"openssl-3.3.2-1.or1.1.{target.architecture}.rpm"
        obs.binaries[(tid, "openssl")] = (rpm,)
        obs.fileinfos[(tid, "openssl", rpm)] = make_fileinfo_xml(
            filename=rpm,
            version="3.3.2",
            release="1.or1.1",
            arch=target.architecture,
            project=obs.project,
            repository=target.repository,
            srcmd5=obs.source_index["openssl"][1],
            package="openssl",
        )


@contextmanager
def _obs_server(obs: FakeObsServer) -> Generator[str]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            try:
                payload = obs.get_bytes(self.path)
            except ObsTransportError as err:
                self.send_error(err.status_code or 503)
                return
            # The crash test deliberately disconnects before the result arrives.
            with suppress(BrokenPipeError, ConnectionResetError):
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def _web_server(command: list[str]) -> Generator[httpx2.Client]:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    args = [*command, "--host", "127.0.0.1", "--port", str(port)]
    with (
        httpx2.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client,
        subprocess.Popen(args) as proc,
    ):
        try:
            deadline = time.monotonic() + 15
            while True:
                assert proc.poll() is None, f"lookout serve exited with {proc.returncode}"
                try:
                    assert client.get("/healthz").status_code == 200
                    break
                except httpx2.ConnectError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("lookout serve did not become live") from None
                    time.sleep(0.05)
            yield client
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def _report(stdout: str, stderr: str, code: int, *, expected: int = 0) -> dict[str, Any]:
    assert code == expected, stderr
    if expected == 1:
        assert "error: [creek/rpm_spec]" in stderr
    report = json.loads(stdout)
    assert [item["stream_id"] for item in report["streams"]] == ["creek"]
    return report


def _collect(command: list[str], *, expected: int = 0) -> dict[str, Any]:
    proc = subprocess.run(command, capture_output=True, encoding="utf-8", timeout=60)
    return _report(proc.stdout, proc.stderr, proc.returncode, expected=expected)


@contextmanager
def _paused_collect(
    command: list[str], obs: FakeObsServer
) -> Generator[tuple[subprocess.Popen[str], threading.Event]]:
    """Hold OBS after SPEC commits, without guessing the publication time from a sleep."""
    entered = threading.Event()
    resume = threading.Event()

    def hold_result(path: str) -> None:
        if path == _RESULT:
            entered.set()
            if not resume.wait(timeout=30):
                raise ObsTransportError("test OBS gate timed out")

    obs.on_get = hold_result
    try:
        with subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8"
        ) as proc:
            try:
                deadline = time.monotonic() + 20
                while not entered.wait(timeout=0.1):
                    if proc.poll() is not None:
                        stdout, stderr = proc.communicate()
                        pytest.fail(f"collect exited before OBS results: {stdout} {stderr}")
                    if time.monotonic() >= deadline:
                        pytest.fail("collector did not reach OBS results")
                yield proc, resume
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        resume.set()
        obs.on_get = None


def _install_local_nvchecker_stub(tmp_path: Path) -> tuple[Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls_log = tmp_path / "nvchecker_calls.log"
    stub = bin_dir / "nvchecker"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, sys, tomllib\n"
        "cfg_path = pathlib.Path(sys.argv[sys.argv.index('-c') + 1])\n"
        "cfg = tomllib.loads(cfg_path.read_text('utf-8'))\n"
        f"with pathlib.Path({str(calls_log)!r}).open('a', encoding='utf-8') as f:\n"
        "    f.write(','.join(k for k in cfg if k != '__config__') + '\\n')\n"
        "for k, v in (('opensbi', '1.5'), ('openssl', '3.4.0')):\n"
        "    if k in cfg:\n"
        "        print(json.dumps({'name': k, 'event': 'updated', 'version': v}))\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return bin_dir, calls_log


def _cold_start(web: httpx2.Client, command: list[str], nv_log: Path) -> tuple[int, str]:
    assert web.get("/readyz").status_code == 503
    report = _collect(command)
    first = report["streams"][0]
    assert first["rpm_spec"]["authoritative_packages"] == 4
    assert first["rpm_spec"]["evaluated_packages"] == 4
    assert first["rpm_spec"]["committed"] is True
    assert first["obs_build"]["updated_packages"] == 4
    assert first["obs_build"]["resolved_header_versions"] == 3
    assert first["obs_build"]["committed"] is True
    assert first["upstream_version"]["updated_packages"] == 2
    assert first["upstream_version"]["inactive_packages"] == 2
    assert first["upstream_version"]["committed"] is True
    assert nv_log.read_text(encoding="utf-8").splitlines() == ["opensbi,openssl"]

    ready = web.get("/readyz").raise_for_status().json()
    assert ready["revision"] == report["revision"]
    listing = web.get(_LISTING).raise_for_status()
    items = {item["name"]: item for item in listing.json()["items"]}
    assert items["openssl"]["reverse_dep_count"] == 1
    assert items["openssl"]["packaged_version"] == "3.3.2"
    assert items["openssl"]["packaged_release"] == "1.or1"
    assert items["openssl"]["version_state"] == "outdated"
    assert items["openssl"]["upstream_version"] == "3.4.0"
    assert items["openssl"]["target_builds"] == {
        "rva23": "succeeded",
        "rva20": "succeeded",
        "x86_64": "succeeded",
    }
    assert web.get("/api/v1/packages?q=devel").raise_for_status().json()["total"] == 1

    ssl = web.get(_OPENSSL).raise_for_status().json()
    assert ssl["spec"]["patch_cves"] == ["CVE-2026-4444"]
    assert ssl["spec"]["changelog_cves"] == ["CVE-2026-5555"]
    assert ssl["obs_build"]["current_source_match"] is True
    assert ssl["obs_build"]["last_successful_version"] == "3.3.2"
    assert ssl["upstream_version"]["fact_state"] == "outdated"
    assert ssl["upstream_version"]["latest_version"] == "3.4.0"
    assert ssl["upstream_version"]["track_label"] == "3.x"
    sbi = web.get("/api/v1/packages/opensbi").raise_for_status().json()
    assert sbi["spec"]["targets"]["rva23"]["status"] == "ok"
    assert sbi["spec"]["targets"]["x86_64"]["status"] == "not_applicable"
    for path in ("/", "/packages/openssl"):
        html = web.get(path).raise_for_status().text
        cfg = DjlintConfig("rendered.html", profile="html")
        assert djlint_linter(cfg, html, "rendered.html", "rendered.html") == {"rendered.html": []}
    return report["revision"], listing.headers["etag"]


def _check_unchanged_then_git_outage(
    web: httpx2.Client, command: list[str], obs: FakeObsServer, origin: Path, nv_log: Path
) -> int:
    revision, etag = _cold_start(web, command, nv_log)
    obs.requests.clear()
    second = _collect(command)
    assert second["revision"] == revision
    stage = second["streams"][0]
    assert stage["rpm_spec"]["evaluated_packages"] == 0
    assert stage["rpm_spec"]["skipped_fresh_packages"] == 4
    assert stage["obs_build"]["updated_packages"] == 0
    assert stage["obs_build"]["skipped_fresh_packages"] == 4
    assert stage["upstream_version"]["probed_tracks"] == 0
    assert stage["upstream_version"]["skipped_fresh_packages"] == 2
    assert (
        not stage["rpm_spec"]["committed"]
        and not stage["obs_build"]["committed"]
        and not stage["upstream_version"]["committed"]
    )
    assert obs.requests == [_RESULT]
    assert nv_log.read_text(encoding="utf-8").splitlines() == ["opensbi,openssl"]
    headers = {"If-None-Match": etag}
    assert web.get(_LISTING, headers=headers).status_code == 304

    offline = origin.rename(origin.with_name("origin-offline"))
    try:
        obs.set_status("x86_64", "openssl", "failed", "ld: undefined reference")
        third = _collect(command, expected=1)
    finally:
        offline.rename(origin)
    stage = third["streams"][0]
    assert stage["rpm_spec"] is None and stage["rpm_spec_error"]
    assert stage["obs_build"]["updated_packages"] == 1
    assert stage["obs_build"]["committed"] is True
    assert web.get(_LISTING, headers=headers).status_code == 200
    filtered = web.get("/api/v1/packages?select=build:x86_64=failed").raise_for_status().json()
    assert [pkg["name"] for pkg in filtered["items"]] == ["openssl"]
    ssl = web.get(_OPENSSL).raise_for_status().json()
    assert ssl["spec"]["version"] == "3.3.2"
    assert ssl["item"]["target_builds"]["x86_64"] == "failed"
    flavor = ssl["obs_build"]["targets"]["x86_64"]["flavors"][0]
    assert flavor["reason"] == "ld: undefined reference"
    return third["revision"]


def _check_partial_publication(
    web: httpx2.Client,
    command: list[str],
    obs: FakeObsServer,
    origin: Path,
    revision: int,
) -> int:
    _commit(
        origin,
        {"SPECS/openssl/openssl.spec": _openssl_spec("3.3.3", broken_x86=True)},
        "Update openssl with an x86-only include failure",
    )
    obs.set_status("x86_64", "openssl", "succeeded")
    xml = ET.fromstring(obs.get_bytes(_RESULT))
    x86 = obs.targets["x86_64"]
    block = next(
        el
        for el in xml
        if el.get("repository") == x86.repository and el.get("arch") == x86.architecture
    )
    ET.SubElement(block, "status", package="openssl", code="failed")
    obs.raw_overrides[_RESULT] = ET.tostring(xml)

    with _paused_collect(command, obs) as (proc, resume):
        # Each stage publishes separately. No web reader should wait on OBS network I/O.
        between = web.get(_OPENSSL).raise_for_status().json()
        listing = web.get(_LISTING).raise_for_status().json()
        assert revision < between["revision"] == listing["revision"]
        assert between["spec"]["targets"]["rva23"]["version"] == "3.3.3"
        assert between["item"]["target_builds"]["x86_64"] == "failed"
        resume.set()
        stdout, stderr = proc.communicate(timeout=60)
        report = _report(stdout, stderr, proc.returncode)

    assert report["streams"][0]["rpm_spec"]["partial_packages"] == 1
    assert report["streams"][0]["obs_build"]["degraded_packages"] == 4
    partial = web.get(_OPENSSL).raise_for_status().json()
    assert between["revision"] < partial["revision"] == report["revision"]
    specs = partial["spec"]["targets"]
    assert specs["rva23"]["status"] == "ok"
    assert specs["rva23"]["version"] == specs["rva20"]["version"] == "3.3.3"
    assert specs["x86_64"]["status"] == "error"
    assert partial["obs_build"]["targets"]["rva23"]["raw_status"] == "succeeded"
    assert partial["obs_build"]["targets"]["x86_64"]["status_error"]
    rv_ok = web.get("/api/v1/packages?select=build:rva23=succeeded").raise_for_status().json()
    assert "openssl" in {p["name"] for p in rv_ok["items"]}
    return report["revision"]


def _check_crash_recovery(
    web: httpx2.Client,
    command: list[str],
    obs: FakeObsServer,
    origin: Path,
    revision: int,
) -> None:
    _commit(origin, {"SPECS/openssl/openssl.spec": _openssl_spec("3.3.3")}, "Repair x86 include")
    obs.raw_overrides.clear()
    with _paused_collect(command, obs) as (proc, _):
        proc.kill()
        assert proc.wait(timeout=5) == -signal.SIGKILL

    interrupted = web.get(_OPENSSL).raise_for_status().json()
    assert interrupted["revision"] > revision
    assert interrupted["spec"]["targets"]["x86_64"]["status"] == "ok"
    assert interrupted["obs_build"]["targets"]["x86_64"]["status_error"]

    report = _collect(command)
    assert report["streams"][0]["rpm_spec"]["evaluated_packages"] == 0
    assert report["streams"][0]["obs_build"]["committed"] is True
    recovered = web.get(_OPENSSL).raise_for_status().json()
    assert interrupted["revision"] < recovered["revision"] == report["revision"]
    assert recovered["spec"]["version"] == "3.3.3"
    assert recovered["item"]["target_builds"] == dict.fromkeys(obs.targets, "succeeded")
    assert recovered["obs_build"]["current_source_match"] is True


@pytest.mark.skipif(
    not has_native_linux_librpm_sandbox(),
    reason="requires unprivileged Linux with Landlock ABI >= 6, libseccomp, and python3-rpm",
)
def test_m1_end_to_end_cli_collect_and_serve_lifecycle(
    repo_root: Path,
    fixture_catalog_dir: Path,
    fixture_catalog: ResolvedCatalog,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(repo_root)
    # Inherit PYTHONPATH so the native gate runs the installed wheel, not the mounted src/.
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    bin_dir, nv_log = _install_local_nvchecker_stub(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")]))
    origin = tmp_path / "origin"
    creek = fixture_catalog.streams["creek"]
    obs = FakeObsServer(creek.obs_project, dict(creek.targets))
    _seed_git_and_obs(origin, obs)
    overlay = tmp_path / "lookout.toml"
    args = ["--catalog-dir", str(fixture_catalog_dir), "--overlay", str(overlay)]
    cli = [sys.executable, "-B", "-m", "lookout.cli"]
    command = [*cli, "collect", *args, "--stream", "creek"]
    with _obs_server(obs) as obs_url:
        overlay.write_text(
            "[runtime]\n"
            f'db_path = "{tmp_path.as_posix()}/state/lookout.sqlite3"\n'
            f'data_dir = "{tmp_path.as_posix()}/data"\n'
            'enabled_streams = ["creek"]\n\n'
            "[streams.creek]\n"
            f'git_repo_url = "{origin.resolve().as_uri()}"\n'
            f'obs_api_url = "{obs_url}"\n\n'
            # Other tests use opensbi as the untracked control.
            "[versions.opensbi]\n"
            'source = "github"\n'
            'github = "riscv-software-src/opensbi"\n',
            encoding="utf-8",
        )
        with _web_server([*cli, "serve", *args]) as web:
            revision = _check_unchanged_then_git_outage(web, command, obs, origin, nv_log)
            revision = _check_partial_publication(web, command, obs, origin, revision)
            _check_crash_recovery(web, command, obs, origin, revision)
