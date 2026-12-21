# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Native Linux Landlock + seccomp + librpm end-to-end Git-to-SQLite SPEC collection test."""

from contextlib import closing
from pathlib import Path

import pytest

from lookout.config import ResolvedCatalog
from lookout.domains.rpm_spec.collector import collect_stream_specs
from lookout.domains.rpm_spec.models import DisabledCheck, decode_spec_fact
from lookout.kernel import EMPTY_FILTERS, open_writer, query_packages, sync_catalog_streams
from lookout.kernel.sandbox import SandboxConfig, SandboxPool
from tests.domains.rpm_spec.conftest import (
    build_test_catalog,
    has_native_linux_librpm_sandbox,
    init_origin_repo,
    run_git,
    write_repo_files,
)

_REAL_SPEC = b"""\
Name:           zstd-bundled-demo
Version:        1.5.6
Release:        2.ruyi%{?openruyi_tag}
Summary:        Real RPM SPEC evaluated in Landlock+seccomp worker
License:        BSD-3-Clause
URL:            https://facebook.github.io/zstd/
BuildSystem:    cmake
Source0:        https://example.invalid/zstd-1.5.6.tar.gz
Source1:        zstd-1.5.6-vendor.tar.zst
Patch0:         0001-security-fix.patch
Provides:       bundled(xxhash) = 0.8.2
BuildRequires:  cmake >= 3.24
%ifarch riscv64
Requires:       glibc >= 2.38
%else
Requires:       glibc >= 2.34
%endif

%package devel
Summary:        Headers for zstd-bundled-demo
Requires:       %{name} = %{version}-%{release}

%description
Native Linux end-to-end Git bare clone to SQLite WAL test.

%changelog
* Mon Dec 14 2026 openRuyi Team <maintainers@openruyi.cn> - 1.5.6-2
- Backport fix for CVE-2026-5555
"""

_RISCV_ONLY_SPEC = b"""\
%bcond tests 0
Name:           opensbi-rv-demo
Version:        1.5
Release:        1.ruyi
Summary:        RISC-V Supervisor Binary Interface
License:        BSD-2-Clause
ExclusiveArch:  riscv64
Provides:       opensbi-firmware = 1.5

%description
RISC-V exclusive package verifying RPMSPEC_NONE vs RPMSPEC_ANYARCH classification.

%if %{with tests}
%check
make check
%endif
"""


@pytest.mark.skipif(
    not has_native_linux_librpm_sandbox(),
    reason="requires unprivileged Linux with Landlock ABI >= 6, libseccomp, and python3-rpm",
)
def test_native_linux_confined_git_to_sqlite_spec_collection(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    origin = tmp_path / "linux_origin"
    init_origin_repo(origin, "main")
    write_repo_files(
        origin,
        {
            "SPECS/rpm-config-openruyi/macros.aaa-bootstrap": (
                b"%openruyi_tag .or1\n"
                b"%buildsystem_cmake_conf() %nil\n"
                b"%buildsystem_cmake_build() %nil\n"
                b"%buildsystem_cmake_install() %nil\n"
                b"%buildsystem_cmake_check() %nil\n"
            ),
            "SPECS/zstd-bundled-demo/zstd-bundled-demo.spec": _REAL_SPEC,
            "SPECS/zstd-bundled-demo/0001-security-fix.patch": (
                b"Subject: [PATCH] Mitigate CVE-2026-4444\n@@ -1 +1 @@\n-old\n+new\n"
            ),
            "SPECS/opensbi-rv-demo/opensbi-rv-demo.spec": _RISCV_ONLY_SPEC,
        },
    )
    run_git(origin, "add", "-A")
    run_git(origin, "commit", "-q", "-s", "-m", "Add zstd-bundled-demo real SPEC")
    head_sha = run_git(origin, "rev-parse", "HEAD")

    catalog = build_test_catalog(
        shipped_catalog,
        origin,
        macro_packages=("rpm-config-openruyi",),
    )
    bare_repo = tmp_path / "linux_bare.git"
    writer = open_writer(tmp_path / "linux_e2e.sqlite3", now=100)
    try:
        sync_catalog_streams(writer, catalog, now=100)
        with SandboxPool(
            SandboxConfig(max_workers=2, strict_confinement=True, backend="librpm")
        ) as pool:
            summary = collect_stream_specs(
                writer,
                catalog,
                "creek",
                bare_repo,
                pool,
                fetch_remote=True,
                now=100,
            )
            assert summary.head_commit == head_sha
            assert summary.evaluated_packages == 2
            assert summary.partial_packages == 0
            assert summary.failed_packages == 0

            listing = query_packages(
                writer,
                stream_id="creek",
                q="bundled-demo-devel",
                filters=EMPTY_FILTERS,
                now=105,
            )
            assert len(listing.items) == 1
            row = listing.items[0]
            assert row.name == "zstd-bundled-demo"
            assert row.buildsystem == "cmake"
            assert row.source_state == "ok"

            raw_fact = str(
                writer.execute(
                    "SELECT fact_json FROM observations WHERE pkg_id = ? AND domain = 'rpm_spec'",
                    (row.pkg_id,),
                ).fetchone()[0]
            )
            fact = decode_spec_fact(raw_fact)
            assert fact.version == "1.5.6"
            assert fact.release == "2.ruyi.or1"
            assert fact.patch_cves == ("CVE-2026-4444",)
            assert fact.changelog_cves == ("CVE-2026-5555",)
            assert fact.cve_ids == ("CVE-2026-4444", "CVE-2026-5555")
            assert fact.vendor_artifacts == ("zstd-1.5.6-vendor.tar.zst",)
            assert fact.bundled_provides == ("bundled(xxhash) = 0.8.2",)
            assert fact.has_bundled_vendor is True
            assert fact.targets["rva23"].check_state == "unresolved"

            for tid, expected_ver in (("rva23", ">= 2.38"), ("x86_64", ">= 2.34")):
                glibc_constraint = writer.execute(
                    """
                    SELECT version_constraint FROM package_capabilities
                    WHERE pkg_id = ? AND target_id = ?
                      AND capability_name = 'glibc' AND relation = 'requires_run'
                    """,
                    (row.pkg_id, tid),
                ).fetchone()[0]
                assert glibc_constraint == expected_ver

            sbi_raw = str(
                writer.execute(
                    """
                    SELECT o.fact_json FROM observations AS o
                    JOIN packages AS p ON p.pkg_id = o.pkg_id
                    WHERE p.name = 'opensbi-rv-demo' AND o.domain = 'rpm_spec'
                    """
                ).fetchone()[0]
            )
            sbi_fact = decode_spec_fact(sbi_raw)
            assert sbi_fact.version == "1.5"
            assert sbi_fact.targets["rva23"].status == "ok"
            assert sbi_fact.targets["rva23"].disabled_by == DisabledCheck(1, "tests")
            assert sbi_fact.targets["x86_64"].status == "not_applicable"
            assert sbi_fact.targets["x86_64"].disabled_by is None
    finally:
        writer.close()


@pytest.mark.skipif(
    not has_native_linux_librpm_sandbox(), reason="requires native confined librpm"
)
def test_project_profile_preserves_unknown_buildroot_inputs(
    shipped_catalog: ResolvedCatalog, tmp_path: Path,
) -> None:
    spec = b"""Name: profile
Version: 1
Release: 2%{?dist}
License: MIT
Summary: interpreter %{__python}
%requires_ge libplasma
%description
Profile check
%check
%buildsystem_golangmodules_check -run '^$'
"""
    query = b"%requires_ge() %(rpm -q --qf 'Requires: %%{name} >= %%{epoch}:%%{version}' %*)"

    origin = tmp_path / "origin"
    init_origin_repo(origin, "main")
    write_repo_files(origin, {
        "SPECS/rpm-config-openruyi/macros": query + b"\n",
        "SPECS/rpm-config-openruyi/macros.aaa-go": b"%buildsystem_golangmodules_check() %nil\n",
        "SPECS/profile/profile.spec": spec,
        # A second package must not silently disappear from an unsupported invocation.
        "SPECS/pair/pair.spec": spec.replace(b"profile", b"pair").replace(
            b"libplasma", b"libplasma other"
        ),
    })
    run_git(origin, "add", "-A")
    run_git(origin, "commit", "-qm", "Exercise stream inputs")
    catalog = build_test_catalog(shipped_catalog, origin, macro_packages=("rpm-config-openruyi",))
    with closing(open_writer(tmp_path / "test.db")) as db, SandboxPool() as pool:
        sync_catalog_streams(db, catalog)
        result = collect_stream_specs(
            db, catalog, "creek", tmp_path / "bare", pool, fetch_remote=True
        )
        assert (result.evaluated_packages, result.failed_packages) == (2, 1)
        fact = decode_spec_fact(db.execute(
            "SELECT fact_json FROM observations JOIN packages USING (pkg_id) "
            "WHERE domain='rpm_spec' AND name='profile'"
        ).fetchone()[0])
        assert (fact.summary, fact.release) == ("interpreter /usr/bin/python3", "2.or")
        assert all(t.check_state == "unresolved" for t in fact.targets.values())
        bounds = db.execute(
            "SELECT target_id, version_constraint FROM package_capabilities "
            "WHERE capability_name='libplasma' AND relation='requires_run'"
        )
        assert dict(bounds) == dict.fromkeys(fact.targets, ">= %{lookout_buildroot_evr}")
