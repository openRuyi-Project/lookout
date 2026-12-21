# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract, partial-failure isolation, IPC capacity, and rotation tests for kernel.sandbox."""

import concurrent.futures
import ctypes
import hashlib
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

import pytest

from lookout.kernel import _sandbox_worker
from lookout.kernel._sandbox_linux import MIN_LANDLOCK_ABI
from lookout.kernel.sandbox import (
    MAX_IPC_BLOB_BYTES,
    MAX_LOCAL_SOURCES,
    MAX_MACRO_FILES,
    MAX_SPEC_BYTES,
    LocalSourceInput,
    MacroInput,
    NumberedSpecFile,
    RawSpecCapability,
    SandboxConfig,
    SandboxError,
    SandboxInputError,
    SandboxPool,
    SandboxTarget,
    SandboxUnavailableError,
    SpecEvalRequest,
    TargetSpecEvaluation,
    TargetSpecFailure,
)


def _fixture_bytes(doc: dict[str, object]) -> bytes:
    return json.dumps(doc, separators=(",", ":")).encode("utf-8")


def test_parser_identity_uses_rpm_content_not_application_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    macros = tmp_path / "rpm" / "macros.d" / "macros.python"
    macros.parent.mkdir(parents=True)
    macros.write_bytes(b"%python3_version 3.14")
    library = tmp_path / "librpm.so.11"
    library.write_bytes(b"build-1")
    monkeypatch.setattr(_sandbox_worker, "dllist", lambda: [str(library)])
    monkeypatch.setattr(_sandbox_worker, "_RPM_CONFIG_PATHS", (tmp_path / "rpm",))

    identity = _sandbox_worker.parser_digest("6.1")
    macros.touch()
    (tmp_path / "rpm" / "brp-strip").write_bytes(b"build-only helper")
    (tmp_path / "page.html").write_bytes(b"updated")
    assert _sandbox_worker.parser_digest("6.1") == identity
    assert _sandbox_worker.parser_digest("6.0") != identity
    library.write_bytes(b"build-2")
    rebuilt = _sandbox_worker.parser_digest("6.1")
    assert rebuilt != identity
    macros.write_bytes(b"%python3_version 3.15")
    assert _sandbox_worker.parser_digest("6.1") != rebuilt
    macros.unlink()
    macros.symlink_to("missing")
    with pytest.raises(FileNotFoundError):
        _sandbox_worker.parser_digest("6.1")


def _has_native_linux_librpm_sandbox() -> bool:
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


_CANNED_MULTIARCH_DOC: dict[str, object] = {
    "default": {
        "name": "openssl",
        "version": "3.5.1",
        "release": "2.ruyi",
        "license": "Apache-2.0",
        "buildsystem": "cmake",
        "go_module": "github.com/openruyi/sample",
        "description": "macros={target_macros}",
        "sources": [{"number": 0, "location": "https://example.invalid/openssl-3.5.1.tar.gz"}],
        "patches": [{"number": 0, "location": "CVE-2026-4242-backport.patch"}],
        "subpackages": ["openssl-devel"],
        "capabilities": [
            {"name": "openssl", "relation": "provides", "version_constraint": "= 3.5.1"},
            {"name": "cmake", "relation": "requires_build", "version_constraint": ">= 3.24"},
        ],
        "check_script": "ctest --output-on-failure\n",
    },
    "by_arch": {
        "riscv64": {
            "name": "openssl",
            "version": "3.5.1",
            "release": "2.ruyi",
            "license": "Apache-2.0",
            "buildsystem": "cmake",
            "go_module": "github.com/openruyi/sample",
            "description": "macros={target_macros}",
            "require_local_sources": ["extra-meta.inc"],
            "sources": [{"number": 0, "location": "https://example.invalid/openssl-3.5.1.tar.gz"}],
            "patches": [{"number": 0, "location": "CVE-2026-4242-backport.patch"}],
            "subpackages": ["openssl-devel"],
            "capabilities": [
                {"name": "openssl", "relation": "provides", "version_constraint": "= 3.5.1"},
                {
                    "name": "pkgconfig(openssl)",
                    "relation": "provides",
                    "version_constraint": "= 3.5.1",
                },
                {
                    "name": "ruyi-rvv-headers",
                    "relation": "requires_build",
                    "version_constraint": ">= 1.0",
                },
            ],
            "check_script": "# Disabled temporarily under QEMU user-mode emulation\n",
        }
    },
}


def test_admission_macro_canonicalization_and_strict_fail_closed() -> None:
    with pytest.raises(SandboxInputError, match="strict_confinement=False"):
        SandboxConfig(strict_confinement=True, backend="fixture_test")
    with pytest.raises(SandboxInputError, match="max_workers"):
        SandboxConfig(max_workers=0, strict_confinement=False, backend="fixture_test")
    with pytest.raises(SandboxInputError, match="eval_timeout_sec"):
        SandboxConfig(eval_timeout_sec=0.0, strict_confinement=False, backend="fixture_test")

    # 1. Normalize before sorting: whitespace-padded equivalent macros yield identical dedup_key,
    #    normalized collisions fail, and reserved architecture macros cannot be overridden.
    t1 = SandboxTarget("rva23", "riscv64", {"a": "1", "b": "2"})
    t2 = SandboxTarget("rva20", "riscv64", {" b": "2", "a ": "1"})
    assert t1.macros == t2.macros
    assert t1.dedup_key() == t2.dedup_key()

    with pytest.raises(SandboxInputError, match="duplicate target macro"):
        SandboxTarget("dup", "riscv64", {" a": "1", "a": "2"})
    for reserved in ("_target", "_target_cpu", "_target_os", "_arch"):
        with pytest.raises(SandboxInputError, match="reserved target macro"):
            SandboxTarget("bad", "riscv64", {reserved: "x86_64"})

    with pytest.raises(SandboxInputError, match="MAX_SPEC_BYTES"):
        SpecEvalRequest(spec_bytes=b"#" * (MAX_SPEC_BYTES + 1), targets=(t1,))
    with pytest.raises(SandboxInputError, match="at least one SandboxTarget"):
        SpecEvalRequest(spec_bytes=b"{}", targets=())
    with pytest.raises(SandboxInputError, match="duplicate target_id"):
        SpecEvalRequest(spec_bytes=b"{}", targets=(t1, t1))

    bad_sha = "0" * 64
    with pytest.raises(SandboxInputError, match="pinned sha256"):
        MacroInput(path="SPECS/macros/macros.ruyi", content=b"%x 1\n", sha256=bad_sha)
    for unsafe_name in ("../secret", "sub/file", ".", "..", "a\\b", "bad\x00name"):
        with pytest.raises(SandboxInputError, match="flat filename"):
            LocalSourceInput(filename=unsafe_name, content=b"x")

    many_macros = tuple(
        MacroInput(path=f"m.{i}", content=b"%a 1\n") for i in range(MAX_MACRO_FILES + 1)
    )
    with pytest.raises(SandboxInputError, match="MAX_MACRO_FILES"):
        SpecEvalRequest(spec_bytes=b"{}", targets=(t1,), macros=many_macros)

    many_sources = tuple(
        LocalSourceInput(filename=f"s.{i}", content=b"x") for i in range(MAX_LOCAL_SOURCES + 1)
    )
    with pytest.raises(SandboxInputError, match="MAX_LOCAL_SOURCES"):
        SpecEvalRequest(spec_bytes=b"{}", targets=(t1,), local_sources=many_sources)

    if not _has_native_linux_librpm_sandbox():
        with (
            SandboxPool(SandboxConfig(strict_confinement=True)) as strict_pool,
            pytest.raises(SandboxUnavailableError),
        ):
            strict_pool.evaluate(SpecEvalRequest(spec_bytes=b"{}", targets=(t1,)))


def test_profile_dedup_frozen_sharing_and_partial_target_failure_isolation() -> None:
    cfg = SandboxConfig(max_workers=1, strict_confinement=False, backend="fixture_test")
    inc_bytes = b"auxiliary content\n"
    inc_sha = hashlib.sha256(inc_bytes).hexdigest()
    spec_payload = _fixture_bytes(_CANNED_MULTIARCH_DOC)

    with SandboxPool(cfg) as pool:
        # 1. rva23 and rva20 share identical profile (even with whitespace-perturbed input keys),
        #    evaluate once, and share the exact same decoded frozen tuples in memory.
        shared_req = SpecEvalRequest(
            spec_bytes=spec_payload,
            targets=(
                SandboxTarget("rva23", "riscv64", {"a": "1", "b": "2"}),
                SandboxTarget("rva20", "riscv64", {" b": "2", "a": "1"}),
                SandboxTarget("x86_64", "x86_64", {"a": "1", "b": "2"}),
            ),
            local_sources=(LocalSourceInput("extra-meta.inc", inc_bytes, inc_sha),),
        )
        res = pool.evaluate(shared_req)
        assert res.worker_error is None
        assert res.distinct_evaluations == 2
        assert res.worker_generation == 1

        rv23 = res.targets["rva23"]
        rv20 = res.targets["rva20"]
        x86 = res.targets["x86_64"]
        assert isinstance(rv23, TargetSpecEvaluation)
        assert isinstance(rv20, TargetSpecEvaluation)
        assert isinstance(x86, TargetSpecEvaluation)
        assert rv23.capabilities is rv20.capabilities
        assert rv23.sources is rv20.sources
        assert rv23.patches is rv20.patches
        assert rv23.subpackages == ("openssl-devel",)
        assert rv23.sources == (
            NumberedSpecFile(0, "https://example.invalid/openssl-3.5.1.tar.gz"),
        )
        assert rv23.patches == (NumberedSpecFile(0, "CVE-2026-4242-backport.patch"),)
        assert rv23.check_state == "comments"
        assert rv23.check_excerpt is not None and "QEMU" in rv23.check_excerpt
        assert x86.check_state == "nonempty"
        assert (
            RawSpecCapability("ruyi-rvv-headers", "requires_build", ">= 1.0") in rv23.capabilities
        )
        assert (
            RawSpecCapability("ruyi-rvv-headers", "requires_build", ">= 1.0")
            not in x86.capabilities
        )

        # 2. Diverging target macros evaluate separately without cross-profile contamination.
        div_res = pool.evaluate(
            SpecEvalRequest(
                spec_bytes=spec_payload,
                targets=(
                    SandboxTarget("rva23", "riscv64", {"openruyi_arch": "rva23"}),
                    SandboxTarget("rva20", "riscv64", {"openruyi_arch": "rva20"}),
                ),
                local_sources=(LocalSourceInput("extra-meta.inc", inc_bytes, inc_sha),),
            )
        )
        assert div_res.distinct_evaluations == 2
        r23_div = div_res.targets["rva23"]
        r20_div = div_res.targets["rva20"]
        assert isinstance(r23_div, TargetSpecEvaluation)
        assert isinstance(r20_div, TargetSpecEvaluation)
        assert '"rva23"' in (r23_div.description or "")
        assert '"rva20"' in (r20_div.description or "")

        # 3. Single-architecture failure isolation: omitting extra-meta.inc makes riscv64 fail
        #    while x86_64 still succeeds identically regardless of target ordering!
        rv_t = SandboxTarget("rva23", "riscv64")
        rv20_t = SandboxTarget("rva20", "riscv64")
        x86_t = SandboxTarget("x86_64", "x86_64")
        x86_alone = pool.evaluate(SpecEvalRequest(spec_bytes=spec_payload, targets=(x86_t,)))
        assert isinstance(x86_alone.targets["x86_64"], TargetSpecEvaluation)

        for target_order in ((x86_t, rv_t, rv20_t), (rv_t, rv20_t, x86_t)):
            partial = pool.evaluate(SpecEvalRequest(spec_bytes=spec_payload, targets=target_order))
            assert partial.worker_error is None
            assert partial.worker_generation == 1
            assert partial.distinct_evaluations == 2
            assert partial.targets["x86_64"] == x86_alone.targets["x86_64"]
            assert partial.targets["rva23"] == TargetSpecFailure(
                target_id="rva23",
                architecture="riscv64",
                error="native SPEC parse failed",
            )
            assert partial.targets["rva20"] == TargetSpecFailure(
                target_id="rva20",
                architecture="riscv64",
                error="native SPEC parse failed",
            )


def test_target_cpu_verification_and_exact_8mib_frame_capacity_contract() -> None:
    cfg = SandboxConfig(max_workers=1, strict_confinement=False, backend="fixture_test")
    rv_t = SandboxTarget("rva23", "riscv64")
    x86_t = SandboxTarget("x86_64", "x86_64")

    with SandboxPool(cfg) as pool:
        # 1. Worker-side architecture mismatch isolates to that profile without poisoning x86_64.
        worker_mismatch_spec = _fixture_bytes(
            {
                "default": {"name": "ok-pkg", "version": "1.0"},
                "by_arch": {
                    "riscv64": {"name": "bad-cpu", "version": "1.0", "target_cpu": "aarch64"}
                },
            }
        )
        isolated = pool.evaluate(SpecEvalRequest(worker_mismatch_spec, (rv_t, x86_t)))
        assert isolated.worker_error is None
        assert isolated.worker_generation == 1
        assert isolated.targets["rva23"] == TargetSpecFailure(
            "rva23", "riscv64", "target architecture mismatch"
        )
        assert isinstance(isolated.targets["x86_64"], TargetSpecEvaluation)

        # 2. Host-side independent verification: if a compromised worker claims ok=True with wrong
        #    target_cpu, the host rejects the untrusted response and kills/rotates that worker!
        spoofed_spec = _fixture_bytes(
            {
                "default": {
                    "name": "spoofed",
                    "version": "1.0",
                    "target_cpu": "x86_64",
                    "allow_cpu_mismatch": True,
                }
            }
        )
        spoofed = pool.evaluate(SpecEvalRequest(spoofed_spec, (rv_t,)))
        assert spoofed.worker_error == "native SPEC invalid worker result"
        assert spoofed.targets == {}
        assert spoofed.worker_generation == 1

        # 3. Exact 8 MiB (8,388,608-byte) total blob succeeds on fresh worker generation 2;
        #    8,388,609 bytes raises SandboxInputError locally without killing worker generation 2!
        clean_spec = _fixture_bytes({"default": {"name": "cap-check", "version": "1.0"}})
        exact_files = tuple(
            LocalSourceInput(
                f"part-{idx}",
                b"x"
                * min(MAX_SPEC_BYTES, MAX_IPC_BLOB_BYTES - len(clean_spec) - idx * MAX_SPEC_BYTES),
            )
            for idx in range(8)
        )
        assert len(clean_spec) + sum(len(f.content) for f in exact_files) == MAX_IPC_BLOB_BYTES
        ok_max = pool.evaluate(SpecEvalRequest(clean_spec, (rv_t,), local_sources=exact_files))
        assert ok_max.worker_error is None
        assert ok_max.worker_generation == 2
        assert isinstance(ok_max.targets["rva23"], TargetSpecEvaluation)

        over_files = (*exact_files, LocalSourceInput("extra-1b", b"y"))
        with pytest.raises(SandboxInputError, match="IPC frame limits"):
            pool.evaluate(SpecEvalRequest(clean_spec, (rv_t,), local_sources=over_files))

        after_reject = pool.evaluate(SpecEvalRequest(clean_spec, (rv_t,)))
        assert after_reject.worker_error is None
        assert after_reject.worker_generation == 2

        # 4. Per-target collection limit overflow inside a valid response frame isolates to the
        #    offending profile without dropping sibling results or rotating the healthy worker.
        at_limit_spec = _fixture_bytes(
            {
                "default": {"name": "rv-ok", "version": "1.0"},
                "by_arch": {
                    "x86_64": {
                        "name": "x86-edge",
                        "version": "1.0",
                        "sources": [{"number": idx, "location": "s"} for idx in range(4096)],
                    }
                },
            }
        )
        at_limit = pool.evaluate(SpecEvalRequest(at_limit_spec, (rv_t, x86_t)))
        assert at_limit.worker_error is None
        assert at_limit.worker_generation == 2
        assert isinstance(at_limit.targets["rva23"], TargetSpecEvaluation)
        assert isinstance(at_limit.targets["x86_64"], TargetSpecEvaluation)
        assert len(at_limit.targets["x86_64"].sources) == 4096

        over_limit_spec = _fixture_bytes(
            {
                "default": {"name": "rv-ok", "version": "1.0"},
                "by_arch": {
                    "x86_64": {
                        "name": "x86-over",
                        "version": "1.0",
                        "sources": [{"number": idx, "location": "s"} for idx in range(4097)],
                    }
                },
            }
        )
        over_limit = pool.evaluate(SpecEvalRequest(over_limit_spec, (rv_t, x86_t)))
        assert over_limit.worker_error is None
        assert over_limit.worker_generation == 2
        assert isinstance(over_limit.targets["rva23"], TargetSpecEvaluation)
        assert over_limit.targets["x86_64"] == TargetSpecFailure(
            "x86_64", "x86_64", "numbered file list exceeds limit"
        )


def test_cloexec_rotation_killpg_timeout_and_concurrency() -> None:
    cfg = SandboxConfig(
        max_workers=1,
        max_requests_per_worker=3,
        eval_timeout_sec=0.25,
        strict_confinement=False,
        backend="fixture_test",
    )
    target = SandboxTarget("rva23", "riscv64")

    with SandboxPool(cfg) as pool:
        # 1. Verify FD_CLOEXEC across execve + non-UTF-8 comment padding streaming.
        cloexec_spec = b"# non-utf8 comment \xff\xfe\n" + _fixture_bytes(
            {"probe": "cloexec", "default": {"name": "clo", "version": "1.0"}}
        )
        r1 = pool.evaluate(SpecEvalRequest(cloexec_spec, (target,)))
        assert r1.worker_error is None
        assert r1.worker_generation == 1

        # 2. Spawn background child inside worker session and capture its live OS PID (request 2/3).
        bg_spec = _fixture_bytes({"probe": "bg_child", "default": {"name": "bg", "version": "1.0"}})
        r2 = pool.evaluate(SpecEvalRequest(bg_spec, (target,)))
        assert isinstance(r2.targets["rva23"], TargetSpecEvaluation)
        bg_child_pid = int(r2.targets["rva23"].summary or "0")
        assert bg_child_pid > 0
        os.kill(bg_child_pid, 0)

        # 3. Request 3/3 triggers quantitative rotation and reaps the entire worker process group!
        r3 = pool.evaluate(
            SpecEvalRequest(
                _fixture_bytes({"default": {"name": "rot", "version": "1.0"}}), (target,)
            )
        )
        assert r3.worker_generation == 1

        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            try:
                os.kill(bg_child_pid, 0)
                time.sleep(0.02)
            except ProcessLookupError:
                break
        with pytest.raises(ProcessLookupError):
            os.kill(bg_child_pid, 0)

        # 4. Timeout and stderr flood each kill the offending generation and recover cleanly.
        hang = pool.evaluate(
            SpecEvalRequest(
                _fixture_bytes({"probe": "hang", "default": {"name": "h", "version": "1"}}),
                (target,),
            )
        )
        assert hang.worker_error == "native SPEC timeout"
        assert hang.targets == {}
        assert hang.worker_generation == 2

        flood = pool.evaluate(
            SpecEvalRequest(
                _fixture_bytes({"probe": "stderr_flood", "default": {"name": "f", "version": "1"}}),
                (target,),
            )
        )
        assert flood.worker_error == "native SPEC diagnostics limit exceeded"
        assert flood.worker_generation == 3

        recovered = pool.evaluate(
            SpecEvalRequest(
                _fixture_bytes({"default": {"name": "ok", "version": "2.0"}}), (target,)
            )
        )
        assert recovered.worker_error is None
        assert recovered.worker_generation == 4

    with pytest.raises(SandboxError, match="closed"):
        pool.evaluate(
            SpecEvalRequest(_fixture_bytes({"default": {"name": "x", "version": "1"}}), (target,))
        )

    # 5. Concurrent multi-worker evaluation isolates per-request macro inputs across threads.
    conc_cfg = SandboxConfig(
        max_workers=3,
        max_requests_per_worker=10,
        strict_confinement=False,
        backend="fixture_test",
    )

    def run_task(idx: int) -> bool:
        expected = f"macro-token-{idx}"
        macro = MacroInput(f"m.{idx}", f"{expected}\n".encode())
        spec = _fixture_bytes(
            {"default": {"name": "conc", "version": "1.0", "description": "{macro_head}"}}
        )
        out = cpool.evaluate(SpecEvalRequest(spec, (target,), macros=(macro,)))
        ev = out.targets.get("rva23")
        return isinstance(ev, TargetSpecEvaluation) and ev.description == expected

    with SandboxPool(conc_cfg) as cpool, concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        assert all(ex.map(run_task, range(24)))


@pytest.mark.skipif(
    not _has_native_linux_librpm_sandbox(),
    reason="requires unprivileged Linux with Landlock ABI >= 6, libseccomp, and python3-rpm",
)
def test_native_linux_librpm_and_strict_confinement_integration() -> None:
    cmake_macro = MacroInput(
        "macros.buildsystem.cmake",
        (
            b"%buildsystem_cmake_conf() %cmake %*\n"
            b"%buildsystem_cmake_build() %cmake_build %*\n"
            b"%buildsystem_cmake_install() %cmake_install %*\n"
            b"%buildsystem_cmake_check() %ctest %*\n"
        ),
    )
    extra_inc = LocalSourceInput("extra-deps.inc", b"BuildRequires:  ninja\n")
    dual_ok_spec = b"""\
%global commit f60e50e887d3c49e91ac9b06d8199b36152632fa
%global shortcommit %(c=%{commit}; echo ${c:0:7})
Name:           sample
Version:        0+git20260202.%{shortcommit}
Release:        1.ruyi
Summary:        Native confined RPM fixture
License:        MulanPSL-2.0
BuildSystem:    cmake
Source0:        https://example.invalid/sample-%{version}.tar.gz
Patch0:         CVE-2026-1111.patch
BuildRequires:  cmake >= 3.24
%include %{_sourcedir}/extra-deps.inc
Requires:       shared-cap
%ifarch riscv64
Requires:       glibc >= 2.38
%else
Requires:       glibc >= 2.34
%endif

%package devel
Summary:        Development headers
Requires:       sample = %{version}
Requires:       shared-cap

%description
Native confined fixture.

%check
ctest --output-on-failure
"""
    partial_fail_spec = dual_ok_spec.replace(
        b"Requires:       glibc >= 2.34",
        b"%include missing-x86-only.inc",
    )
    rv23 = SandboxTarget("rva23", "riscv64")
    rv20 = SandboxTarget("rva20", "riscv64")
    x86 = SandboxTarget("x86_64", "x86_64")

    with SandboxPool(
        SandboxConfig(max_workers=1, strict_confinement=True, backend="librpm")
    ) as pool:
        # 1. Dual-architecture normal SPEC: both riscv64 and x86_64 succeed under confinement.
        dual = pool.evaluate(
            SpecEvalRequest(
                dual_ok_spec,
                (rv23, rv20, x86),
                macros=(cmake_macro,),
                local_sources=(extra_inc,),
            )
        )
        assert dual.worker_error is None
        assert dual.worker_generation == 1
        assert dual.attestation is not None and dual.attestation.confined is True
        assert dual.attestation.landlock_abi >= MIN_LANDLOCK_ABI
        assert dual.attestation.seccomp == "allow-list"
        assert dual.distinct_evaluations == 2

        ok_rv23 = dual.targets["rva23"]
        ok_rv20 = dual.targets["rva20"]
        ok_x86 = dual.targets["x86_64"]
        assert isinstance(ok_rv23, TargetSpecEvaluation)
        assert isinstance(ok_rv20, TargetSpecEvaluation)
        assert isinstance(ok_x86, TargetSpecEvaluation)
        assert ok_rv23.version == "0+git20260202.f60e50e"
        assert ok_rv23.buildsystem == "cmake"
        assert ok_rv23.subpackages == ("sample-devel",)
        assert ok_rv23.capabilities is ok_rv20.capabilities
        assert RawSpecCapability("cmake", "requires_build", ">= 3.24") in ok_rv23.capabilities
        assert RawSpecCapability("ninja", "requires_build", None) in ok_rv23.capabilities
        riscv = RawSpecCapability("glibc", "requires_run", ">= 2.38", ("sample",))
        x86_dep = RawSpecCapability("glibc", "requires_run", ">= 2.34", ("sample",))
        assert riscv in ok_rv23.capabilities
        assert x86_dep in ok_x86.capabilities and riscv not in ok_x86.capabilities
        shared = [cap for cap in ok_rv23.capabilities if cap.capability_name == "shared-cap"]
        assert [cap.owners for cap in shared] == [("sample", "sample-devel")]

        # 2. Partial failure in forward and reverse target orders on the same confined worker:
        #    x86_64 failing first must never poison subsequent riscv64 evaluation!
        fwd = pool.evaluate(
            SpecEvalRequest(
                partial_fail_spec,
                (rv23, rv20, x86),
                macros=(cmake_macro,),
                local_sources=(extra_inc,),
            )
        )
        rev = pool.evaluate(
            SpecEvalRequest(
                partial_fail_spec,
                (x86, rv20, rv23),
                macros=(cmake_macro,),
                local_sources=(extra_inc,),
            )
        )
        assert fwd.worker_error is None and rev.worker_error is None
        assert fwd.worker_generation == 1 and rev.worker_generation == 1
        assert fwd.targets["x86_64"] == TargetSpecFailure(
            "x86_64", "x86_64", "native SPEC parse failed"
        )
        assert rev.targets["x86_64"] == TargetSpecFailure(
            "x86_64", "x86_64", "native SPEC parse failed"
        )
        assert isinstance(fwd.targets["rva23"], TargetSpecEvaluation)
        assert rev.targets["rva23"] == fwd.targets["rva23"]
        assert rev.targets["rva20"] == fwd.targets["rva20"]
