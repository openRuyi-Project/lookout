# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Fail-closed Linux Landlock ABI >= 6, seccomp allow-list, and rlimit worker confinement."""

import ctypes
import errno
import os
import platform
import resource
import sys
from pathlib import Path
from typing import Final

SANDBOX_POLICY_VERSION: Final[int] = 1
MIN_LANDLOCK_ABI: Final[int] = 6
MEMORY_LIMIT_BYTES: Final[int] = 256 * 1024 * 1024
PROCESS_LIMIT: Final[int] = 256
FSIZE_LIMIT_BYTES: Final[int] = 2 * 1024 * 1024
NOFILE_LIMIT: Final[int] = 32
CPU_LIMIT_SEC: Final[int] = 120

_SYSCALL_LANDLOCK_CREATE_RULESET: Final[int] = 444
_SYSCALL_LANDLOCK_ADD_RULE: Final[int] = 445
_SYSCALL_LANDLOCK_RESTRICT_SELF: Final[int] = 446
_PR_SET_NO_NEW_PRIVS: Final[int] = 38

_LANDLOCK_READ_RIGHTS: Final[int] = (1 << 0) | (1 << 2) | (1 << 3)
_LANDLOCK_WRITE_RIGHTS: Final[int] = _LANDLOCK_READ_RIGHTS | sum(
    1 << bit for bit in (1, 4, 5, 7, 8, 12, 13, 14)
)

_ALLOWED_SYSCALLS: Final[tuple[str, ...]] = (
    "read",
    "write",
    "readv",
    "writev",
    "close",
    "close_range",
    "fstat",
    "stat",
    "lstat",
    "newfstatat",
    "statx",
    "access",
    "faccessat",
    "faccessat2",
    "open",
    "openat",
    "lseek",
    "pread64",
    "pwrite64",
    "readlink",
    "readlinkat",
    "getdents",
    "getdents64",
    "getcwd",
    "chdir",
    "fchdir",
    "dup",
    "dup2",
    "dup3",
    "pipe",
    "pipe2",
    "fcntl",
    "ioctl",
    "poll",
    "ppoll",
    "select",
    "pselect6",
    "epoll_create1",
    "epoll_ctl",
    "epoll_wait",
    "epoll_pwait",
    "mmap",
    "mmap2",
    "mprotect",
    "munmap",
    "mremap",
    "madvise",
    "brk",
    "futex",
    "futex_time64",
    "rseq",
    "set_tid_address",
    "set_robust_list",
    "arch_prctl",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sigaltstack",
    "rt_sigsuspend",
    "restart_syscall",
    "getpid",
    "getppid",
    "gettid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "getgroups",
    "getpgrp",
    "getrlimit",
    "getrusage",
    "sysinfo",
    "uname",
    "getrandom",
    "clock_gettime",
    "clock_getres",
    "clock_nanosleep",
    "nanosleep",
    "gettimeofday",
    "times",
    "time",
    "umask",
    "mkdir",
    "mkdirat",
    "rmdir",
    "unlink",
    "unlinkat",
    "rename",
    "renameat",
    "renameat2",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "truncate",
    "ftruncate",
    "fsync",
    "fdatasync",
    "fork",
    "vfork",
    "wait4",
    "waitid",
    "execve",
    "execveat",
    "exit",
    "exit_group",
)


class ConfinementError(RuntimeError):
    """Raised inside the worker when kernel sandbox confinement cannot be established."""


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = (
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    )


class _LandlockPathBeneathAttr(ctypes.Structure):
    # Linux UAPI packs landlock_path_beneath_attr into 12 bytes without padding.
    _layout_ = "ms"
    _pack_ = 1
    _fields_ = (
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int),
    )


class _SeccompArgCmp(ctypes.Structure):
    _fields_ = (
        ("arg", ctypes.c_uint),
        ("op", ctypes.c_uint),
        ("datum_a", ctypes.c_uint64),
        ("datum_b", ctypes.c_uint64),
    )


def _verify_unprivileged_linux_caller() -> None:
    if sys.platform != "linux":
        raise ConfinementError("Linux kernel required for strict SPEC confinement")
    if platform.machine() not in ("x86_64", "aarch64", "riscv64"):
        raise ConfinementError("unsupported Landlock syscall architecture")

    # Privileged callers bypass RLIMIT_NPROC on Linux; require zero effective capabilities.
    status_text = Path("/proc/self/status").read_text(encoding="utf-8", errors="surrogateescape")
    cap_eff = next(
        (line.split()[1] for line in status_text.splitlines() if line.startswith("CapEff:")),
        None,
    )
    if cap_eff is None or int(cap_eff, 16) != 0:
        raise ConfinementError("unprivileged worker with zero effective capabilities required")

    uid_rows = [
        line.split()
        for line in Path("/proc/self/uid_map").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if os.getuid() == 0 and any(int(row[0]) == 0 and int(row[1]) == 0 for row in uid_rows):
        raise ConfinementError("host-root worker rejected for process limit safety")


def _apply_resource_limits() -> None:
    limits = (
        (resource.RLIMIT_AS, MEMORY_LIMIT_BYTES),
        (resource.RLIMIT_CPU, CPU_LIMIT_SEC),
        (resource.RLIMIT_NPROC, PROCESS_LIMIT),
        (resource.RLIMIT_NOFILE, NOFILE_LIMIT),
        (resource.RLIMIT_FSIZE, FSIZE_LIMIT_BYTES),
        (resource.RLIMIT_CORE, 0),
    )
    for kind, target in limits:
        _, hard = resource.getrlimit(kind)
        capped = min(target, hard) if hard != resource.RLIM_INFINITY else target
        resource.setrlimit(kind, (capped, capped))


def _build_landlock_path_rules(worker_dir: Path) -> list[tuple[str, int]]:
    runtime_prefix = Path(sys.prefix).resolve()
    if runtime_prefix == Path("/"):
        raise ConfinementError("unsafe root Python sys.prefix for Landlock rule")
    rules: list[tuple[str, int]] = [
        ("/usr", _LANDLOCK_READ_RIGHTS),
        (str(runtime_prefix), _LANDLOCK_READ_RIGHTS),
        (str(worker_dir), _LANDLOCK_WRITE_RIGHTS),
        ("/dev/null", (1 << 1) | (1 << 2)),
        ("/dev/urandom", 1 << 2),
    ]
    if Path("/etc/rpm").exists():
        rules.append(("/etc/rpm", _LANDLOCK_READ_RIGHTS))
    for ro_file in ("/etc/ld.so.cache", "/etc/localtime", "/etc/os-release"):
        if Path(ro_file).exists():
            rules.append((ro_file, 1 << 2))
    return rules


def _apply_landlock(worker_dir: Path) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    abi = int(
        libc.syscall(
            _SYSCALL_LANDLOCK_CREATE_RULESET,
            ctypes.c_void_p(),
            ctypes.c_size_t(0),
            ctypes.c_uint(1),
        )
    )
    if abi < MIN_LANDLOCK_ABI:
        raise ConfinementError(f"Landlock ABI >= {MIN_LANDLOCK_ABI} required, got {abi}")
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise ConfinementError("PR_SET_NO_NEW_PRIVS rejected")

    attrs = _LandlockRulesetAttr((1 << 16) - 1, 3, 3)
    ruleset_fd = int(
        libc.syscall(
            _SYSCALL_LANDLOCK_CREATE_RULESET,
            ctypes.byref(attrs),
            ctypes.sizeof(attrs),
            0,
        )
    )
    if ruleset_fd < 0:
        raise ConfinementError("Landlock ruleset creation failed")

    o_path = getattr(os, "O_PATH", 0)
    try:
        for path_str, access_bits in _build_landlock_path_rules(worker_dir):
            parent_fd = os.open(path_str, o_path | os.O_CLOEXEC)
            try:
                rule = _LandlockPathBeneathAttr(access_bits, parent_fd)
                if libc.syscall(_SYSCALL_LANDLOCK_ADD_RULE, ruleset_fd, 1, ctypes.byref(rule), 0):
                    raise ConfinementError(f"Landlock path rule rejected for {path_str}")
            finally:
                os.close(parent_fd)
        if libc.syscall(_SYSCALL_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0) != 0:
            raise ConfinementError("Landlock restrict_self rejected")
    finally:
        os.close(ruleset_fd)
    return abi


def _configure_seccomp_lib() -> ctypes.CDLL:
    lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.POINTER(_SeccompArgCmp),
    ]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    return lib


def _add_seccomp_rule(
    lib: ctypes.CDLL,
    ctx: int,
    name: str,
    action: int,
    comparisons: tuple[_SeccompArgCmp, ...] = (),
) -> None:
    num = int(lib.seccomp_syscall_resolve_name(name.encode("ascii")))
    if num < 0:
        return
    arr = (_SeccompArgCmp * len(comparisons))(*comparisons) if comparisons else None
    if lib.seccomp_rule_add_array(ctx, action, num, len(comparisons), arr) != 0:
        raise ConfinementError(f"seccomp rule rejected for {name}")


def _apply_seccomp(lib: ctypes.CDLL) -> None:
    deny_eperm = 0x00050000 | errno.EPERM
    deny_enosys = 0x00050000 | errno.ENOSYS
    allow = 0x7FFF0000
    scmp_eq = 4

    ctx = lib.seccomp_init(deny_eperm)
    if not ctx:
        raise ConfinementError("seccomp_init failed")
    try:
        for syscall_name in _ALLOWED_SYSCALLS:
            _add_seccomp_rule(lib, ctx, syscall_name, allow)
        # glibc falls back from clone3 to clone/vfork on ENOSYS rather than EPERM.
        _add_seccomp_rule(lib, ctx, "clone3", deny_enosys)
        for clone_flags in (17, 0x4111, 0x1200011):
            _add_seccomp_rule(
                lib, ctx, "clone", allow, (_SeccompArgCmp(0, scmp_eq, clone_flags, 0),)
            )
        _add_seccomp_rule(lib, ctx, "getpgid", allow, (_SeccompArgCmp(0, scmp_eq, 0, 0),))
        _add_seccomp_rule(
            lib,
            ctx,
            "prlimit64",
            allow,
            (_SeccompArgCmp(0, scmp_eq, 0, 0), _SeccompArgCmp(2, scmp_eq, 0, 0)),
        )
        if lib.seccomp_load(ctx) != 0:
            raise ConfinementError("seccomp_load failed")
    finally:
        lib.seccomp_release(ctx)


def confine_linux_worker(worker_dir: Path) -> dict[str, object]:
    """Lock the current worker process with rlimits, Landlock ABI >= 6, and seccomp allow-list."""
    _verify_unprivileged_linux_caller()
    _apply_resource_limits()
    # Open libseccomp before Landlock closes general shared-library search paths.
    try:
        seccomp_lib = _configure_seccomp_lib()
    except OSError as err:
        raise ConfinementError("libseccomp.so.2 unavailable") from err
    abi = _apply_landlock(worker_dir)
    _apply_seccomp(seccomp_lib)
    return {
        "confined": True,
        "policy": SANDBOX_POLICY_VERSION,
        "landlock_abi": abi,
        "seccomp": "allow-list",
        "memory_bytes": MEMORY_LIMIT_BYTES,
        "process_limit": PROCESS_LIMIT,
    }
