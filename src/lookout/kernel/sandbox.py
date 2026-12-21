# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Pre-warmed, rotating, multi-architecture RPM SPEC sandbox subprocess pool."""

import hashlib
import json
import math
import os
import queue
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
from typing import Any, Final, Literal, cast, get_args

from lookout.kernel._sandbox_linux import (
    MEMORY_LIMIT_BYTES,
    MIN_LANDLOCK_ABI,
    PROCESS_LIMIT,
    SANDBOX_POLICY_VERSION,
)
from lookout.kernel._sandbox_worker import (
    MAX_IPC_BLOB_BYTES as MAX_IPC_BLOB_BYTES,
)
from lookout.kernel._sandbox_worker import (
    MAX_IPC_HEADER_BYTES as MAX_IPC_HEADER_BYTES,
)

type SandboxBackend = Literal["librpm", "fixture_test"]
type CheckSectionState = Literal["absent", "empty", "comments", "nonempty", "unresolved"]
type RawCapRelation = Literal["provides", "requires_build", "requires_run"]

MAX_SPEC_BYTES: Final[int] = 1024 * 1024
MAX_MACRO_FILES: Final[int] = 64
MAX_MACRO_TOTAL_BYTES: Final[int] = 4 * 1024 * 1024
MAX_LOCAL_SOURCES: Final[int] = 16
MAX_IPC_RESPONSE_BYTES: Final[int] = 512 * 1024
MAX_WORKER_STDERR_BYTES: Final[int] = 16 * 1024
DEFAULT_WORKER_ROTATION: Final[int] = 500
DEFAULT_EVAL_TIMEOUT_SEC: Final[float] = 5.0

_SAFE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_MACRO_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_RESERVED_TARGET_MACROS: Final[frozenset[str]] = frozenset(
    {"_target", "_target_cpu", "_target_os", "_arch"}
)
_CHECK_STATES: Final[frozenset[str]] = frozenset(get_args(CheckSectionState.__value__))
_CAP_RELATIONS: Final[frozenset[str]] = frozenset(get_args(RawCapRelation.__value__))
_PROFILE_ERRORS: Final[frozenset[str]] = frozenset(
    {"native SPEC parse failed", "target architecture mismatch"}
)


class SandboxError(RuntimeError):
    """Base error for RPM SPEC sandbox configuration, admission, or confinement failures."""


class SandboxInputError(SandboxError):
    """Raised when SPEC, macro, local-source, or target inputs violate admission limits."""


class SandboxUnavailableError(SandboxError):
    """Raised when strict kernel confinement or native librpm bindings are unavailable."""


@dataclass(frozen=True, slots=True)
class MacroInput:
    """Hash-verified RPM macro file payload passed into the sandbox worker."""

    path: str
    content: bytes
    sha256: str = ""

    def __post_init__(self) -> None:
        cleaned_path = self.path.strip()
        if not cleaned_path or "\x00" in cleaned_path:
            raise SandboxInputError("macro path must be a non-empty string without null bytes")
        if len(self.content) > MAX_SPEC_BYTES:
            raise SandboxInputError("macro file exceeds MAX_SPEC_BYTES")
        actual_sha = hashlib.sha256(self.content).hexdigest()
        expected = self.sha256.strip().lower() if self.sha256 else actual_sha
        if not _SHA256_HEX_RE.fullmatch(expected) or expected != actual_sha:
            raise SandboxInputError(f"macro {cleaned_path!r} content does not match pinned sha256")
        object.__setattr__(self, "path", cleaned_path)
        object.__setattr__(self, "sha256", actual_sha)


@dataclass(frozen=True, slots=True)
class LocalSourceInput:
    """Hash-verified auxiliary file from SPECS/<pkg>/ staged into the worker _sourcedir."""

    filename: str
    content: bytes
    sha256: str = ""

    def __post_init__(self) -> None:
        name = self.filename.strip()
        if (
            not name
            or name in (".", "..")
            or "/" in name
            or "\\" in name
            or "\x00" in name
            or Path(name).name != name
        ):
            raise SandboxInputError(f"local SPEC source requires a flat filename, got {name!r}")
        if len(self.content) > MAX_SPEC_BYTES:
            raise SandboxInputError(f"local SPEC source {name!r} exceeds MAX_SPEC_BYTES")
        actual_sha = hashlib.sha256(self.content).hexdigest()
        expected = self.sha256.strip().lower() if self.sha256 else actual_sha
        if not _SHA256_HEX_RE.fullmatch(expected) or expected != actual_sha:
            raise SandboxInputError(f"local SPEC source {name!r} does not match pinned sha256")
        object.__setattr__(self, "filename", name)
        object.__setattr__(self, "sha256", actual_sha)


@dataclass(frozen=True, slots=True)
class SandboxTarget:
    """Target architecture and target-scoped RPM macros for one build target."""

    target_id: str
    architecture: str
    macros: Mapping[str, str] = MappingProxyType({})

    def __post_init__(self) -> None:
        tid = self.target_id.strip()
        arch = self.architecture.strip()
        if not _SAFE_TOKEN_RE.fullmatch(tid):
            raise SandboxInputError(f"invalid sandbox target_id {self.target_id!r}")
        if not _SAFE_TOKEN_RE.fullmatch(arch):
            raise SandboxInputError(f"invalid sandbox architecture {self.architecture!r}")
        # Normalize and check collisions before sorting so equivalent macro sets share one identity.
        cleaned_macros: dict[str, str] = {}
        for raw_k, raw_v in self.macros.items():
            key = raw_k.strip()
            if not _SAFE_MACRO_NAME_RE.fullmatch(key):
                raise SandboxInputError(f"invalid target macro name {raw_k!r}")
            if key in _RESERVED_TARGET_MACROS:
                raise SandboxInputError(f"reserved target macro {key!r} cannot be overridden")
            if key in cleaned_macros:
                raise SandboxInputError(f"duplicate target macro {key!r} after normalization")
            if "\x00" in raw_v or "\n" in raw_v or "\r" in raw_v:
                raise SandboxInputError(f"target macro {key!r} must be single-line without nulls")
            cleaned_macros[key] = raw_v
        object.__setattr__(self, "target_id", tid)
        object.__setattr__(self, "architecture", arch)
        object.__setattr__(self, "macros", MappingProxyType(dict(sorted(cleaned_macros.items()))))

    def dedup_key(self) -> tuple[str, tuple[tuple[str, str], ...]]:
        """Return canonical (architecture, sorted_macros) profile identity for evaluation dedup."""
        return self.architecture, tuple(self.macros.items())


@dataclass(frozen=True, slots=True)
class SpecEvalRequest:
    """Validated multi-target SPEC evaluation request submitted to SandboxPool."""

    spec_bytes: bytes
    targets: tuple[SandboxTarget, ...]
    macros: tuple[MacroInput, ...] = ()
    local_sources: tuple[LocalSourceInput, ...] = ()

    def __post_init__(self) -> None:
        if len(self.spec_bytes) > MAX_SPEC_BYTES:
            raise SandboxInputError("SPEC payload exceeds MAX_SPEC_BYTES")
        if not self.targets:
            raise SandboxInputError("SpecEvalRequest requires at least one SandboxTarget")
        seen_tids: set[str] = set()
        for tgt in self.targets:
            if tgt.target_id in seen_tids:
                raise SandboxInputError(f"duplicate target_id {tgt.target_id!r} in SpecEvalRequest")
            seen_tids.add(tgt.target_id)
        if len(self.macros) > MAX_MACRO_FILES:
            raise SandboxInputError("macro file count exceeds MAX_MACRO_FILES")
        if sum(len(m.content) for m in self.macros) > MAX_MACRO_TOTAL_BYTES:
            raise SandboxInputError("total macro bytes exceed MAX_MACRO_TOTAL_BYTES")
        if len(self.local_sources) > MAX_LOCAL_SOURCES:
            raise SandboxInputError("local SPEC sources exceed MAX_LOCAL_SOURCES")
        seen_files: set[str] = set()
        for src in self.local_sources:
            if src.filename in seen_files:
                raise SandboxInputError(f"duplicate local SPEC source filename {src.filename!r}")
            seen_files.add(src.filename)


@dataclass(frozen=True, slots=True)
class NumberedSpecFile:
    """Expanded SourceN or PatchN declaration extracted from RPM SPEC parsing."""

    number: int
    location: str


@dataclass(frozen=True, slots=True)
class RawSpecCapability:
    """Single expanded capability dependency or provision observed for one target profile."""

    capability_name: str
    relation: RawCapRelation
    version_constraint: str | None = None
    owners: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TargetSpecEvaluation:
    """Expanded SPEC metadata, dependencies, patches, and %check state for one target."""

    target_id: str
    architecture: str
    name: str | None
    version: str | None
    release: str | None
    summary: str | None
    license: str | None
    url: str | None
    description: str | None
    buildsystem: str | None
    go_module: str | None
    sources: tuple[NumberedSpecFile, ...]
    patches: tuple[NumberedSpecFile, ...]
    subpackages: tuple[str, ...]
    capabilities: tuple[RawSpecCapability, ...]
    check_state: CheckSectionState
    check_excerpt: str | None


@dataclass(frozen=True, slots=True)
class TargetSpecNotApplicable:
    """SPEC explicitly excludes this target architecture via ExclusiveArch or ExcludeArch."""

    target_id: str
    architecture: str


@dataclass(frozen=True, slots=True)
class TargetSpecFailure:
    """Isolated SPEC evaluation failure for one target without discarding sibling targets."""

    target_id: str
    architecture: str
    error: str


type TargetOutcome = TargetSpecEvaluation | TargetSpecNotApplicable | TargetSpecFailure


@dataclass(frozen=True, slots=True)
class SandboxAttestation:
    """Verified worker confinement parameters reported at worker bootstrap."""

    confined: bool
    policy: int
    landlock_abi: int
    seccomp: str
    memory_bytes: int
    process_limit: int


@dataclass(frozen=True, slots=True)
class SpecEvalResult:
    """Per-target outcomes of one multi-target SPEC evaluation."""

    spec_sha256: str
    rpm_version: str | None
    attestation: SandboxAttestation | None
    targets: Mapping[str, TargetOutcome]
    distinct_evaluations: int
    worker_generation: int
    worker_error: str | None = None


@dataclass(frozen=True, slots=True)
class SandboxConfig:
    """Configuration for SandboxPool worker concurrency, rotation, timeout, and confinement."""

    max_workers: int = 2
    max_requests_per_worker: int = DEFAULT_WORKER_ROTATION
    eval_timeout_sec: float = DEFAULT_EVAL_TIMEOUT_SEC
    strict_confinement: bool = True
    backend: SandboxBackend = "librpm"

    def __post_init__(self) -> None:
        if self.max_workers <= 0:
            raise SandboxInputError("max_workers must be positive")
        if self.max_requests_per_worker <= 0:
            raise SandboxInputError("max_requests_per_worker must be positive")
        if not math.isfinite(self.eval_timeout_sec) or self.eval_timeout_sec <= 0:
            raise SandboxInputError("eval_timeout_sec must be finite and positive")
        if self.backend not in ("librpm", "fixture_test"):
            raise SandboxInputError(f"unsupported sandbox backend {self.backend!r}")
        if self.strict_confinement and self.backend != "librpm":
            raise SandboxInputError("fixture_test backend requires strict_confinement=False")


@dataclass(slots=True)
class _WorkerHandle:
    generation: int
    process: subprocess.Popen[bytes]
    sock: socket.socket
    temp_dir: TemporaryDirectory[str]
    attestation: SandboxAttestation
    requests_served: int = 0
    stderr_bytes_seen: int = 0


def _kill_worker_handle(handle: _WorkerHandle) -> None:
    with suppress(OSError):
        handle.sock.close()
    if handle.process.stderr is not None:
        with suppress(OSError):
            handle.process.stderr.close()
    with suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(handle.process.pid, signal.SIGKILL)
    with suppress(subprocess.SubprocessError, OSError):
        handle.process.wait(timeout=1.0)
    with suppress(OSError):
        handle.temp_dir.cleanup()


def _parse_attestation(raw: object, *, strict: bool) -> SandboxAttestation:
    if not isinstance(raw, dict):
        raise ValueError("missing attestation object")
    data = cast(dict[str, Any], raw)
    att = SandboxAttestation(
        confined=bool(data.get("confined")),
        policy=int(data["policy"]),
        landlock_abi=int(data["landlock_abi"]),
        seccomp=str(data["seccomp"]),
        memory_bytes=int(data["memory_bytes"]),
        process_limit=int(data["process_limit"]),
    )
    if strict and (
        not att.confined
        or att.policy != SANDBOX_POLICY_VERSION
        or att.landlock_abi < MIN_LANDLOCK_ABI
        or att.seccomp != "allow-list"
        or att.memory_bytes != MEMORY_LIMIT_BYTES
        or att.process_limit != PROCESS_LIMIT
    ):
        raise ValueError("worker reported unconfined attestation")
    return att


def _drain_stderr_nonblocking(
    fd: int,
    stderr_seen: int,
) -> tuple[int, bool, str | None]:
    updated = stderr_seen
    while True:
        try:
            chunk = os.read(fd, 16384)
        except BlockingIOError:
            return updated, False, None
        if not chunk:
            return updated, True, None
        updated += len(chunk)
        if updated > MAX_WORKER_STDERR_BYTES:
            return updated, False, "native SPEC diagnostics limit exceeded"


def _drain_ready_stderr(
    sel: selectors.BaseSelector,
    stderr_pipe: Any,
    stderr_seen: int,
) -> tuple[int, str | None]:
    if stderr_pipe is None:
        return stderr_seen, None
    updated, eof, err = _drain_stderr_nonblocking(stderr_pipe.fileno(), stderr_seen)
    if eof:
        with suppress(KeyError, ValueError):
            sel.unregister(stderr_pipe)
    return updated, err


def _decode_ipc_buffer(
    read_buf: bytearray,
    expected_len: int | None,
) -> tuple[int | None, dict[str, Any] | None, str | None]:
    resp_len = expected_len
    if resp_len is None and len(read_buf) >= 4:
        resp_len = struct.unpack(">I", read_buf[:4])[0]
        if resp_len <= 0 or resp_len > MAX_IPC_RESPONSE_BYTES:
            return resp_len, None, "native SPEC output limit exceeded"
    if resp_len is None or len(read_buf) < 4 + resp_len:
        return resp_len, None, None
    if len(read_buf) > 4 + resp_len:
        return resp_len, None, "native SPEC invalid worker result"
    raw_json = bytes(read_buf[4 : 4 + resp_len]).decode("ascii")
    parsed = json.loads(raw_json)
    if not isinstance(parsed, dict):
        return resp_len, None, "native SPEC invalid worker result"
    return resp_len, cast(dict[str, Any], parsed), None


def _step_ipc_socket_event(
    sel: selectors.BaseSelector,
    sock: socket.socket,
    mask: int,
    outbound: bytes,
    write_offset: int,
    read_buf: bytearray,
    expected_len: int | None,
) -> tuple[int, int | None, dict[str, Any] | None, str | None]:
    next_offset = write_offset
    if (mask & selectors.EVENT_WRITE) and next_offset < len(outbound):
        next_offset += sock.send(outbound[next_offset:])
        if next_offset >= len(outbound):
            sel.modify(sock, selectors.EVENT_READ, "ipc")

    if not (mask & selectors.EVENT_READ):
        return next_offset, expected_len, None, None
    chunk = sock.recv(65536)
    if not chunk:
        return next_offset, expected_len, None, "native SPEC worker failed"
    read_buf.extend(chunk)
    next_len, parsed, err = _decode_ipc_buffer(read_buf, expected_len)
    return next_offset, next_len, parsed, err


def _exchange_worker_io(
    sock: socket.socket,
    stderr_pipe: Any,
    outbound: bytes,
    deadline: float,
    stderr_seen_start: int,
) -> tuple[dict[str, Any] | None, int, str | None]:
    """Multiplex non-blocking request write, response read, and bounded stderr drain."""
    write_offset = 0
    read_buf = bytearray()
    expected_len: int | None = None
    stderr_seen = stderr_seen_start

    with selectors.DefaultSelector() as sel:
        events = selectors.EVENT_READ | (selectors.EVENT_WRITE if outbound else 0)
        sel.register(sock, events, "ipc")
        if stderr_pipe is not None:
            sel.register(stderr_pipe, selectors.EVENT_READ, "stderr")

        while True:
            remaining = deadline - time.monotonic()
            ready = sel.select(remaining) if remaining > 0 else []
            if not ready:
                return None, stderr_seen, "native SPEC timeout"

            for key, mask in ready:
                if key.data == "stderr":
                    stderr_seen, err = _drain_ready_stderr(sel, stderr_pipe, stderr_seen)
                    if err is not None:
                        return None, stderr_seen, err
                    continue

                write_offset, expected_len, parsed, err = _step_ipc_socket_event(
                    sel, sock, mask, outbound, write_offset, read_buf, expected_len
                )
                if err is not None:
                    return None, stderr_seen, err
                if parsed is not None:
                    stderr_seen, s_err = _drain_ready_stderr(sel, stderr_pipe, stderr_seen)
                    if s_err is not None:
                        return None, stderr_seen, s_err
                    return parsed, stderr_seen, None


def _encode_eval_frame(
    req: SpecEvalRequest,
) -> tuple[bytes, list[tuple[str, tuple[tuple[str, str], ...]]]]:
    profiles: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    seen_profiles: set[tuple[str, tuple[tuple[str, str], ...]]] = set()
    for tgt in req.targets:
        key = tgt.dedup_key()
        if key not in seen_profiles:
            seen_profiles.add(key)
            profiles.append(key)

    header_obj = {
        "spec_len": len(req.spec_bytes),
        "macro_lens": [len(m.content) for m in req.macros],
        "local_sources": [{"name": s.filename, "len": len(s.content)} for s in req.local_sources],
        "profiles": [{"architecture": arch, "macros": dict(kv)} for arch, kv in profiles],
    }
    header_bytes = json.dumps(header_obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    blob_parts = [
        req.spec_bytes,
        *(m.content for m in req.macros),
        *(s.content for s in req.local_sources),
    ]
    total_blob_len = sum(len(part) for part in blob_parts)
    if len(header_bytes) > MAX_IPC_HEADER_BYTES or total_blob_len > MAX_IPC_BLOB_BYTES:
        raise SandboxInputError("SPEC request exceeds worker IPC frame limits")
    blob_bytes = b"".join(blob_parts)
    prefix = struct.pack(">II", len(header_bytes), len(blob_bytes))
    return prefix + header_bytes + blob_bytes, profiles


class _ProfileLimitError(ValueError):
    """Raised when one profile exceeds a collection limit inside a valid response frame."""


def _parse_numbered_files(raw_list: object) -> tuple[NumberedSpecFile, ...]:
    if not isinstance(raw_list, list):
        raise ValueError("invalid numbered file list")
    entries = cast(list[object], raw_list)
    if len(entries) > 4096:
        raise _ProfileLimitError("numbered file list exceeds limit")
    items: list[NumberedSpecFile] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("invalid numbered file entry")
        row = cast(dict[str, Any], entry)
        num = row.get("number")
        loc = row.get("location")
        if type(num) is not int or num < 0 or not isinstance(loc, str):
            raise ValueError("invalid numbered file fields")
        items.append(NumberedSpecFile(number=num, location=loc))
    return tuple(items)


def _runtime_owners(raw: object, binaries: set[str | None]) -> tuple[str, ...]:
    if not isinstance(raw, list):
        raise ValueError("invalid runtime owners")
    names = cast(list[object], raw)
    if not all(isinstance(n, str) and n and n in binaries for n in names):
        raise ValueError("unknown binary in runtime owners")
    return tuple(cast(list[str], names))


def _parse_raw_capabilities(
    raw_list: object, binaries: set[str | None]
) -> tuple[RawSpecCapability, ...]:
    if not isinstance(raw_list, list):
        raise ValueError("invalid capabilities list")
    entries = cast(list[object], raw_list)
    if len(entries) > 16384:
        raise _ProfileLimitError("capabilities list exceeds limit")
    caps: list[RawSpecCapability] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("invalid capability entry")
        row = cast(dict[str, Any], entry)
        name = row.get("name")
        rel = row.get("relation")
        vc = row.get("version_constraint")
        if (
            not isinstance(name, str)
            or not name.strip()
            or rel not in _CAP_RELATIONS
            or (vc is not None and not isinstance(vc, str))
        ):
            raise ValueError("invalid capability fields")
        caps.append(
            RawSpecCapability(
                capability_name=name.strip(),
                relation=cast(RawCapRelation, rel),
                version_constraint=vc.strip() if isinstance(vc, str) and vc.strip() else None,
                owners=(
                    _runtime_owners(row["owners"], binaries if rel == "requires_run" else set())
                    if "owners" in row
                    else ()
                ),
            )
        )
    return tuple(caps)


def _opt_str(row: Mapping[str, Any], key: str) -> str | None:
    val = row.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"non-string field {key!r}")
    return val


def _validate_profile_check_and_subs(
    raw_prof: Mapping[str, Any],
) -> tuple[CheckSectionState, str | None, tuple[str, ...]]:
    check_state = raw_prof.get("check_state")
    if not isinstance(check_state, str) or check_state not in _CHECK_STATES:
        raise ValueError("invalid check_state")
    excerpt = _opt_str(raw_prof, "check_excerpt")
    if excerpt is not None and (check_state != "comments" or len(excerpt) > 4160):
        raise ValueError("invalid check_excerpt")
    raw_subs = raw_prof.get("subpackages")
    if not isinstance(raw_subs, list) or not all(
        isinstance(s, str) and s for s in cast(list[object], raw_subs)
    ):
        raise ValueError("invalid subpackages")
    sub_list = cast(list[str], raw_subs)
    if len(sub_list) > 4096:
        raise _ProfileLimitError("subpackages list exceeds limit")
    return cast(CheckSectionState, check_state), excerpt, tuple(sub_list)


def _decode_profile_prototype(
    expected_arch: str,
    raw_prof: Mapping[str, Any],
) -> tuple[TargetOutcome, str | None]:
    if raw_prof.get("ok") is False:
        err_msg = raw_prof.get("error")
        if not isinstance(err_msg, str) or err_msg not in _PROFILE_ERRORS:
            raise ValueError("unexpected worker profile error token")
        return TargetSpecFailure(target_id="", architecture=expected_arch, error=err_msg), None

    if raw_prof.get("ok") is not True:
        raise ValueError("missing boolean ok on worker profile")
    if _opt_str(raw_prof, "target_cpu") != expected_arch:
        raise ValueError("unexpected worker target_cpu")
    rpm_ver = _opt_str(raw_prof, "rpm_version")
    if not rpm_ver or "%" in rpm_ver:
        raise ValueError("invalid rpm_version")
    not_applicable = raw_prof.get("not_applicable", False)
    if not isinstance(not_applicable, bool):
        raise ValueError("invalid not_applicable flag")
    if not_applicable:
        return TargetSpecNotApplicable(target_id="", architecture=expected_arch), rpm_ver

    check_state, excerpt, subpackages = _validate_profile_check_and_subs(raw_prof)
    rpm_name = _opt_str(raw_prof, "name")
    proto = TargetSpecEvaluation(
        target_id="",
        architecture=expected_arch,
        name=rpm_name,
        version=_opt_str(raw_prof, "version"),
        release=_opt_str(raw_prof, "release"),
        summary=_opt_str(raw_prof, "summary"),
        license=_opt_str(raw_prof, "license"),
        url=_opt_str(raw_prof, "url"),
        description=_opt_str(raw_prof, "description"),
        buildsystem=_opt_str(raw_prof, "buildsystem"),
        go_module=_opt_str(raw_prof, "go_module"),
        sources=_parse_numbered_files(raw_prof.get("sources")),
        patches=_parse_numbered_files(raw_prof.get("patches")),
        subpackages=subpackages,
        capabilities=_parse_raw_capabilities(
            raw_prof.get("capabilities"), {rpm_name, *subpackages}
        ),
        check_state=check_state,
        check_excerpt=excerpt,
    )
    return proto, rpm_ver


class SandboxPool:
    """Thread-safe pool of pre-warmed, isolated python -I SPEC evaluation workers."""

    def __init__(self, config: SandboxConfig = SandboxConfig()) -> None:
        self._config = config
        self._slots = threading.BoundedSemaphore(config.max_workers)
        self._idle: queue.LifoQueue[_WorkerHandle] = queue.LifoQueue()
        self._lock = threading.Lock()
        self._next_generation = 0
        self._closed = False
        self._runtime_digest: str | None = None

    @property
    def config(self) -> SandboxConfig:
        """Return the immutable SandboxConfig governing this pool."""
        return self._config

    @property
    def runtime_digest(self) -> str:
        """Warm the pool before deciding whether cached SPEC facts are still usable."""
        with self._slots:
            self._release_worker(self._checkout_worker(), reusable=True)
        assert self._runtime_digest is not None
        return self._runtime_digest

    def _pin_runtime(self, digest: object) -> None:
        if not isinstance(digest, str) or not _SHA256_HEX_RE.fullmatch(digest):
            raise SandboxUnavailableError("missing SPEC parser identity")
        with self._lock:
            if self._runtime_digest is not None and self._runtime_digest != digest:
                raise SandboxUnavailableError("SPEC parser changed during collection")
            self._runtime_digest = digest

    def close(self) -> None:
        """Terminate all idle workers and reject future evaluate() calls."""
        with self._lock:
            self._closed = True
        while True:
            try:
                handle = self._idle.get_nowait()
            except queue.Empty:
                break
            _kill_worker_handle(handle)

    def __enter__(self) -> SandboxPool:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _spawn_worker(self) -> _WorkerHandle:
        with self._lock:
            if self._closed:
                raise SandboxError("SandboxPool is closed")
            self._next_generation += 1
            generation = self._next_generation

        temp_dir = TemporaryDirectory(prefix="lookout-spec-worker-")
        parent_sock, child_sock = socket.socketpair()
        child_fd = child_sock.fileno()
        proc: subprocess.Popen[bytes] | None = None
        try:
            parent_sock.setblocking(False)
            work_path = Path(temp_dir.name)
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": temp_dir.name,
                "TMPDIR": temp_dir.name,
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "TZ": "UTC",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            worker_script = str(Path(__file__).with_name("_sandbox_worker.py"))
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    worker_script,
                    temp_dir.name,
                    str(child_fd),
                    "1" if self._config.strict_confinement else "0",
                    self._config.backend,
                    str(self._config.max_requests_per_worker),
                ],
                cwd=work_path,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                pass_fds=(child_fd,),
                close_fds=True,
                start_new_session=True,
            )
            child_sock.close()
            if proc.stderr is not None:
                os.set_blocking(proc.stderr.fileno(), False)
            deadline = time.monotonic() + self._config.eval_timeout_sec
            hello, stderr_seen, io_err = _exchange_worker_io(
                parent_sock, proc.stderr, b"", deadline, 0
            )
            if io_err is not None or hello is None or not hello.get("ready"):
                reason = (
                    str(hello.get("error"))
                    if isinstance(hello, dict) and hello.get("error")
                    else (io_err or "native SPEC sandbox unavailable")
                )
                raise SandboxUnavailableError(reason)
            att = _parse_attestation(
                hello.get("attestation"), strict=self._config.strict_confinement
            )
            self._pin_runtime(hello.get("runtime_digest"))
            return _WorkerHandle(
                generation=generation,
                process=proc,
                sock=parent_sock,
                temp_dir=temp_dir,
                attestation=att,
                stderr_bytes_seen=stderr_seen,
            )
        except BaseException as err:
            with suppress(OSError):
                child_sock.close()
            if proc is not None:
                dummy_att = SandboxAttestation(False, 0, 0, "none", 0, 0)
                _kill_worker_handle(
                    _WorkerHandle(generation, proc, parent_sock, temp_dir, dummy_att)
                )
            else:
                with suppress(OSError):
                    parent_sock.close()
                with suppress(OSError):
                    temp_dir.cleanup()
            if isinstance(err, SandboxError):
                raise
            raise SandboxUnavailableError("native SPEC sandbox unavailable") from err

    def _checkout_worker(self) -> _WorkerHandle:
        with self._lock:
            if self._closed:
                raise SandboxError("SandboxPool is closed")
        while True:
            try:
                handle = self._idle.get_nowait()
            except queue.Empty:
                return self._spawn_worker()
            if handle.process.poll() is None:
                return handle
            _kill_worker_handle(handle)

    def _release_worker(self, handle: _WorkerHandle, *, reusable: bool) -> None:
        with self._lock:
            closed = self._closed
        if (
            not reusable
            or closed
            or handle.requests_served >= self._config.max_requests_per_worker
            or handle.process.poll() is not None
        ):
            _kill_worker_handle(handle)
            return
        self._idle.put(handle)

    def evaluate(self, request: SpecEvalRequest) -> SpecEvalResult:
        """Evaluate request across unique target macro contexts in one isolated worker turn."""
        spec_sha = hashlib.sha256(request.spec_bytes).hexdigest()
        frame, profile_keys = _encode_eval_frame(request)

        self._slots.acquire()
        handle: _WorkerHandle | None = None
        reusable = False
        try:
            handle = self._checkout_worker()
            deadline = time.monotonic() + self._config.eval_timeout_sec
            payload, stderr_seen, io_err = _exchange_worker_io(
                handle.sock, handle.process.stderr, frame, deadline, handle.stderr_bytes_seen
            )
            handle.stderr_bytes_seen = stderr_seen
            handle.requests_served += 1
            if io_err is not None or payload is None:
                return SpecEvalResult(
                    spec_sha256=spec_sha,
                    rpm_version=None,
                    attestation=handle.attestation,
                    targets=MappingProxyType({}),
                    distinct_evaluations=len(profile_keys),
                    worker_generation=handle.generation,
                    worker_error=io_err or "native SPEC worker failed",
                )
            decoded = self._decode_worker_response(request, spec_sha, profile_keys, handle, payload)
            reusable = True
            return decoded
        except ValueError:
            return SpecEvalResult(
                spec_sha256=spec_sha,
                rpm_version=None,
                attestation=handle.attestation if handle is not None else None,
                targets=MappingProxyType({}),
                distinct_evaluations=len(profile_keys),
                worker_generation=handle.generation if handle is not None else 0,
                worker_error="native SPEC invalid worker result",
            )
        finally:
            if handle is not None:
                self._release_worker(handle, reusable=reusable)
            self._slots.release()

    def _decode_worker_response(
        self,
        request: SpecEvalRequest,
        spec_sha: str,
        profile_keys: list[tuple[str, tuple[tuple[str, str], ...]]],
        handle: _WorkerHandle,
        payload: dict[str, Any],
    ) -> SpecEvalResult:
        raw_profiles = payload.get("profiles")
        if not isinstance(raw_profiles, list):
            raise ValueError("worker profiles must be a list")
        profile_items = cast(list[object], raw_profiles)
        if len(profile_items) != len(profile_keys):
            raise ValueError("worker profile count mismatch")

        # Decode each unique profile once so shared profiles reuse identical frozen tuples.
        protos: dict[tuple[str, tuple[tuple[str, str], ...]], TargetOutcome] = {}
        rpm_ver: str | None = None
        for key, raw_item in zip(profile_keys, profile_items, strict=True):
            if not isinstance(raw_item, dict):
                raise ValueError("invalid profile dictionary")
            try:
                proto, ver = _decode_profile_prototype(key[0], cast(dict[str, Any], raw_item))
            except _ProfileLimitError as exc:
                protos[key] = TargetSpecFailure(target_id="", architecture=key[0], error=str(exc))
                continue
            if ver is not None:
                rpm_ver = ver
            protos[key] = proto

        mapped = {
            tgt.target_id: replace(protos[tgt.dedup_key()], target_id=tgt.target_id)
            for tgt in request.targets
        }
        return SpecEvalResult(
            spec_sha256=spec_sha,
            rpm_version=rpm_ver,
            attestation=handle.attestation,
            targets=MappingProxyType(mapped),
            distinct_evaluations=len(profile_keys),
            worker_generation=handle.generation,
            worker_error=None,
        )
