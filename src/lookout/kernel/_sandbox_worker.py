# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Isolated python -I persistent worker loop for multi-target RPM SPEC evaluation."""

import hashlib
import importlib
import importlib.util
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import time
from collections.abc import Iterator
from ctypes.util import dllist
from pathlib import Path
from typing import Any, Final, cast

MAX_IPC_HEADER_BYTES: Final[int] = 512 * 1024
MAX_IPC_BLOB_BYTES: Final[int] = 8 * 1024 * 1024
_MAX_EXCERPT_LEN: Final[int] = 4096

_RPMSENSE_LESS: Final[int] = 0x02
_RPMSENSE_GREATER: Final[int] = 0x04
_RPMSENSE_EQUAL: Final[int] = 0x08
_RPMSENSE_RPMLIB: Final[int] = 1 << 24

_DEP_OPERATORS: Final[dict[int, str]] = {
    _RPMSENSE_LESS: "<",
    _RPMSENSE_GREATER: ">",
    _RPMSENSE_EQUAL: "=",
    _RPMSENSE_LESS | _RPMSENSE_EQUAL: "<=",
    _RPMSENSE_GREATER | _RPMSENSE_EQUAL: ">=",
}


class _ArchMismatchError(RuntimeError):
    """Raised when librpm or a fixture reports an unexpected active _target_cpu."""


def _load_linux_confiner() -> Any:
    spec = importlib.util.spec_from_file_location(
        "_sandbox_linux",
        Path(__file__).with_name("_sandbox_linux.py"),
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("_sandbox_linux sibling module is missing")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read_exact(fd: int, length: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < length:
        chunk = os.read(fd, length - len(buf))
        if not chunk:
            return None if not buf else bytes(buf)
        buf.extend(chunk)
    return bytes(buf)


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    sent = 0
    while sent < len(payload):
        wrote = os.write(fd, view[sent:])
        if wrote <= 0:
            raise OSError("short write on sandbox IPC socket")
        sent += wrote


def _send_json_frame(fd: int, obj: dict[str, object]) -> None:
    raw = json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    _write_all(fd, struct.pack(">I", len(raw)) + raw)


def _wipe_directory_children(directory: Path) -> None:
    for child in directory.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()


def _classify_check_section(script: str | None) -> tuple[str, str | None]:
    if script is None:
        return "absent", None
    if not script.strip():
        return "empty", None
    commands = [
        line.strip()
        for line in script.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if commands and all(cmd == ": __lookout_unresolved_check__" for cmd in commands):
        return "unresolved", None
    if not commands:
        excerpt = script[:_MAX_EXCERPT_LEN]
        if len(script) > _MAX_EXCERPT_LEN:
            excerpt += "\n... [truncated]"
        return "comments", excerpt
    return "nonempty", None


def _decode_rpm_tag(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace").strip()
    else:
        text = str(value).strip()
    return text or None


def _extract_preamble_buildsystem(expanded_spec: str) -> str | None:
    for line in expanded_spec.splitlines():
        if line.lstrip().startswith("%"):
            break
        key, sep, val = line.partition(":")
        if sep and key.strip().lower() == "buildsystem":
            return val.strip() or None
    return None


# Deduplicate the graph edge, not its declaring binary headers.
type _HeaderDeps = dict[tuple[str, str, str | None], set[str]]


def _append_hdr_deps(
    hdr: Any,
    relation: str,
    name_tag: int,
    ver_tag: int,
    flag_tag: int,
    items: _HeaderDeps,
    owner: str | None = None,
) -> None:
    names: list[object] = list(cast(list[object], hdr[name_tag] or ()))
    versions: list[object] = list(cast(list[object], hdr[ver_tag] or ()))
    flags_list: list[object] = list(cast(list[object], hdr[flag_tag] or ()))
    for raw_name, raw_ver, raw_flags in zip(names, versions, flags_list, strict=False):
        cap_name = _decode_rpm_tag(raw_name)
        flag_bits = int(cast(int, raw_flags))
        if not cap_name or (flag_bits & _RPMSENSE_RPMLIB) or cap_name.startswith("rpmlib("):
            continue
        op = _DEP_OPERATORS.get(flag_bits & 0x0E)
        ver = _decode_rpm_tag(raw_ver)
        constraint = f"{op} {ver}" if (op and ver) else None
        owners = items.setdefault((cap_name, relation, constraint), set())
        if owner:
            owners.add(owner)


def _parse_librpm_spec(rpm_mod: Any, spec_file: Path) -> Any | None:
    rpmspec_none = int(getattr(rpm_mod, "RPMSPEC_NONE", 0))
    rpmspec_anyarch = int(getattr(rpm_mod, "RPMSPEC_ANYARCH", 1))
    try:
        return rpm_mod.spec(str(spec_file), rpmspec_none)
    except ValueError:
        rpm_mod.spec(str(spec_file), rpmspec_anyarch)
        return None


def _extract_spec_files(
    parsed: Any,
    rpm_mod: Any,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    is_source_bit = int(rpm_mod.RPMBUILD_ISSOURCE)
    is_patch_bit = int(getattr(rpm_mod, "RPMBUILD_ISPATCH", 2))
    sources: list[dict[str, object]] = []
    patches: list[dict[str, object]] = []
    for location, number, flags in parsed.sources:
        entry: dict[str, object] = {"number": int(number), "location": str(location)}
        if int(flags) & is_source_bit:
            sources.append(entry)
        elif int(flags) & is_patch_bit:
            patches.append(entry)
    return sources, patches


def _eval_librpm_profile(
    rpm_mod: Any,
    spec_file: Path,
    macro_files: list[Path],
    work_dir: Path,
    arch: str,
    target_macros: dict[str, str],
) -> dict[str, object]:
    if arch:
        rpm_mod.reloadConfig(f"{arch}-linux")
    else:
        rpm_mod.reloadConfig()
    try:
        rpm_mod.addMacro("_sourcedir", str(work_dir))
        rpm_mod.addMacro("_tmppath", str(work_dir))
        for m_file in macro_files:
            rpm_mod.expandMacro(f"%{{load:{m_file}}}")
        for m_key, m_val in target_macros.items():
            rpm_mod.addMacro(m_key, m_val)

        target_cpu = rpm_mod.expandMacro("%{_target_cpu}").strip()
        if arch and target_cpu != arch:
            raise _ArchMismatchError(target_cpu)

        parsed = _parse_librpm_spec(rpm_mod, spec_file)
        if parsed is None:
            return {
                "ok": True,
                "not_applicable": True,
                "rpm_version": str(rpm_mod.__version__),
                "target_cpu": target_cpu,
            }
        src_hdr = parsed.sourceHeader
        main_name = _decode_rpm_tag(src_hdr[rpm_mod.RPMTAG_NAME])
        check_state, check_excerpt = _classify_check_section(getattr(parsed, "check", None))
        sources, patches = _extract_spec_files(parsed, rpm_mod)

        caps: _HeaderDeps = {}
        _append_hdr_deps(
            src_hdr,
            "requires_build",
            rpm_mod.RPMTAG_REQUIRENAME,
            rpm_mod.RPMTAG_REQUIREVERSION,
            rpm_mod.RPMTAG_REQUIREFLAGS,
            caps,
        )
        subpackages: list[str] = []
        for bin_pkg in getattr(parsed, "packages", ()):
            bin_hdr = bin_pkg.header
            sub_name = _decode_rpm_tag(bin_hdr[rpm_mod.RPMTAG_NAME])
            if sub_name and sub_name != main_name and sub_name not in subpackages:
                subpackages.append(sub_name)
            _append_hdr_deps(
                bin_hdr,
                "provides",
                rpm_mod.RPMTAG_PROVIDENAME,
                rpm_mod.RPMTAG_PROVIDEVERSION,
                rpm_mod.RPMTAG_PROVIDEFLAGS,
                caps,
            )
            _append_hdr_deps(
                bin_hdr,
                "requires_run",
                rpm_mod.RPMTAG_REQUIRENAME,
                rpm_mod.RPMTAG_REQUIREVERSION,
                rpm_mod.RPMTAG_REQUIREFLAGS,
                caps,
                sub_name,
            )

        go_mod = (
            rpm_mod.expandMacro("%{?go_import_path}").strip()
            or rpm_mod.expandMacro("%{?goipath}").strip()
            or None
        )
        return {
            "ok": True,
            "rpm_version": str(rpm_mod.__version__),
            "target_cpu": target_cpu,
            "name": main_name,
            "version": _decode_rpm_tag(src_hdr[rpm_mod.RPMTAG_VERSION]),
            "release": _decode_rpm_tag(src_hdr[rpm_mod.RPMTAG_RELEASE]),
            "summary": _decode_rpm_tag(src_hdr[rpm_mod.RPMTAG_SUMMARY]),
            "license": _decode_rpm_tag(src_hdr[rpm_mod.RPMTAG_LICENSE]),
            "url": _decode_rpm_tag(src_hdr[rpm_mod.RPMTAG_URL]),
            "description": _decode_rpm_tag(src_hdr[rpm_mod.RPMTAG_DESCRIPTION]),
            "buildsystem": _extract_preamble_buildsystem(str(parsed.parsed)),
            "go_module": go_mod,
            "sources": sources,
            "patches": patches,
            "subpackages": subpackages,
            "capabilities": [
                {
                    "name": name,
                    "relation": rel,
                    "version_constraint": vc,
                    **({"owners": sorted(owners)} if owners else {}),
                }
                for (name, rel, vc), owners in caps.items()
            ],
            "check_state": check_state,
            "check_excerpt": check_excerpt,
        }
    finally:
        rpm_mod.reloadConfig()


def _run_fixture_probe(probe: object, ipc_fd: int) -> str | None:
    if probe == "bg_child":
        child = subprocess.Popen(
            [sys.executable, "-I", "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return str(child.pid)
    if probe == "hang":
        time.sleep(30.0)
        return None
    if probe == "stderr_flood":
        os.write(2, b"E" * (32 * 1024))
        return None
    if probe == "cloexec":
        code = (
            "import errno, os, sys\n"
            "try:\n"
            "    os.fstat(int(sys.argv[1]))\n"
            "    raise SystemExit(1)\n"
            "except OSError as e:\n"
            "    raise SystemExit(0 if e.errno == errno.EBADF else 2)\n"
        )
        proc = subprocess.run([sys.executable, "-I", "-c", code, str(ipc_fd)], check=False)
        if proc.returncode != 0:
            raise RuntimeError("IPC socket leaked across execve")
    return None


def _decode_fixture_doc(spec_file: Path) -> dict[str, Any]:
    body_lines = [
        line
        for line in spec_file.read_bytes().decode("utf-8", errors="replace").splitlines()
        if not line.startswith("#")
    ]
    parsed = json.loads("\n".join(body_lines))
    if not isinstance(parsed, dict):
        raise ValueError("fixture payload must be a JSON object")
    return cast(dict[str, Any], parsed)


def _render_fixture_description(
    raw_desc: str | None,
    macro_files: list[Path],
    target_macros: dict[str, str],
) -> str | None:
    if not raw_desc:
        return raw_desc
    desc = raw_desc.replace("{target_macros}", json.dumps(target_macros, sort_keys=True))
    desc = desc.replace("{macro_count}", str(len(macro_files)))
    if "{macro_head}" in desc:
        macro_blob = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in macro_files)
        first_line = macro_blob.splitlines()[0].strip() if macro_blob.strip() else ""
        desc = desc.replace("{macro_head}", first_line)
    return desc


def _select_fixture_template(doc: dict[str, Any], arch: str) -> dict[str, Any]:
    raw_by_arch = doc.get("by_arch")
    by_arch = cast(dict[str, Any], raw_by_arch) if isinstance(raw_by_arch, dict) else {}
    selected = by_arch.get(arch)
    return cast(dict[str, Any], selected if isinstance(selected, dict) else doc["default"])


def _eval_fixture_profile(
    spec_file: Path,
    macro_files: list[Path],
    work_dir: Path,
    arch: str,
    target_macros: dict[str, str],
    ipc_fd: int,
) -> dict[str, object]:
    """Replay canned librpm-shaped outputs for cross-platform IPC and pool tests."""
    doc = _decode_fixture_doc(spec_file)
    spawned_pid = _run_fixture_probe(doc.get("probe"), ipc_fd)
    template = _select_fixture_template(doc, arch)
    if template.get("fail"):
        raise ValueError("fixture requested profile failure")

    for req_src in cast(list[object], template.get("require_local_sources", [])):
        if not (work_dir / str(req_src)).is_file():
            raise FileNotFoundError(str(req_src))

    reported_cpu = str(template.get("target_cpu", target_macros.get("_target_cpu", arch)))
    if arch and reported_cpu != arch and not template.get("allow_cpu_mismatch"):
        raise _ArchMismatchError(reported_cpu)
    if template.get("not_applicable"):
        return {
            "ok": True,
            "not_applicable": True,
            "rpm_version": str(template.get("rpm_version", "fixture-1.0")),
            "target_cpu": reported_cpu,
        }

    check_state, check_excerpt = _classify_check_section(
        cast(str | None, template.get("check_script"))
    )
    desc = _render_fixture_description(
        cast(str | None, template.get("description")), macro_files, target_macros
    )
    return {
        "ok": True,
        "rpm_version": str(template.get("rpm_version", "fixture-1.0")),
        "target_cpu": reported_cpu,
        "name": template.get("name", "fixture-pkg"),
        "version": template.get("version", "1.0.0"),
        "release": template.get("release", "1.ruyi"),
        "summary": spawned_pid or cast(str | None, template.get("summary")),
        "license": template.get("license", "MulanPSL-2.0"),
        "url": template.get("url"),
        "description": desc,
        "buildsystem": template.get("buildsystem"),
        "go_module": template.get("go_module"),
        "sources": template.get("sources", []),
        "patches": template.get("patches", []),
        "subpackages": template.get("subpackages", []),
        "capabilities": template.get("capabilities", []),
        "check_state": template.get("check_state", check_state),
        "check_excerpt": template.get("check_excerpt", check_excerpt),
    }


def _stage_inputs_and_extract_sources(
    header: dict[str, Any],
    blob: bytes,
    inputs_dir: Path,
) -> tuple[Path, list[Path], list[tuple[str, bytes]]]:
    offset = 0
    spec_len = int(header["spec_len"])
    spec_file = inputs_dir / "package.spec"
    spec_file.write_bytes(blob[offset : offset + spec_len])
    offset += spec_len

    macro_files: list[Path] = []
    for idx, m_len in enumerate(header["macro_lens"]):
        length = int(m_len)
        m_path = inputs_dir / f"macros.{idx:03d}"
        m_path.write_bytes(blob[offset : offset + length])
        macro_files.append(m_path)
        offset += length

    staged_sources: list[tuple[str, bytes]] = []
    for src_item in header["local_sources"]:
        s_name = Path(str(src_item["name"])).name
        s_len = int(src_item["len"])
        staged_sources.append((s_name, blob[offset : offset + s_len]))
        offset += s_len
    return spec_file, macro_files, staged_sources


def _reset_work_dir(work_dir: Path, staged_sources: list[tuple[str, bytes]]) -> None:
    _wipe_directory_children(work_dir)
    for s_name, data in staged_sources:
        (work_dir / s_name).write_bytes(data)


def _handle_one_request(
    header: dict[str, Any],
    blob: bytes,
    *,
    inputs_dir: Path,
    work_dir: Path,
    backend: str,
    rpm_mod: Any,
    ipc_fd: int,
) -> dict[str, object]:
    _wipe_directory_children(inputs_dir)
    _wipe_directory_children(work_dir)
    try:
        spec_file, macro_files, staged_sources = _stage_inputs_and_extract_sources(
            header, blob, inputs_dir
        )
        profiles_out: list[dict[str, object]] = []
        for prof in header["profiles"]:
            _reset_work_dir(work_dir, staged_sources)
            arch = str(prof["architecture"])
            t_macros = {str(k): str(v) for k, v in dict(prof["macros"]).items()}
            try:
                if backend == "librpm":
                    evaluated = _eval_librpm_profile(
                        rpm_mod, spec_file, macro_files, work_dir, arch, t_macros
                    )
                else:
                    evaluated = _eval_fixture_profile(
                        spec_file, macro_files, work_dir, arch, t_macros, ipc_fd
                    )
                profiles_out.append(evaluated)
            except _ArchMismatchError:
                profiles_out.append({"ok": False, "error": "target architecture mismatch"})
            except Exception:
                profiles_out.append({"ok": False, "error": "native SPEC parse failed"})
        return {"profiles": profiles_out}
    finally:
        _wipe_directory_children(inputs_dir)
        _wipe_directory_children(work_dir)


_RPM_CONFIG_PATHS: Final = (Path("/usr/lib/rpm"), Path("/etc/rpm"), Path("/etc/rpmrc"))


def _config_files(path: Path) -> Iterator[Path]:
    # A glob can silently skip unreadable subtrees, giving a partial identity.
    mode = path.stat().st_mode
    if stat.S_ISDIR(mode):
        if path.is_symlink():
            raise ValueError("unsupported symlinked RPM config directory")
        for child in path.iterdir():
            yield from _config_files(child)
    elif (
        path.name in ("rpmrc", "platform", "macros")
        or path.name.startswith("macros.")
        or path.suffix in (".lua", ".attr")
    ):
        if not stat.S_ISREG(mode):
            raise ValueError("expected a regular RPM configuration file")
        yield path


def parser_digest(rpm_version: str | None) -> str:
    """Bind the actual loaded parser and system macros, not the whole application image."""
    digest = hashlib.sha256(Path(__file__).read_bytes())
    if rpm_version is None:
        return digest.hexdigest()
    digest.update(b"\0" + rpm_version.encode() + b"\0")
    files = {p for p in map(Path, dllist()) if p.name.startswith(("librpm", "_rpm."))}
    if not files:
        raise RuntimeError("loaded RPM libraries unavailable")
    for root in _RPM_CONFIG_PATHS:
        try:
            root.lstat()
        except FileNotFoundError:
            continue
        files.update(_config_files(root))
    for path in sorted(files):
        digest.update(os.fsencode(path) + b"\0")
        with path.open("rb") as stream:
            digest.update(hashlib.file_digest(stream, "sha256").digest())
    return digest.hexdigest()


def _bootstrap_runtime(
    worker_dir: Path,
    strict_confinement: bool,
    backend: str,
) -> tuple[Any, dict[str, object], str]:
    rpm_mod: Any = None
    if backend == "librpm":
        rpm_mod = importlib.import_module("rpm")
    elif strict_confinement or backend != "fixture_test":
        raise RuntimeError("unsupported worker backend")

    runtime_digest = parser_digest(None if rpm_mod is None else str(rpm_mod.__version__))
    if strict_confinement:
        linux_mod = _load_linux_confiner()
        attestation: dict[str, object] = linux_mod.confine_linux_worker(worker_dir)
    else:
        attestation = {
            "confined": False,
            "policy": 0,
            "landlock_abi": 0,
            "seccomp": "disabled",
            "memory_bytes": 0,
            "process_limit": 0,
        }
    return rpm_mod, attestation, runtime_digest


def _read_request_frame(ipc_fd: int) -> tuple[dict[str, Any], bytes] | None:
    prefix = _read_exact(ipc_fd, 8)
    if prefix is None or len(prefix) != 8:
        return None
    header_len, blob_len = struct.unpack(">II", prefix)
    if header_len <= 0 or header_len > MAX_IPC_HEADER_BYTES or blob_len > MAX_IPC_BLOB_BYTES:
        return None
    header_raw = _read_exact(ipc_fd, header_len)
    blob_raw = _read_exact(ipc_fd, blob_len) if blob_len > 0 else b""
    if (
        header_raw is None
        or len(header_raw) != header_len
        or blob_raw is None
        or len(blob_raw) != blob_len
    ):
        return None
    return json.loads(header_raw.decode("utf-8")), blob_raw


def main() -> int:
    worker_dir = Path(sys.argv[1])
    ipc_fd = int(sys.argv[2])
    strict_confinement = sys.argv[3] == "1"
    backend = sys.argv[4]
    max_requests = int(sys.argv[5])

    # Prevent %() macro subshells or child processes from inheriting the IPC channel.
    os.set_inheritable(ipc_fd, False)
    inputs_dir = worker_dir / "inputs"
    work_dir = worker_dir / "work"
    inputs_dir.mkdir(exist_ok=True)
    work_dir.mkdir(exist_ok=True)

    try:
        rpm_mod, attestation, runtime_digest = _bootstrap_runtime(
            worker_dir, strict_confinement, backend
        )
    except Exception:
        _send_json_frame(ipc_fd, {"ready": False, "error": "native SPEC sandbox unavailable"})
        os.close(ipc_fd)
        return 1

    _send_json_frame(
        ipc_fd,
        {"ready": True, "attestation": attestation, "runtime_digest": runtime_digest},
    )
    try:
        for _ in range(max_requests):
            frame = _read_request_frame(ipc_fd)
            if frame is None:
                break
            header, blob_raw = frame
            response = _handle_one_request(
                header,
                blob_raw,
                inputs_dir=inputs_dir,
                work_dir=work_dir,
                backend=backend,
                rpm_mod=rpm_mod,
                ipc_fd=ipc_fd,
            )
            _send_json_frame(ipc_fd, response)
    finally:
        os.close(ipc_fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
