# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Sanitized Git bare-clone operations, ls-tree catalogue, and size-admitted blob batching."""

import io
import os
import re
import subprocess
import time
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import batched
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
from typing import Final

from lookout.config import StreamConfig
from lookout.domains.rpm_spec.models import PACKAGE_NAME_RE, SpecChangelogEntry
from lookout.kernel.sandbox import MAX_SPEC_BYTES

REGULAR_GIT_MODES: Final[frozenset[str]] = frozenset({"100644", "100755"})
_BATCH_BLOB_GROUP_SIZE: Final[int] = 16
_FS: Final[str] = "\x1f"
_GS: Final[str] = "\x1d"
_RS: Final[str] = "\x1e"

_COMMIT_OID_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_SAFE_GIT_OPS: Final[frozenset[str]] = frozenset(
    {
        "init", "fetch", "rev-parse", "show-ref", "check-ref-format",
        "merge-base", "ls-remote", "ls-tree", "log",
    }
)
_TRANSIENT_FETCH_SUFFIXES: Final[tuple[str, ...]] = (
    " (dns)",
    " (connection)",
    " (http-server)",
    " timeout",
)
_GIT_ERROR_CATEGORIES: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "authentication",
        re.compile(
            r"Authentication failed|Permission denied \(publickey\)|could not read Username",
            re.IGNORECASE,
        ),
    ),
    ("dns", re.compile(r"Could not resolve (?:host|proxy|hostname)", re.IGNORECASE)),
    ("tls", re.compile(r"SSL|TLS|certificate", re.IGNORECASE)),
    (
        "connection",
        re.compile(r"Failed to connect|Connection (?:refused|timed out|reset)", re.IGNORECASE),
    ),
    ("http-server", re.compile(r"requested URL returned error: 5[0-9]{2}", re.IGNORECASE)),
    ("http", re.compile(r"requested URL returned error: 4[0-9]{2}", re.IGNORECASE)),
)


class SpecCollectError(RuntimeError):
    """Raised when a stream-level Git repository, macro set, or sandbox invariant fails."""


@dataclass(frozen=True, slots=True)
class TreeEntry:
    """Single Git object entry discovered under SPECS/<package>/."""

    rel_path: str
    mode: str
    obj_type: str
    oid: str


@dataclass(frozen=True, slots=True)
class PackageTree:
    """Catalogued directory snapshot and resolved primary .spec entry for one package."""

    name: str
    entries: tuple[TreeEntry, ...]
    by_rel_path: Mapping[str, TreeEntry]
    spec_entry: TreeEntry | None
    invalid_spec_reason: str | None


def _git_env(repo_dir: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        # An empty subdirectory is not permission to publish the parent inventory.
        "GIT_CEILING_DIRECTORIES": str(repo_dir.resolve().parent),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def _git_op_label(args: Sequence[str]) -> str:
    for token in args:
        if not token.startswith("-"):
            return token if token in _SAFE_GIT_OPS else "command"
    return "command"


def _format_git_failure(operation: str, returncode: int, stderr_bytes: bytes) -> str:
    diagnostic = stderr_bytes[:16384].decode("utf-8", errors="replace")
    category = next(
        (name for name, pattern in _GIT_ERROR_CATEGORIES if pattern.search(diagnostic)),
        None,
    )
    suffix = f" ({category})" if category is not None else ""
    return f"git {operation} exited {returncode}{suffix}"


def _run_git_text(
    repo_dir: Path,
    args: Sequence[str],
    *,
    git_bin: str = "git",
    timeout: float = 120.0,
    lenient_utf8: bool = False,
) -> tuple[str | None, str | None]:
    """Run git and return (stdout, sanitized_error) without exposing URLs or raw stderr."""
    operation = _git_op_label(args)
    cmd = [git_bin, "-c", "core.quotePath=false", "-C", str(repo_dir), *args]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, env=_git_env(repo_dir), timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return None, f"git {operation} timeout"
    except OSError:
        return None, "git executable unavailable"
    if proc.returncode != 0:
        return None, _format_git_failure(operation, proc.returncode, proc.stderr)
    try:
        return proc.stdout.decode("utf-8", errors="replace" if lenient_utf8 else "strict"), None
    except UnicodeDecodeError:
        return None, f"git {operation} returned invalid UTF-8"


def _ensure_bare_cache(repo_dir: Path, *, git_bin: str) -> None:
    try:
        repo_dir.mkdir(parents=True, exist_ok=True)
        empty = not any(repo_dir.iterdir())
    except OSError as err:
        raise SpecCollectError("cannot open Git cache directory") from err
    if empty:
        _, err = _run_git_text(repo_dir, ["init", "--bare", "--quiet"], git_bin=git_bin)
        if err is not None:
            raise SpecCollectError(err)
        return
    bare, _ = _run_git_text(
        repo_dir, ["--git-dir=.", "rev-parse", "--is-bare-repository"], git_bin=git_bin
    )
    if bare is None or bare.strip() != "true":
        raise SpecCollectError("fetch requires an empty directory or a bare Git repository")


def resolve_remote_head(stream: StreamConfig, *, git_bin: str = "git") -> str:
    """Probe one exact branch without using the invoking repository or updating a cache."""
    ref = f"refs/heads/{stream.git_branch}"
    with TemporaryDirectory() as tmp:
        output, error = _run_git_text(
            Path(tmp),
            ["ls-remote", "--exit-code", "--refs", "--", stream.git_repo_url, ref],
            git_bin=git_bin,
            timeout=30,
        )
    if output is None:
        raise SpecCollectError(error or "Git remote unavailable")
    oid, _, remote_ref = output.rstrip("\n").partition("\t")
    if remote_ref != ref or not _COMMIT_OID_RE.fullmatch(oid):
        raise SpecCollectError("remote did not return the exact requested branch")
    return oid


def fetch_stream_repo(
    repo_dir: Path,
    stream: StreamConfig,
    *,
    git_bin: str = "git",
    timeout: float = 300.0,
    retries: int = 2,
) -> None:
    """Initialize a managed bare clone if missing and fetch the configured stream branch."""
    ref = f"refs/heads/{stream.git_branch}"
    _, err = _run_git_text(Path("."), ["check-ref-format", ref], git_bin=git_bin)
    if err is not None:
        raise SpecCollectError(f"cannot validate Git branch {stream.git_branch!r}: {err}")
    _ensure_bare_cache(repo_dir, git_bin=git_bin)
    refspec = f"+{ref}:{ref}"

    deadline = time.monotonic() + timeout
    last_err = "git fetch timeout"
    for _ in range(max(1, retries + 1)):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            last_err = "git fetch timeout"
            break
        _, err = _run_git_text(
            repo_dir,
            ["fetch", "--quiet", "--no-tags", "--", stream.git_repo_url, refspec],
            git_bin=git_bin,
            timeout=remaining,
        )
        if err is None:
            return
        last_err = err
        if not err.endswith(_TRANSIENT_FETCH_SUFFIXES):
            break
    raise SpecCollectError(last_err)


def resolve_branch_commit(repo_dir: Path, branch: str, *, git_bin: str = "git") -> str:
    """Read exactly the branch that fetch updates, never a tracking ref or revision."""
    out, _ = _run_git_text(
        repo_dir,
        ["show-ref", "--verify", "--hash", f"refs/heads/{branch}"],
        git_bin=git_bin,
        timeout=15.0,
    )
    if out is None or not _COMMIT_OID_RE.fullmatch(out.strip()):
        raise SpecCollectError(f"cannot resolve branch {branch!r} in local Git clone")
    return out.strip()


def is_commit_ancestor(
    repo_dir: Path,
    ancestor: str,
    descendant: str,
    *,
    git_bin: str = "git",
) -> bool:
    """Return whether ancestor is reachable from descendant in repo_dir."""
    if not _COMMIT_OID_RE.fullmatch(ancestor) or not _COMMIT_OID_RE.fullmatch(descendant):
        return False
    if ancestor == descendant:
        return True
    _, err = _run_git_text(
        repo_dir,
        ["merge-base", "--is-ancestor", ancestor, descendant],
        git_bin=git_bin,
        timeout=30.0,
    )
    return err is None


def _classify_package_dir(name: str, entries: tuple[TreeEntry, ...]) -> PackageTree | None:
    by_rel = MappingProxyType({item.rel_path: item for item in entries})
    chosen = by_rel.get(f"{name}.spec")
    if chosen is None:
        specs = [e for e in entries if "/" not in e.rel_path and e.rel_path.endswith(".spec")]
        if not specs:
            return None
        if len(specs) != 1:
            return PackageTree(name, entries, by_rel, None, f"ambiguous SPEC: expected {name}.spec")
        chosen = specs[0]
    if chosen.mode not in REGULAR_GIT_MODES or chosen.obj_type != "blob":
        return PackageTree(name, entries, by_rel, None, "SPEC entry is not a regular Git blob")
    return PackageTree(name, entries, by_rel, chosen, None)


def scan_specs_tree(
    repo_dir: Path,
    commit: str,
    *,
    git_bin: str = "git",
) -> tuple[dict[str, PackageTree], dict[str, tuple[TreeEntry, ...]]]:
    """Catalogue all SPECS/<dir>/ entries in a single git ls-tree pass."""
    listing, err = _run_git_text(
        repo_dir, ["ls-tree", "-r", "-z", "--full-tree", commit, "--", "SPECS"], git_bin=git_bin
    )
    if err is not None or listing is None:
        raise SpecCollectError(err or "SPEC tree listing unavailable")

    grouped: dict[str, list[TreeEntry]] = defaultdict(list)
    for record in listing.split("\0"):
        if not record:
            continue
        meta, sep, path = record.partition("\t")
        fields = meta.split()
        if not sep or len(fields) != 3:
            raise SpecCollectError("SPEC package tree is malformed")
        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "SPECS" and PACKAGE_NAME_RE.fullmatch(parts[1]):
            grouped[parts[1]].append(
                TreeEntry("/".join(parts[2:]), fields[0], fields[1], fields[2])
            )

    packages: dict[str, PackageTree] = {}
    all_dirs: dict[str, tuple[TreeEntry, ...]] = {}
    for dir_name in sorted(grouped):
        entries = tuple(sorted(grouped[dir_name], key=lambda item: item.rel_path))
        all_dirs[dir_name] = entries
        pkg_tree = _classify_package_dir(dir_name, entries)
        if pkg_tree is not None:
            packages[dir_name] = pkg_tree
    return packages, all_dirs


def _run_cat_file(repo_dir: Path, mode: str, oids: Sequence[bytes], *, git_bin: str) -> bytes:
    proc = subprocess.run(
        [git_bin, "-C", str(repo_dir), "cat-file", mode],
        input=b"\n".join(oids) + b"\n",
        capture_output=True,
        env=_git_env(repo_dir),
        timeout=60.0,
        check=True,
    )
    return proc.stdout


def _read_blob_group(
    repo_dir: Path,
    oid_group: Sequence[str],
    *,
    size_limit: int,
    git_bin: str,
) -> tuple[dict[str, bytes], set[str]]:
    raw_oids = [oid.encode("ascii") for oid in oid_group]
    headers = _run_cat_file(repo_dir, "--batch-check", raw_oids, git_bin=git_bin).splitlines()
    if len(headers) != len(raw_oids):
        raise ValueError("unexpected git cat-file --batch-check header count")

    admitted: dict[bytes, int] = {}
    oversized: set[str] = set()
    for oid_str, oid_bytes, header in zip(oid_group, raw_oids, headers, strict=True):
        fields = header.split()
        if len(fields) == 3 and fields[0] == oid_bytes and fields[1] == b"blob":
            size = int(fields[2])
            if 0 <= size <= size_limit:
                admitted[oid_bytes] = size
            elif size > size_limit:
                oversized.add(oid_str)

    if not admitted:
        return {}, oversized

    blobs: dict[str, bytes] = {}
    stream = io.BytesIO(_run_cat_file(repo_dir, "--batch", tuple(admitted), git_bin=git_bin))
    for oid_bytes, size in admitted.items():
        expected = oid_bytes + b" blob " + str(size).encode("ascii") + b"\n"
        if stream.readline() != expected:
            raise ValueError("corrupt git cat-file --batch object header")
        data = stream.read(size)
        if len(data) != size or stream.read(1) != b"\n":
            raise ValueError("truncated git cat-file --batch payload")
        blobs[oid_bytes.decode("ascii")] = data
    return blobs, oversized


def iter_blob_groups(
    repo_dir: Path,
    oids: Iterable[str],
    *,
    size_limit: int = MAX_SPEC_BYTES,
    git_bin: str = "git",
) -> Iterator[tuple[dict[str, bytes], set[str]]]:
    """Yield admitted Git blobs and oversized OIDs one cat-file group at a time."""
    unique = dict.fromkeys(oid for oid in oids if oid)
    for group in batched(unique, _BATCH_BLOB_GROUP_SIZE, strict=False):
        try:
            yield _read_blob_group(repo_dir, group, size_limit=size_limit, git_bin=git_bin)
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            raise SpecCollectError("git cat-file blob read failed") from err


def batch_read_blobs(
    repo_dir: Path,
    oids: Sequence[str],
    *,
    size_limit: int = MAX_SPEC_BYTES,
    git_bin: str = "git",
) -> tuple[dict[str, bytes], set[str]]:
    """Collect immutable Git blobs for inputs that require random access by OID."""
    all_blobs: dict[str, bytes] = {}
    all_oversized: set[str] = set()
    for blobs, oversized in iter_blob_groups(
        repo_dir, oids, size_limit=size_limit, git_bin=git_bin
    ):
        all_blobs.update(blobs)
        all_oversized.update(oversized)
    return all_blobs, all_oversized


def _parse_log_record(record: str) -> tuple[SpecChangelogEntry, set[str]] | None:
    lines = record.split("\n")
    parts = lines[0].split(_FS)
    if len(parts) != 5 or not _COMMIT_OID_RE.fullmatch(parts[0]):
        return None
    commit, date, author, subject, sob = parts
    touched: set[str] = set()
    for line in lines[1:]:
        for path in line.split("\t")[1:]:
            seg = path.split("/", 2)
            if len(seg) >= 2 and seg[0] == "SPECS" and PACKAGE_NAME_RE.fullmatch(seg[1]):
                touched.add(seg[1])
    if not touched:
        return None
    entry = SpecChangelogEntry(
        commit=commit,
        date=date,
        author=author,
        subject=subject,
        signed_off_by=tuple(item for item in sob.split(_GS) if item),
    )
    return entry, touched


def parse_git_log_stream(
    stdout: str,
    limit: int,
) -> dict[str, tuple[SpecChangelogEntry, ...]]:
    """Pure parser turning a git log --name-status stream into per-package changelogs."""
    if limit <= 0:
        return {}
    buckets: dict[str, list[SpecChangelogEntry]] = {}
    seen: set[tuple[str, str]] = set()
    for record in stdout.split(_RS):
        if not record.strip("\n"):
            continue
        parsed = _parse_log_record(record)
        if parsed is None:
            continue
        entry, touched = parsed
        for pkg_name in touched:
            bucket = buckets.setdefault(pkg_name, [])
            if len(bucket) < limit and (pkg_name, entry.commit) not in seen:
                bucket.append(entry)
                seen.add((pkg_name, entry.commit))
    return {pkg: tuple(items) for pkg, items in buckets.items()}


def query_git_changelogs(
    repo_dir: Path,
    commit: str,
    limit: int,
    *,
    names: Sequence[str] | None = None,
    git_bin: str = "git",
) -> dict[str, tuple[SpecChangelogEntry, ...]]:
    """Query per-package Git history under SPECS/ reachable from commit."""
    if limit <= 0 or (names is not None and not names):
        return {}
    fmt = (
        f"{_RS}%H{_FS}%aI{_FS}%an{_FS}%s{_FS}"
        f"%(trailers:key=Signed-off-by,valueonly,unfold,separator={_GS})"
    )
    paths = [f":(literal)SPECS/{name}" for name in names] if names is not None else ["SPECS"]
    stdout, err = _run_git_text(
        repo_dir,
        [
            "log",
            "--no-show-signature",
            "--encoding=UTF-8",
            "--diff-merges=separate",
            f"--format={fmt}",
            "--name-status",
            commit,
            "--",
            *paths,
        ],
        git_bin=git_bin,
        timeout=120.0,
        lenient_utf8=True,
    )
    if err is not None or stdout is None:
        raise SpecCollectError(err or "git log failed")
    return parse_git_log_stream(stdout, limit)
