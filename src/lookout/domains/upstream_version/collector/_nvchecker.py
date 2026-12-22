# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Bounded nvchecker subprocess batch runner, tomlkit input serializer, and JSON event parser."""

import json
import os
import re
import selectors
import signal
import subprocess
import tempfile
import time
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from io import BytesIO, StringIO
from pathlib import Path
from typing import Any, Final, Protocol, cast
from urllib.parse import urlsplit

from lookout.config import ScalarValue, SecretToken, VersionTrack
from lookout.domains.upstream_version.models import (
    TrackProbeEvidence,
    is_commit_hash,
    is_valid_version_token,
    normalize_revision_time,
    tracks_commits,
)

MAX_NVCHECKER_STDOUT_BYTES: Final[int] = 16 * 1024 * 1024
DEFAULT_NVCHECKER_TIMEOUT_SEC: Final[float] = 360.0

# Hot catalogs select a supported provider, never an arbitrary installed plugin.
_SUPPORTED_SOURCES: Final = frozenset(
    {
        "anitya_stable",
        "cpan",
        "crates_index",
        "cratesio",
        "git",
        "gitea",
        "github",
        "gitlab",
        "go_proxy",
        "jq",
        "pypi",
        "regex",
    }
)
_STRIPPED_CONFIG_KEYS: Final[frozenset[str]] = frozenset({"oldver", "newver", "keyfile"})
_PASSTHROUGH_ENV_KEYS: Final[tuple[str, ...]] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
)
_HTTP_STATUS_RE: Final[re.Pattern[str]] = re.compile(r"\bhttp ([45][0-9]{2})\b")
_SRC_ROOT: Final[Path] = Path(__file__).resolve().parents[4]


class VersionCollectError(RuntimeError):
    """Raised when the upstream version collector or nvchecker runtime cannot execute."""


@dataclass(frozen=True, slots=True)
class TrackProbeOutcome:
    """Single track probe outcome containing either verified evidence or a sanitized error."""

    evidence: TrackProbeEvidence | None = None
    error: str | None = None

    def __post_init__(self) -> None:
        if (self.evidence is None) == (self.error is None):
            raise ValueError("TrackProbeOutcome requires exactly one of evidence or error")


class TrackRunner(Protocol):
    """Batch executor returning raw upstream probe outcomes for due VersionTracks."""

    def probe_tracks(
        self,
        tracks: Mapping[str, VersionTrack],
        *,
        track_options: Mapping[str, ScalarValue],
        github_token: SecretToken | None = None,
    ) -> dict[str, TrackProbeOutcome]: ...


def _https_endpoint(value: object) -> bool:
    if not isinstance(value, str) or not value.isprintable() or value != value.strip():
        return False
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError:
        return False
    return parsed.scheme == "https" and bool(parsed.hostname) and parsed.username is None


def is_permitted_track(track: VersionTrack) -> bool:
    """Select known providers and reject local or interactive transports before dispatch."""
    opts = track.options
    if track.source not in _SUPPORTED_SOURCES or not opts.keys().isdisjoint({"source", "cmd"}):
        return False
    if "url" in opts and not _https_endpoint(opts["url"]):
        return False
    if track.source != "git":
        return True
    branch = opts.get("branch", "HEAD")
    return (
        _https_endpoint(opts.get("git"))
        and isinstance(branch, str)
        and branch.isprintable()
        and not branch.startswith("-")
    )


def _needs_github_com_token(tracks: Mapping[str, VersionTrack]) -> bool:
    return any(
        track.source == "github" and track.options.get("host", "github.com") == "github.com"
        for track in tracks.values()
    )


def render_nvchecker_toml(
    tracks: Mapping[str, VersionTrack],
    track_options: Mapping[str, ScalarValue],
    *,
    keyfile_path: Path | None = None,
) -> str:
    """Serialize __config__ and selected VersionTracks via tomlkit without local state files."""
    cfg = {k: v for k, v in track_options.items() if k not in _STRIPPED_CONFIG_KEYS}
    for key, value in cfg.items():
        if key not in {"max_concurrency", "http_timeout"} or type(value) is not int or value <= 0:
            raise VersionCollectError("invalid or unsupported nvchecker global option")
    if keyfile_path is not None:
        cfg["keyfile"] = str(keyfile_path)
    tables: dict[str, dict[str, ScalarValue]] = {}
    if cfg:
        tables["__config__"] = cfg
    for track_id, track in tracks.items():
        tables[track_id] = {"source": track.source, **track.options}
        if track.series:
            tables[track_id]["series"] = track.series
    import tomlkit

    return tomlkit.dumps(tables)


def render_github_keyfile_toml(token: SecretToken) -> str:
    """Serialize a 0600 nvchecker keyfile scoped strictly to github.com."""
    import tomlkit

    # Scope strictly to 'github.com'; nvchecker treats 'github' as a wildcard for any host.
    return tomlkit.dumps({"keys": {"github.com": token.reveal()}})


def classify_nvchecker_error(item: Mapping[str, Any]) -> str:
    """Map raw nvchecker JSON error events to fixed public categories free of secrets."""
    detail = str(item.get("error", "")).lower()
    event = str(item.get("event", "")).lower()
    if "rate limited" in detail or event.startswith("rate limited"):
        return "nvchecker rate limited"
    if "timed out" in detail or "timeouterror" in detail:
        return "nvchecker request timeout"
    match = _HTTP_STATUS_RE.search(detail)
    if match is not None:
        return f"nvchecker HTTP {match.group(1)}"
    if "no version returned" in detail or event == "version string not found.":
        return "nvchecker no matching version"
    return "nvchecker reported no usable result"


def _extract_event_revision(
    track: VersionTrack,
    item: Mapping[str, Any],
    raw_version: str,
) -> tuple[str | None, str | None]:
    raw_rich = item.get("rich_result")
    rich = cast(dict[str, Any], raw_rich) if isinstance(raw_rich, dict) else {}
    raw_rev = rich.get("revision") or item.get("revision")
    if not is_commit_hash(raw_rev):
        return None, None
    assert isinstance(raw_rev, str)
    committed_at: object = rich.get("revision_creation_time")
    # nvchecker's Gitea commit provider emits the committer timestamp as version.
    if (
        committed_at is None
        and track.source == "gitea"
        and tracks_commits(track.source, track.options)
    ):
        committed_at = raw_version
    return raw_rev, normalize_revision_time(committed_at)


def _consume_nvchecker_line(
    line: str | bytes,
    tracks: Mapping[str, VersionTrack],
    evidences: dict[str, TrackProbeEvidence],
    errors: dict[str, str],
) -> None:
    if not line.strip():
        return
    try:
        parsed = json.loads(line)
    except ValueError, RecursionError:
        return
    if not isinstance(parsed, dict):
        return
    item = cast(dict[str, Any], parsed)
    name = item.get("name")
    if not isinstance(name, str) or name not in tracks:
        return
    track = tracks[name]
    event = item.get("event")
    if item.get("level") == "error" or event == "no-result":
        classified = classify_nvchecker_error(item)
        if classified != "nvchecker reported no usable result" or name not in errors:
            errors[name] = classified
        return
    if event not in ("updated", "up-to-date"):
        return
    raw_ver = item.get("version")
    if not is_valid_version_token(raw_ver):
        errors[name] = "invalid nvchecker version"
        return
    assert isinstance(raw_ver, str)
    rev, rev_time = _extract_event_revision(track, item, raw_ver)
    evidences[name] = TrackProbeEvidence(
        track_id=name,
        source=track.source,
        track_fingerprint=track.fingerprint,
        version=raw_ver,
        revision=rev,
        revision_committed_at=rev_time,
    )


def parse_nvchecker_events(
    stdout: str | bytes,
    tracks: Mapping[str, VersionTrack],
    *,
    command_error: str | None = None,
) -> dict[str, TrackProbeOutcome]:
    """Parse nvchecker JSON log lines into TrackProbeOutcomes without deciding package status."""
    evidences: dict[str, TrackProbeEvidence] = {}
    errors: dict[str, str] = {}
    for line in BytesIO(stdout) if isinstance(stdout, bytes) else StringIO(stdout):
        _consume_nvchecker_line(line, tracks, evidences, errors)

    outcomes: dict[str, TrackProbeOutcome] = {}
    for name in tracks:
        if name in evidences and name not in errors:
            # Keep already-emitted valid track events even if a sibling timed out later.
            outcomes[name] = TrackProbeOutcome(evidence=evidences[name])
        else:
            reason = errors.get(name) or command_error or "nvchecker did not report this track"
            outcomes[name] = TrackProbeOutcome(error=reason)
    return outcomes


def _build_subprocess_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": str(_SRC_ROOT),
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_ALLOW_PROTOCOL": "https",
        "HOME": "/nonexistent",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    env.update({key: os.environ[key] for key in _PASSTHROUGH_ENV_KEYS if key in os.environ})
    return env


def _read_bounded_process(
    command: list[str],
    *,
    cwd: Path,
    timeout_sec: float,
    max_stdout_bytes: int,
) -> tuple[bytes, str | None]:
    deadline = time.monotonic() + timeout_sec
    try:
        proc = subprocess.Popen(
            command,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_build_subprocess_env(),
            start_new_session=True,
        )
    except OSError as err:
        raise VersionCollectError("nvchecker executable unavailable") from err

    captured = bytearray()
    reason = "nvchecker timeout"
    with proc, selectors.DefaultSelector() as sel:
        assert proc.stdout is not None
        sel.register(proc.stdout, selectors.EVENT_READ)
        try:
            while (remaining := deadline - time.monotonic()) > 0 and sel.select(remaining):
                room = max_stdout_bytes - len(captured)
                chunk = os.read(proc.stdout.fileno(), min(65536, room + 1))
                if not chunk:
                    code = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
                    error = None if code in (0, 3) else f"nvchecker exited {code}"
                    return bytes(captured), error
                captured.extend(chunk[:room])
                if len(chunk) > room:
                    reason = "nvchecker output exceeded byte budget"
                    break
        except subprocess.TimeoutExpired:
            pass
        finally:
            # A helper may still hold stdout after its group leader exits.
            if proc.returncode is None:
                with suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
    # A budget cut can fall between any two bytes. Only complete events survived.
    return bytes(captured[: captured.rfind(b"\n") + 1]), reason


class NvcheckerRunner:
    """Short-lived isolated subprocess runner executing `nvchecker --logger=json`."""

    def __init__(
        self,
        *,
        nvchecker_bin: str = "nvchecker",
        timeout_sec: float = DEFAULT_NVCHECKER_TIMEOUT_SEC,
        max_stdout_bytes: int = MAX_NVCHECKER_STDOUT_BYTES,
    ) -> None:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive")
        if max_stdout_bytes <= 0:
            raise ValueError("max_stdout_bytes must be positive")
        self._nvchecker_bin = nvchecker_bin
        self._timeout_sec = timeout_sec
        self._max_stdout_bytes = max_stdout_bytes

    def probe_tracks(
        self,
        tracks: Mapping[str, VersionTrack],
        *,
        track_options: Mapping[str, ScalarValue],
        github_token: SecretToken | None = None,
    ) -> dict[str, TrackProbeOutcome]:
        """Run one isolated nvchecker batch for due tracks and classify JSON outcomes."""
        if not tracks:
            return {}
        permitted: dict[str, VersionTrack] = {}
        outcomes: dict[str, TrackProbeOutcome] = {}
        for tid, track in tracks.items():
            if is_permitted_track(track):
                permitted[tid] = track
            else:
                outcomes[tid] = TrackProbeOutcome(error="unsupported nvchecker track source")
        if not permitted:
            return outcomes

        with tempfile.TemporaryDirectory(prefix="lookout-nv-") as tmp_dir:
            root = Path(tmp_dir)
            keyfile: Path | None = None
            if github_token is not None and _needs_github_com_token(permitted):
                keyfile = root / "keys.toml"
                fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(render_github_keyfile_toml(github_token))
            cfg_path = root / "nvchecker.toml"
            cfg_path.write_text(
                render_nvchecker_toml(permitted, track_options, keyfile_path=keyfile),
                encoding="utf-8",
            )
            cmd = [
                self._nvchecker_bin,
                "--logger=json",
                "--json-log-fd=1",
                "-c",
                str(cfg_path),
            ]
            stdout, cmd_err = _read_bounded_process(
                cmd,
                cwd=root,
                timeout_sec=self._timeout_sec,
                max_stdout_bytes=self._max_stdout_bytes,
            )

        outcomes.update(parse_nvchecker_events(stdout, permitted, command_error=cmd_err))
        return outcomes
