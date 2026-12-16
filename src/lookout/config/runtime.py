# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Host runtime settings, owner-only secret file loading, and credential redaction."""

import hmac
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from lookout.config._common import (
    ConfigError,
    optional_field,
    parse_http_base_url,
    parse_tuple,
    reject_unknown_keys,
    require_table,
    require_trimmed_str,
    validate_identifier,
)

DEFAULT_RULE_REPO_URL = "https://github.com/openRuyi-Project/lookout"
_FORBIDDEN_INLINE_SECRET_KEYS = frozenset({"github_token", "nvd_api_key"})
_ALLOWED_SECRET_MODES = frozenset({stat.S_IRUSR, stat.S_IRUSR | stat.S_IWUSR})
_EXPECTED_SECRET_MODES = " or ".join(f"{mode:#05o}" for mode in sorted(_ALLOWED_SECRET_MODES))
_RUNTIME_KEYS = frozenset(
    {
        "db_path",
        "data_dir",
        "listen_host",
        "listen_port",
        "hot_catalog_dir",
        "enabled_streams",
        "rule_repo_url",
        "github_token_file",
        "nvd_api_key_file",
    }
)


class SecretToken:
    """Default-redacted credential token that exposes plaintext only via reveal()."""

    # Keep as a non-dataclass slotted type so dataclass field reflection never dumps _value.
    __slots__ = ("_value",)
    _value: str

    def __init__(self, value: str) -> None:
        stripped = value.strip()
        if not stripped:
            raise ConfigError("secret token must be a non-empty string")
        object.__setattr__(self, "_value", stripped)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("SecretToken is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("SecretToken is immutable")

    def reveal(self) -> str:
        """Return the underlying secret string for outbound Authorization headers."""
        return self._value

    def __repr__(self) -> str:
        return "SecretToken('***REDACTED***')"

    def __str__(self) -> str:
        return "***REDACTED***"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, SecretToken):
            return hmac.compare_digest(
                self._value.encode("utf-8"),
                other._value.encode("utf-8"),
            )
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self._value)


@dataclass(frozen=True, slots=True)
class RuntimeSettings:
    """Host-specific storage paths, network bind options, and redacted API credentials."""

    db_path: Path = Path("data/lookout.sqlite3")
    data_dir: Path = Path("data")
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    hot_catalog_dir: Path | None = None
    enabled_streams: tuple[str, ...] | None = None
    rule_repo_url: str | None = DEFAULT_RULE_REPO_URL
    github_token: SecretToken | None = None
    nvd_api_key: SecretToken | None = None


DEFAULT_RUNTIME = RuntimeSettings()


def _decode_secret_bytes(raw_bytes: bytes, file_ctx: str) -> SecretToken:
    # Raise outside the except block so UnicodeDecodeError.object (holding raw secret bytes)
    # is never attached to __cause__ or __context__.
    try:
        text: str | None = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise ConfigError(f"{file_ctx} is not valid UTF-8")
    if not text.strip():
        raise ConfigError(f"{file_ctx} is empty")
    return SecretToken(text)


def _parse_path(value: object, context: str) -> Path:
    raw = require_trimmed_str(value, context)
    if "\x00" in raw:
        raise ConfigError(f"{context}: path must not contain null characters")
    return Path(raw)


def _load_secret_file(raw_value: object, context: str) -> SecretToken:
    secret_path = _parse_path(raw_value, context)
    file_ctx = f"{context}: secret file {secret_path}"
    try:
        st = secret_path.stat()
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"{file_ctx} must be a regular file")
        mode = stat.S_IMODE(st.st_mode)
        if os.name == "posix" and mode not in _ALLOWED_SECRET_MODES:
            raise ConfigError(
                f"{file_ctx} has insecure permissions {mode:#05o} "
                f"(expected owner-only read or read/write: {_EXPECTED_SECRET_MODES})"
            )
        raw_bytes = secret_path.read_bytes()
    except OSError as err:
        raise ConfigError(f"{context}: cannot read secret file {secret_path}: {err}") from err
    return _decode_secret_bytes(raw_bytes, file_ctx)


def parse_listen_host(value: object, context: str) -> str:
    host = require_trimmed_str(value, context)
    if not host.isprintable() or any(ch.isspace() for ch in host):
        raise ConfigError(f"{context}: expected a printable host without whitespace")
    return host


def parse_listen_port(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 65535):
        raise ConfigError(f"{context}: expected an integer port in 1..65535, got {value!r}")
    return value


def _parse_enabled_streams(value: object, context: str) -> tuple[str, ...]:
    streams = tuple(dict.fromkeys(parse_tuple(value, context, validate_identifier)))
    if not streams:
        raise ConfigError(f"{context}: must enable at least one stream")
    return streams


def parse_rule_repo_url(value: object, context: str) -> str | None:
    if value is False:
        return None
    if isinstance(value, bool):
        raise ConfigError(f"{context}: expected an HTTP(S) repository URL string or false")
    repo = parse_http_base_url(value, context).rstrip("/").removesuffix(".git")
    parts = urlsplit(repo).path.removeprefix("/").split("/")
    if len(parts) < 2 or any(p in {"", ".", ".."} for p in parts):
        raise ConfigError(f"{context}: expected repository path including owner and name")
    return repo


def parse_runtime_section(overlay_raw: Mapping[str, Any], source_ctx: str) -> RuntimeSettings:
    """Parse the optional [runtime] table from a decoded host overlay mapping."""
    if "runtime" not in overlay_raw:
        return DEFAULT_RUNTIME
    context = f"{source_ctx}.runtime"
    raw = require_table(overlay_raw["runtime"], context)

    inline_secrets = sorted(raw.keys() & _FORBIDDEN_INLINE_SECRET_KEYS)
    if inline_secrets:
        bad_key = inline_secrets[0]
        raise ConfigError(
            f"{context}.{bad_key}: inline secrets are forbidden; use '{bad_key}_file' "
            f"pointing to an owner-only file ({_EXPECTED_SECRET_MODES})"
        )
    reject_unknown_keys(raw, _RUNTIME_KEYS, context)

    return RuntimeSettings(
        db_path=optional_field(raw, "db_path", context, _parse_path, DEFAULT_RUNTIME.db_path),
        data_dir=optional_field(raw, "data_dir", context, _parse_path, DEFAULT_RUNTIME.data_dir),
        listen_host=optional_field(
            raw, "listen_host", context, parse_listen_host, DEFAULT_RUNTIME.listen_host
        ),
        listen_port=optional_field(
            raw, "listen_port", context, parse_listen_port, DEFAULT_RUNTIME.listen_port
        ),
        hot_catalog_dir=optional_field(
            raw, "hot_catalog_dir", context, _parse_path, DEFAULT_RUNTIME.hot_catalog_dir
        ),
        enabled_streams=optional_field(
            raw,
            "enabled_streams",
            context,
            _parse_enabled_streams,
            DEFAULT_RUNTIME.enabled_streams,
        ),
        rule_repo_url=optional_field(
            raw,
            "rule_repo_url",
            context,
            parse_rule_repo_url,
            DEFAULT_RUNTIME.rule_repo_url,
        ),
        github_token=optional_field(
            raw, "github_token_file", context, _load_secret_file, DEFAULT_RUNTIME.github_token
        ),
        nvd_api_key=optional_field(
            raw, "nvd_api_key_file", context, _load_secret_file, DEFAULT_RUNTIME.nvd_api_key
        ),
    )
