# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Host overlay merging, runtime settings, and opaque credential redaction."""

import hmac
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lookout.config._common import (
    ConfigError,
    optional_field,
    reject_unknown_keys,
    require_list,
    require_table,
    require_trimmed_str,
    validate_catalog_key,
    validate_identifier,
)
from lookout.config.catalog import (
    ResolvedCatalog,
    assemble_resolved_catalog,
    load_catalog_dir,
    read_toml,
    validate_track_references,
)
from lookout.config.packages import PackagePolicy, parse_package_policy
from lookout.config.streams import StreamConfig, parse_stream

_OVERLAY_KEYS = frozenset({"runtime", "streams", "packages"})
_FORBIDDEN_INLINE_SECRET_KEYS = frozenset({"github_token", "nvd_api_key"})
_RUNTIME_KEYS = frozenset(
    {
        "db_path",
        "data_dir",
        "listen_host",
        "listen_port",
        "hot_catalog_dir",
        "enabled_streams",
        "github_token_file",
        "nvd_api_key_file",
    }
)


class SecretToken:
    """Opaque credential wrapper that hides plaintext across str, repr, and reflection."""

    # Keep as a non-dataclass slotted type so dataclass field reflection never dumps _value.
    __slots__ = ("_value",)
    _value: str

    def __init__(self, value: str) -> None:
        if not (stripped := value.strip()):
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
    github_token: SecretToken | None = None
    nvd_api_key: SecretToken | None = None


_DEFAULT_RUNTIME = RuntimeSettings()


def _decode_secret_bytes(raw_bytes: bytes, secret_path: Path, context: str) -> SecretToken:
    # Raise outside the except block so UnicodeDecodeError.object (holding raw secret bytes)
    # is never attached to __cause__ or __context__.
    decode_failed = False
    text = ""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        decode_failed = True
    if decode_failed:
        raise ConfigError(f"{context}: secret file {secret_path} is not valid UTF-8")
    if not text.strip():
        raise ConfigError(f"{context}: secret file {secret_path} is empty")
    return SecretToken(text)


def _parse_path(value: object, context: str) -> Path:
    raw = require_trimmed_str(value, context)
    if "\x00" in raw:
        raise ConfigError(f"{context}: path must not contain null characters")
    return Path(raw)


def _load_secret_file(raw_value: object, context: str) -> SecretToken:
    secret_path = _parse_path(raw_value, context)
    try:
        st = secret_path.stat()
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"{context}: secret file {secret_path} must be a regular file")
        if os.name == "posix" and (mode := stat.S_IMODE(st.st_mode)) & 0o077:
            raise ConfigError(
                f"{context}: secret file {secret_path} has insecure permissions "
                f"{mode:#05o} (expected 0o600 or 0o400)"
            )
        raw_bytes = secret_path.read_bytes()
    except OSError as err:
        raise ConfigError(f"{context}: cannot read secret file {secret_path}: {err}") from err
    return _decode_secret_bytes(raw_bytes, secret_path, context)


def _parse_port(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 65535):
        raise ConfigError(f"{context}: expected an integer port in 1..65535, got {value!r}")
    return value


def _parse_enabled_streams(value: object, context: str) -> tuple[str, ...]:
    items = require_list(value, context)
    if not items:
        raise ConfigError(f"{context}: must enable at least one stream")
    return tuple(
        dict.fromkeys(
            validate_identifier(item, f"{context}[{idx}]") for idx, item in enumerate(items)
        )
    )


def _parse_runtime_settings(raw_value: object, context: str) -> RuntimeSettings:
    raw = require_table(raw_value, context)
    inline_secrets = sorted(raw.keys() & _FORBIDDEN_INLINE_SECRET_KEYS)
    if inline_secrets:
        bad_key = inline_secrets[0]
        raise ConfigError(
            f"{context}.{bad_key}: inline secrets are forbidden; use '{bad_key}_file' "
            "pointing to a 0600 file"
        )
    reject_unknown_keys(raw, _RUNTIME_KEYS, context)

    return RuntimeSettings(
        db_path=optional_field(raw, "db_path", context, _parse_path, _DEFAULT_RUNTIME.db_path),
        data_dir=optional_field(raw, "data_dir", context, _parse_path, _DEFAULT_RUNTIME.data_dir),
        listen_host=optional_field(
            raw, "listen_host", context, require_trimmed_str, _DEFAULT_RUNTIME.listen_host
        ),
        listen_port=optional_field(
            raw, "listen_port", context, _parse_port, _DEFAULT_RUNTIME.listen_port
        ),
        hot_catalog_dir=optional_field(
            raw, "hot_catalog_dir", context, _parse_path, _DEFAULT_RUNTIME.hot_catalog_dir
        ),
        enabled_streams=optional_field(
            raw,
            "enabled_streams",
            context,
            _parse_enabled_streams,
            _DEFAULT_RUNTIME.enabled_streams,
        ),
        github_token=optional_field(
            raw, "github_token_file", context, _load_secret_file, _DEFAULT_RUNTIME.github_token
        ),
        nvd_api_key=optional_field(
            raw, "nvd_api_key_file", context, _load_secret_file, _DEFAULT_RUNTIME.nvd_api_key
        ),
    )


def _stream_to_raw(stream: StreamConfig) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "display_name": stream.display_name,
        "version_policy": stream.version_policy,
        "git_repo_url": stream.git_repo_url,
        "git_branch": stream.git_branch,
        "obs_api_url": stream.obs_api_url,
        "obs_project": stream.obs_project,
        "spec_macro_packages": list(stream.spec_macro_packages),
        "targets": {
            tid: {
                "label": target.label,
                "repository": target.repository,
                "architecture": target.architecture,
            }
            for tid, target in stream.targets.items()
        },
    }
    if stream.obs_web_url is not None:
        raw["obs_web_url"] = stream.obs_web_url
    return raw


def _merge_nested_tables(
    base_map: dict[str, dict[str, Any]],
    raw_patch: object,
    context: str,
) -> dict[str, Any]:
    patch_map = require_table(raw_patch, context)
    combined: dict[str, Any] = dict(base_map)
    for key, val in patch_map.items():
        if key in combined and isinstance(val, Mapping):
            combined[key] = {**combined[key], **val}
        else:
            combined[key] = val
    return combined


def _merge_streams(
    base_streams: Mapping[str, StreamConfig],
    raw_value: object,
    context: str,
) -> dict[str, StreamConfig]:
    raw_streams = require_table(raw_value, context)
    merged = dict(base_streams)
    for stream_id, stream_val in raw_streams.items():
        item_ctx = f"{context}.{stream_id}"
        patch = require_table(stream_val, item_ctx)
        validate_identifier(stream_id, item_ctx)
        if stream_id in merged:
            combined = _stream_to_raw(merged[stream_id])
            for key, val in patch.items():
                if key == "targets":
                    combined["targets"] = _merge_nested_tables(
                        combined["targets"], val, f"{item_ctx}.targets"
                    )
                else:
                    combined[key] = val
        else:
            combined = dict(patch)
        merged[stream_id] = parse_stream(stream_id, combined, item_ctx)
    return merged


def _policy_to_raw(policy: PackagePolicy) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "comparable": policy.comparable,
        "disabled": policy.disabled,
        "watch": list(policy.watch),
        "monitors": {name: dict(params) for name, params in policy.monitors.items()},
    }
    if policy.compare is not None:
        raw["compare"] = policy.compare
    if policy.track_label is not None:
        raw["track_label"] = policy.track_label
    if policy.notes is not None:
        raw["notes"] = policy.notes
    return raw


def _merge_packages(
    base_packages: Mapping[str, PackagePolicy],
    raw_value: object,
    context: str,
) -> dict[str, PackagePolicy]:
    raw_packages = require_table(raw_value, context)
    merged = dict(base_packages)
    for pkg_name, policy_val in raw_packages.items():
        item_ctx = f"{context}.{pkg_name}"
        patch = require_table(policy_val, item_ctx)
        validate_catalog_key(pkg_name, item_ctx)
        if pkg_name in merged:
            combined = _policy_to_raw(merged[pkg_name])
            for key, val in patch.items():
                if key == "monitors":
                    combined["monitors"] = _merge_nested_tables(
                        combined["monitors"], val, f"{item_ctx}.monitors"
                    )
                else:
                    combined[key] = val
        else:
            combined = dict(patch)
        merged[pkg_name] = parse_package_policy(pkg_name, combined, item_ctx)
    return merged


def _filter_enabled_streams(
    streams: dict[str, StreamConfig],
    enabled: tuple[str, ...] | None,
    context: str,
) -> dict[str, StreamConfig]:
    if enabled is None:
        return streams
    filtered: dict[str, StreamConfig] = {}
    for stream_id in enabled:
        if stream_id not in streams:
            raise ConfigError(f"{context}: unknown enabled stream '{stream_id}'")
        filtered[stream_id] = streams[stream_id]
    return filtered


def parse_overlay_runtime(overlay_raw: Mapping[str, Any], source_ctx: str) -> RuntimeSettings:
    """Validate top-level overlay keys and parse [runtime] before loading base catalogs."""
    reject_unknown_keys(overlay_raw, _OVERLAY_KEYS, source_ctx)
    return optional_field(
        overlay_raw, "runtime", source_ctx, _parse_runtime_settings, _DEFAULT_RUNTIME
    )


def apply_overlay_to_base(
    base: ResolvedCatalog,
    overlay_raw: Mapping[str, Any],
    settings: RuntimeSettings,
    source_ctx: str,
) -> ResolvedCatalog:
    """Apply stream and package patches after runtime validation."""
    streams = (
        _merge_streams(base.streams, overlay_raw["streams"], f"{source_ctx}: streams")
        if "streams" in overlay_raw
        else dict(base.streams)
    )
    streams = _filter_enabled_streams(
        streams, settings.enabled_streams, f"{source_ctx}: runtime.enabled_streams"
    )
    packages = (
        _merge_packages(base.packages, overlay_raw["packages"], f"{source_ctx}: packages")
        if "packages" in overlay_raw
        else dict(base.packages)
    )
    tracks = dict(base.tracks)

    validate_track_references(packages, tracks, f"{source_ctx}: packages")
    return assemble_resolved_catalog(streams, packages, tracks)


def merge_catalog_with_overlay(
    base: ResolvedCatalog,
    overlay_raw: Mapping[str, Any],
    *,
    source: Path | str = "<overlay>",
) -> tuple[ResolvedCatalog, RuntimeSettings]:
    """Layer partial host overrides over an immutable base catalog without mutating base."""
    source_ctx = str(source)
    settings = parse_overlay_runtime(overlay_raw, source_ctx)
    return apply_overlay_to_base(base, overlay_raw, settings, source_ctx), settings


def load_catalog_with_overlay(
    catalog_dir: Path,
    overlay_path: Path,
) -> tuple[ResolvedCatalog, RuntimeSettings]:
    """Validate a regular-file TOML host overlay first, then load the base catalog once."""
    source_ctx = str(overlay_path)
    overlay_raw = read_toml(overlay_path)
    settings = parse_overlay_runtime(overlay_raw, source_ctx)
    base = load_catalog_dir(catalog_dir)
    return apply_overlay_to_base(base, overlay_raw, settings, source_ctx), settings
