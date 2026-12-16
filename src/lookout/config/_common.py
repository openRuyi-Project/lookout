# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Shared configuration error type, digest helper, and TOML validation guards."""

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any, TypeIs, cast
from urllib.parse import SplitResult, urlsplit

type ScalarValue = str | int | bool
type ConfigValue = ScalarValue | tuple[ConfigValue, ...] | Mapping[str, ConfigValue]

# Lookout IDs: 1-64 lowercase ASCII letters, digits, dots, underscores, or hyphens;
# the first character must be a letter or digit.
_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class ConfigError(ValueError):
    """Raised when a catalog file has invalid syntax, unknown keys, or broken references."""


def _digest_default(value: object) -> object:
    if isinstance(value, Mapping):
        return dict(cast(Mapping[str, Any], value))
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical_json(payload: Any) -> str:
    """Encode catalog data in one stable order, including read-only mappings."""
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        default=_digest_default,
    )


def canonical_digest(payload: Any) -> str:
    """Return a deterministic 64-character SHA-256 hex digest for JSON-compatible data."""
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def entity_fingerprint(payload: Any) -> str:
    """Return the canonical 32-character short fingerprint for a single catalog entity."""
    return canonical_digest(payload)[:32]


def is_table(value: object) -> TypeIs[Mapping[str, Any]]:
    """Return whether value is a mapping representing a decoded TOML table."""
    return isinstance(value, Mapping)


def _is_list(value: object) -> TypeIs[list[Any]]:
    return isinstance(value, list)


def require_table(value: object, context: str) -> Mapping[str, Any]:
    """Assert that value is a TOML table and narrow its static type."""
    if not is_table(value):
        raise ConfigError(f"{context}: expected a TOML table")
    return value


def reject_unknown_keys(
    raw: Mapping[str, Any],
    allowed: frozenset[str],
    context: str,
) -> None:
    """Raise ConfigError listing any keys outside the allowed field set."""
    if not raw.keys() <= allowed:
        joined = ", ".join(sorted(raw.keys() - allowed))
        raise ConfigError(f"{context}: unknown configuration keys: {joined}")


def validate_identifier(value: object, context: str) -> str:
    """Validate a lowercase Lookout identifier slug."""
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        raise ConfigError(
            f"{context}: invalid identifier {value!r} (expected {_IDENTIFIER_RE.pattern})"
        )
    return value


def _is_clean_token(token: str) -> bool:
    return bool(token) and token.strip() == token and token.isprintable() and "@" not in token


def validate_package_name(value: object, context: str) -> str:
    """Validate an RPM source package name (printable, trimmed, and free of '@')."""
    if not isinstance(value, str) or not _is_clean_token(value):
        raise ConfigError(f"{context}: invalid package name {value!r}")
    return value


def validate_track_id(value: object, context: str) -> str:
    """Validate a default package track ID or '<package>@<channel>' auxiliary track ID."""
    if not isinstance(value, str):
        raise ConfigError(f"{context}: invalid track ID {value!r}")
    base, sep, channel = value.partition("@")
    if not _is_clean_token(base) or (sep and not _is_clean_token(channel)):
        raise ConfigError(f"{context}: invalid track ID {value!r}")
    return value


def require_trimmed_str(value: object, context: str) -> str:
    """Require a non-empty string with no leading or trailing whitespace."""
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ConfigError(f"{context}: expected a non-empty string without outer whitespace")
    return value


def split_url_safely(raw: str, context: str) -> SplitResult:
    """Parse a URL string, force port validation, and reject embedded credentials."""
    # Read .port eagerly because urlsplit validates port digits lazily, and drop the
    # underlying ValueError chain so malformed URLs carrying credentials never leak text.
    try:
        parsed = urlsplit(raw)
        _ = parsed.port
    except ValueError:
        parsed = None
    if parsed is None:
        raise ConfigError(f"{context}: invalid URL")
    if parsed.username is not None:
        raise ConfigError(f"{context}: URL must not embed credentials")
    return parsed


def parse_http_base_url(value: object, context: str) -> str:
    """Validate an HTTP(S) base URL free of credentials, query parameters, and fragments."""
    raw = require_trimmed_str(value, context)
    parsed = split_url_safely(raw, context)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or any(c in raw for c in "?#\\")
        or not raw.isprintable()
        or any(c.isspace() for c in raw)
    ):
        raise ConfigError(
            f"{context}: expected an HTTP(S) base URL without credentials, query, or fragment"
        )
    return raw


def require_scalar(value: object, context: str) -> ScalarValue:
    """Require a TOML string, integer, or boolean scalar."""
    # Reject TOML floats and datetimes so canonical JSON digests stay exact.
    if not isinstance(value, (str, int, bool)):
        raise ConfigError(f"{context}: expected a string, integer, or boolean scalar")
    return value


def freeze_config_table(raw: Mapping[str, Any], context: str) -> Mapping[str, ConfigValue]:
    """Validate a JSON-compatible TOML table recursively and freeze nested containers."""
    frozen: dict[str, ConfigValue] = {}
    for key, item in raw.items():
        item_ctx = f"{context}.{key}"
        validate_identifier(key, item_ctx)
        frozen[key] = _freeze_config_value(item, item_ctx)
    return MappingProxyType(frozen)


def _freeze_config_value(value: object, context: str) -> ConfigValue:
    if isinstance(value, (str, int, bool)):
        return value
    if _is_list(value):
        return tuple(
            _freeze_config_value(item, f"{context}[{idx}]") for idx, item in enumerate(value)
        )
    if is_table(value):
        return freeze_config_table(value, context)
    raise ConfigError(f"{context}: expected a string, integer, boolean, list, or table")


def parse_tuple[T](
    value: object,
    context: str,
    item_validator: Callable[[object, str], T],
) -> tuple[T, ...]:
    """Validate a TOML array element-by-element and return an immutable tuple."""
    if not _is_list(value):
        raise ConfigError(f"{context}: expected a TOML array")
    return tuple(item_validator(item, f"{context}[{idx}]") for idx, item in enumerate(value))


def required_field[T](
    raw: Mapping[str, Any],
    key: str,
    context: str,
    validator: Callable[[object, str], T],
) -> T:
    """Validate and return a required field from a TOML table."""
    if key not in raw:
        raise ConfigError(f"{context}.{key}: missing required key")
    return validator(raw[key], f"{context}.{key}")


def optional_field[T, D](
    raw: Mapping[str, Any],
    key: str,
    context: str,
    validator: Callable[[object, str], T],
    default: D,
) -> T | D:
    """Validate an optional field when present, or return default when omitted."""
    if key not in raw:
        return default
    return validator(raw[key], f"{context}.{key}")
