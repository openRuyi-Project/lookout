# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Shared configuration error type, digest helper, and scalar validation guards."""

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from typing import Any, TypeIs

type ScalarValue = str | int | bool

# Lookout IDs: 1-64 lowercase ASCII letters, digits, dots, underscores, or hyphens;
# the first character must be a letter or digit.
_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


_FINGERPRINT_HEX_LEN = 32


class ConfigError(ValueError):
    """Raised when a catalog file has invalid syntax, unknown keys, or broken references."""


def canonical_digest(payload: Any) -> str:
    """Return a deterministic 64-character SHA-256 hex digest for JSON-compatible data."""
    encoded = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def entity_fingerprint(payload: Any) -> str:
    """Return the canonical 32-character short fingerprint for a single catalog entity."""
    return canonical_digest(payload)[:_FINGERPRINT_HEX_LEN]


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


def require_list(value: object, context: str) -> list[Any]:
    """Assert that value is a TOML array and narrow its static type."""
    if not _is_list(value):
        raise ConfigError(f"{context}: expected a list")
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


def require_scalar(value: object, context: str) -> ScalarValue:
    """Require a TOML string, integer, or boolean scalar."""
    # Reject TOML floats and datetimes so canonical JSON digests stay exact.
    if not isinstance(value, (str, int, bool)):
        raise ConfigError(f"{context}: expected a string, integer, or boolean scalar")
    return value


def parse_tuple[T](
    value: object,
    context: str,
    item_validator: Callable[[object, str], T],
) -> tuple[T, ...]:
    """Validate a TOML array element-by-element and return an immutable tuple."""
    items = require_list(value, context)
    return tuple(item_validator(item, f"{context}[{idx}]") for idx, item in enumerate(items))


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
