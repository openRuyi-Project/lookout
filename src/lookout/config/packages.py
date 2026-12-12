# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Package comparison policy model, packages.toml parsing, and policy fingerprinting."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from lookout.config._common import (
    ConfigError,
    ScalarValue,
    canonical_digest,
    optional_field,
    reject_unknown_keys,
    require_scalar,
    require_str_tuple,
    require_table,
    require_trimmed_str,
    validate_catalog_key,
    validate_identifier,
)

_POLICY_KEYS = frozenset(
    {
        "comparable",
        "disabled",
        "compare",
        "watch",
        "track_label",
        "monitors",
        "notes",
    }
)


@dataclass(frozen=True, slots=True)
class PackagePolicy:
    """Human-curated comparison policy and monitor bindings for one source package."""

    package_name: str
    comparable: bool
    disabled: bool
    compare: str | None
    watch: tuple[str, ...]
    track_label: str | None
    monitors: Mapping[str, Mapping[str, ScalarValue]]
    notes: str | None
    fingerprint: str


def _require_bool(value: object, context: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{context}: expected a boolean")
    return value


def _require_str(value: object, context: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{context}: expected a string")
    return value


def _parse_monitors(
    raw_value: object,
    context: str,
) -> dict[str, dict[str, ScalarValue]]:
    raw_monitors = require_table(raw_value, context)
    parsed: dict[str, dict[str, ScalarValue]] = {}
    for monitor_name, raw_params in raw_monitors.items():
        monitor_ctx = f"{context}.{monitor_name}"
        validate_identifier(monitor_name, monitor_ctx)
        params_table = require_table(raw_params, monitor_ctx)
        params: dict[str, ScalarValue] = {}
        for param_key, param_val in params_table.items():
            param_ctx = f"{monitor_ctx}.{param_key}"
            validate_identifier(param_key, param_ctx)
            params[param_key] = require_scalar(param_val, param_ctx)
        parsed[monitor_name] = params
    return parsed


def parse_package_policy(
    package_name: str,
    raw: Mapping[str, Any],
    context: str,
) -> PackagePolicy:
    """Validate and construct one immutable PackagePolicy from a decoded TOML table."""
    reject_unknown_keys(raw, _POLICY_KEYS, context)

    comparable = optional_field(raw, "comparable", context, _require_bool, True)
    disabled = optional_field(raw, "disabled", context, _require_bool, False)
    compare = optional_field(raw, "compare", context, require_trimmed_str, None)
    watch = optional_field(raw, "watch", context, require_str_tuple, ())
    track_label = optional_field(raw, "track_label", context, require_trimmed_str, None)
    monitors = optional_field(raw, "monitors", context, _parse_monitors, None) or {}
    notes = optional_field(raw, "notes", context, _require_str, None)

    # Exclude human notes from the package fingerprint, then wrap both
    # monitor mapping layers in MappingProxyType after JSON digesting finishes.

    fingerprint = canonical_digest(
        {
            "comparable": comparable,
            "compare": compare,
            "disabled": disabled,
            "monitors": monitors,
            "track_label": track_label,
            "watch": watch,
        }
    )[:32]

    frozen_monitors = MappingProxyType(
        {name: MappingProxyType(params) for name, params in monitors.items()}
    )

    return PackagePolicy(
        package_name=package_name,
        comparable=comparable,
        disabled=disabled,
        compare=compare,
        watch=watch,
        track_label=track_label,
        monitors=frozen_monitors,
        notes=notes,
        fingerprint=fingerprint,
    )


def parse_packages(raw_packages: Mapping[str, Any], source_path: Path) -> dict[str, PackagePolicy]:
    """Parse all package policies from a decoded packages.toml mapping."""
    packages: dict[str, PackagePolicy] = {}
    for pkg_name, policy_val in raw_packages.items():
        context = f"{source_path}: packages.{pkg_name}"
        raw = require_table(policy_val, context)
        validate_catalog_key(pkg_name, context)
        packages[pkg_name] = parse_package_policy(pkg_name, raw, context)
    return packages
