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
from typing import Any, Literal

from lookout.config._common import (
    ConfigError,
    ConfigValue,
    entity_fingerprint,
    freeze_config_table,
    is_table,
    optional_field,
    parse_tuple,
    reject_unknown_keys,
    require_table,
    require_trimmed_str,
    validate_identifier,
    validate_package_name,
    validate_track_id,
)

_POLICY_KEYS = frozenset(
    {
        "compare",
        "watch",
        "track_label",
        "monitors",
        "notes",
    }
)


@dataclass(frozen=True, slots=True)
class PackagePolicy:
    """Effective version observation targets and monitor bindings for one source package."""

    package_name: str
    comparison_track: str | None
    watch: tuple[str, ...]
    track_label: str | None
    monitors: Mapping[str, Mapping[str, ConfigValue]]
    disabled_monitors: frozenset[str]
    notes: str | None
    fingerprint: str


def _require_str(value: object, context: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{context}: expected a string")
    return value


def _parse_compare_target(value: object, context: str) -> str | Literal[False]:
    if value is False:
        return False
    if isinstance(value, bool):
        raise ConfigError(f"{context}: expected a track ID string or false")
    return validate_track_id(value, context)


def _parse_monitors(
    raw_monitors: Mapping[str, Any],
    context: str,
) -> tuple[Mapping[str, Mapping[str, ConfigValue]], frozenset[str]]:
    # Split '<monitor> = false' from non-empty tables at the config boundary so
    # downstream consumers never have to branch on bool | empty dict | Mapping.
    active: dict[str, Mapping[str, ConfigValue]] = {}
    disabled: set[str] = set()
    for monitor_name, raw_cfg in raw_monitors.items():
        monitor_ctx = f"{context}.{monitor_name}"
        validate_identifier(monitor_name, monitor_ctx)
        if raw_cfg is False:
            disabled.add(monitor_name)
        elif is_table(raw_cfg) and raw_cfg:
            active[monitor_name] = freeze_config_table(raw_cfg, monitor_ctx)
        else:
            raise ConfigError(f"{monitor_ctx}: expected a non-empty TOML table or false")
    return MappingProxyType(active), frozenset(disabled)


def _parse_watch(value: object, context: str) -> tuple[str, ...]:
    return parse_tuple(value, context, validate_track_id)


def _parse_package_policy(
    package_name: str,
    raw: Mapping[str, Any],
    context: str,
) -> PackagePolicy:
    reject_unknown_keys(raw, _POLICY_KEYS, context)

    compare = optional_field(raw, "compare", context, _parse_compare_target, package_name)
    comparison_track = None if compare is False else compare
    watch = optional_field(raw, "watch", context, _parse_watch, ())
    track_label = optional_field(raw, "track_label", context, require_trimmed_str, None)
    monitors: Mapping[str, Mapping[str, ConfigValue]] = MappingProxyType({})
    disabled_monitors: frozenset[str] = frozenset()
    if "monitors" in raw:
        monitors_ctx = f"{context}.monitors"
        monitors, disabled_monitors = _parse_monitors(
            require_table(raw["monitors"], monitors_ctx), monitors_ctx
        )
    notes = optional_field(raw, "notes", context, _require_str, None)

    # Human notes are excluded from the fingerprint so commentary edits do not reschedule checks.
    fingerprint = entity_fingerprint(
        {
            "comparison_track": comparison_track,
            "disabled_monitors": sorted(disabled_monitors),
            "monitors": monitors,
            "track_label": track_label,
            "watch": watch,
        }
    )

    return PackagePolicy(
        package_name=package_name,
        comparison_track=comparison_track,
        watch=watch,
        track_label=track_label,
        monitors=monitors,
        disabled_monitors=disabled_monitors,
        notes=notes,
        fingerprint=fingerprint,
    )


def parse_packages(
    raw_packages: Mapping[str, Any],
    source_path: Path | str,
) -> Mapping[str, PackagePolicy]:
    """Parse all package policies from a decoded packages.toml mapping."""
    packages: dict[str, PackagePolicy] = {}
    for pkg_name, policy_val in raw_packages.items():
        context = f"{source_path}: packages.{pkg_name}"
        raw = require_table(policy_val, context)
        validate_package_name(pkg_name, context)
        packages[pkg_name] = _parse_package_policy(pkg_name, raw, context)
    return MappingProxyType(packages)
