# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Package comparison policy model, packages.toml parsing, and policy fingerprinting."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from lookout.config._common import (
    ConfigError,
    ConfigValue,
    entity_fingerprint,
    is_table,
    optional_field,
    parse_tuple,
    reject_unknown_keys,
    require_table,
    require_trimmed_str,
    required_field,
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
_PACKAGE_KEYS = _POLICY_KEYS | {"branches"}
# Switches name findings, not CLI batches. Version observation uses compare/watch.
_SWITCHABLE = frozenset({
    "requires", "upstream_requirements", "ecosystem_requires", "security", "eol",
    "yanked", "toolchain", "license", "github",
})


@dataclass(frozen=True, slots=True)
class PackagePolicy:
    """Effective version observation targets and monitor bindings for one (package, stream)."""

    package_name: str
    comparison_track: str | None
    watch: tuple[str, ...] = ()
    track_label: str | None = None
    monitors: Mapping[str, Mapping[str, ConfigValue]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    disabled_monitors: frozenset[str] = frozenset()
    notes: str | None = None
    fingerprint: str = field(init=False)

    def __post_init__(self) -> None:
        # Human notes are excluded so commentary edits never trigger rescheduling.
        fp = entity_fingerprint(
            {
                "comparison_track": self.comparison_track,
                "disabled_monitors": sorted(self.disabled_monitors),
                "monitors": self.monitors,
                "track_label": self.track_label,
                "watch": self.watch,
            }
        )
        object.__setattr__(self, "fingerprint", fp)


@dataclass(frozen=True, slots=True)
class PackageRules:
    """Shared package policy paired with optional 1-level per-branch exceptions."""

    shared: PackagePolicy
    branches: Mapping[str, PackagePolicy] = field(default_factory=lambda: MappingProxyType({}))
    fingerprint: str = field(init=False)

    def __post_init__(self) -> None:
        base_fp = self.shared.fingerprint
        branch_fps = {
            sid: bp.fingerprint for sid, bp in self.branches.items() if bp.fingerprint != base_fp
        }
        fp = (
            entity_fingerprint({"base": base_fp, "branches": branch_fps}) if branch_fps else base_fp
        )
        object.__setattr__(self, "fingerprint", fp)

    def resolve(self, stream_id: str | None = None) -> PackagePolicy:
        """Return the branch-specific policy if overridden, otherwise the shared policy."""
        if stream_id is None:
            return self.shared
        return self.branches.get(stream_id, self.shared)


def merge_policy_fields(
    base_raw: Mapping[str, Any],
    patch_raw: Mapping[str, Any],
) -> dict[str, Any]:
    """Merge raw policy fields while replacing touched monitor entries atomically."""
    combined = {**base_raw, **patch_raw}
    base_monitors = base_raw.get("monitors")
    patch_monitors = patch_raw.get("monitors")
    if is_table(base_monitors) and is_table(patch_monitors):
        combined["monitors"] = {**base_monitors, **patch_monitors}
    return combined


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


def _text_fields(
    raw: Mapping[str, Any], context: str, *fields: str
) -> Mapping[str, str]:
    reject_unknown_keys(raw, frozenset(fields), context)
    return MappingProxyType({
        key: required_field(raw, key, context, require_trimmed_str) for key in fields
    })


def _go_component(value: object, context: str) -> Mapping[str, str]:
    return _text_fields(require_table(value, context), context, "module", "from_module", "path")


def _requirements_rule(
    raw: Mapping[str, Any], context: str
) -> Mapping[str, ConfigValue]:
    if len(raw) == 1 and raw.get("current") is True:
        return MappingProxyType({"current": True})
    if set(raw) != {"go"}:
        raise ConfigError(f"{context}: expected current = true or go.include")
    go = require_table(raw["go"], f"{context}.go")
    if set(go) != {"include"}:
        raise ConfigError(f"{context}.go: expected include")
    items = parse_tuple(go["include"], f"{context}.go.include", _go_component)
    if not 1 <= len(items) <= 64:
        raise ConfigError(f"{context}.go.include: expected 1–64 components")
    return MappingProxyType({"go": MappingProxyType({"include": items})})


def _security_rule(raw: Mapping[str, Any], context: str) -> Mapping[str, str]:
    # An overlay replaces the entire identity. Never complete one with inherited fields.
    if "ecosystem" in raw:
        eco = raw["ecosystem"]
        if eco not in ("GIT", "Go", "PyPI", "crates.io", "npm"):
            raise ConfigError(f"{context}.ecosystem: unsupported ecosystem")
        if eco == "GIT" and "tag_prefix" in raw:
            return _text_fields(raw, context, "ecosystem", "name", "tag_prefix")
        return _text_fields(raw, context, "ecosystem", "name")
    if "part" in raw:
        if raw["part"] not in ("a", "h", "o"):
            raise ConfigError(f"{context}.part: expected a, h or o")
        return _text_fields(raw, context, "vendor", "product", "part")
    return _text_fields(raw, context, "vendor", "product")


def _monitor_options(
    name: str, raw: Mapping[str, Any], context: str
) -> Mapping[str, ConfigValue]:
    if name == "security":
        return _security_rule(raw, context)
    if name == "upstream_requirements":
        return _requirements_rule(raw, context)
    if name == "rpm_spec":
        if set(raw) != {"local_sources"}:
            raise ConfigError(f"{context}: expected local_sources")
        files = parse_tuple(raw["local_sources"], f"{context}.local_sources", require_trimmed_str)
        return MappingProxyType({"local_sources": files})
    if name == "eol":
        width = raw.get("cycle_parts")
        if (
            set(raw) != {"product", "cycle_parts"}
            or type(width) is not int or not 1 <= width <= 3
        ):
            raise ConfigError(f"{context}: expected product and cycle_parts (1–3)")
        product = require_trimmed_str(raw["product"], f"{context}.product")
        return MappingProxyType({"product": product, "cycle_parts": width})
    raise ConfigError(f"{context}: unsupported monitor options")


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
        if raw_cfg is False:
            if monitor_name not in _SWITCHABLE:
                raise ConfigError(f"{monitor_ctx}: unsupported monitor switch")
            disabled.add(monitor_name)
        elif is_table(raw_cfg) and raw_cfg:
            active[monitor_name] = _monitor_options(monitor_name, raw_cfg, monitor_ctx)
        else:
            raise ConfigError(f"{monitor_ctx}: expected a non-empty TOML table or false")
    return MappingProxyType(active), frozenset(disabled)


def _parse_watch(value: object, context: str) -> tuple[str, ...]:
    return parse_tuple(value, context, validate_track_id)


def _parse_policy_fields(
    package_name: str,
    raw: Mapping[str, Any],
    context: str,
) -> PackagePolicy:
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
    return PackagePolicy(
        package_name=package_name,
        comparison_track=comparison_track,
        watch=watch,
        track_label=track_label,
        monitors=monitors,
        disabled_monitors=disabled_monitors,
        notes=notes,
    )


def _parse_package_rules(
    package_name: str,
    raw: Mapping[str, Any],
    context: str,
) -> PackageRules:
    reject_unknown_keys(raw, _PACKAGE_KEYS, context)
    if "branches" not in raw:
        return PackageRules(shared=_parse_policy_fields(package_name, raw, context))

    # Validate shared fields first so base errors point to packages.<pkg>, then resolve
    # 1-level branch exceptions against shared_raw; _POLICY_KEYS forbids nested branches.
    shared_raw = {key: val for key, val in raw.items() if key != "branches"}
    shared = _parse_policy_fields(package_name, shared_raw, context)

    branches_ctx = f"{context}.branches"
    raw_branches = require_table(raw["branches"], branches_ctx)
    branches: dict[str, PackagePolicy] = {}
    for stream_id, branch_val in raw_branches.items():
        branch_ctx = f"{branches_ctx}.{stream_id}"
        validate_identifier(stream_id, branch_ctx)
        branch_raw = require_table(branch_val, branch_ctx)
        reject_unknown_keys(branch_raw, _POLICY_KEYS, branch_ctx)
        branches[stream_id] = _parse_policy_fields(
            package_name,
            merge_policy_fields(shared_raw, branch_raw),
            branch_ctx,
        )
    return PackageRules(shared=shared, branches=MappingProxyType(branches))


def parse_packages(
    raw_packages: Mapping[str, Any],
    source_path: Path | str,
) -> Mapping[str, PackageRules]:
    """Parse all package rule sets from a decoded packages.toml mapping."""
    packages: dict[str, PackageRules] = {}
    for pkg_name, policy_val in raw_packages.items():
        context = f"{source_path}: packages.{pkg_name}"
        raw = require_table(policy_val, context)
        validate_package_name(pkg_name, context)
        packages[pkg_name] = _parse_package_rules(pkg_name, raw, context)
    return MappingProxyType(packages)
