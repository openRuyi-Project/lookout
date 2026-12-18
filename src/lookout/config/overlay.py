# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Raw TOML table patching and stream filtering for host configuration overlays."""

from collections.abc import Callable, Mapping
from typing import Any

from lookout.config._common import ConfigError, is_table, reject_unknown_keys
from lookout.config.packages import merge_policy_fields

_OVERLAY_KEYS = frozenset({"runtime", "streams", "packages", "versions", "dependencies"})


def validate_overlay_sections(overlay_raw: Mapping[str, Any], source_ctx: str) -> None:
    """Reject unknown top-level sections in a host overlay TOML document."""
    reject_unknown_keys(overlay_raw, _OVERLAY_KEYS, source_ctx)


def _shallow_merge(base: Mapping[str, Any], patch: Mapping[str, Any]) -> dict[str, Any]:
    return {**base, **patch}


def _patched_entries(
    base_table: Mapping[str, Any],
    patch_table: Mapping[str, Any],
    entry_merger: Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    """Only touched entries need reparsing. Their nested tables still inherit siblings."""
    # Non-table patch values pass through untouched so the downstream parser
    # rejects them with uniform field context instead of duplicating validation here.
    merged: dict[str, Any] = {}
    for key, patch_val in patch_table.items():
        base_val = base_table.get(key)
        if is_table(base_val) and is_table(patch_val):
            merged[key] = entry_merger(base_val, patch_val)
        else:
            merged[key] = patch_val
    return merged


def _merge_stream_entry(
    base_entry: Mapping[str, Any],
    patch_entry: Mapping[str, Any],
) -> dict[str, Any]:
    combined = {**base_entry, **patch_entry}
    base_targets = base_entry.get("targets")
    patch_targets = patch_entry.get("targets")
    if is_table(base_targets) and is_table(patch_targets):
        combined["targets"] = {
            **base_targets, **_patched_entries(base_targets, patch_targets, _shallow_merge)
        }
    return combined


def _merge_package_entry(
    base_entry: Mapping[str, Any],
    patch_entry: Mapping[str, Any],
) -> dict[str, Any]:
    combined = merge_policy_fields(base_entry, patch_entry)
    base_branches = base_entry.get("branches")
    patch_branches = patch_entry.get("branches")
    if is_table(base_branches) and is_table(patch_branches):
        combined["branches"] = {
            **base_branches, **_patched_entries(base_branches, patch_branches, merge_policy_fields)
        }
    return combined


def patched_stream_entries(
    base_streams: Mapping[str, Any],
    patch_streams: Mapping[str, Any],
) -> dict[str, Any]:
    """Merge raw [streams.<id>] overrides while merging target fields per target_id."""
    return _patched_entries(base_streams, patch_streams, _merge_stream_entry)


def patched_package_entries(
    base_packages: Mapping[str, Any],
    patch_packages: Mapping[str, Any],
) -> dict[str, Any]:
    """Merge raw [packages.<pkg>] overrides while replacing touched monitors atomically."""
    return _patched_entries(base_packages, patch_packages, _merge_package_entry)


def merge_dependency_tables(
    base_deps: Mapping[str, Any],
    patch_deps: Mapping[str, Any],
) -> dict[str, Any]:
    """Merge raw [dependencies] tables for package mappings and PEP 508 environments."""
    combined = {**base_deps, **patch_deps}
    base_pkgs, patch_pkgs = base_deps.get("packages"), patch_deps.get("packages")
    if is_table(base_pkgs) and is_table(patch_pkgs):
        combined["packages"] = {**base_pkgs, **patch_pkgs}
    base_envs, patch_envs = base_deps.get("environments"), patch_deps.get("environments")
    if is_table(base_envs) and is_table(patch_envs):
        combined["environments"] = {
            **base_envs, **_patched_entries(base_envs, patch_envs, _shallow_merge)
        }
    return combined


def filter_enabled_streams[V](
    streams: Mapping[str, V],
    enabled: tuple[str, ...],
    context: str,
) -> dict[str, V]:
    """Keep only enabled streams in declaration order and reject unknown stream IDs."""
    filtered: dict[str, V] = {}
    for stream_id in enabled:
        if stream_id not in streams:
            raise ConfigError(f"{context}: unknown enabled stream '{stream_id}'")
        filtered[stream_id] = streams[stream_id]
    return filtered
