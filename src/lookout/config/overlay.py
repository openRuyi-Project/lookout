# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Raw TOML table patching and stream filtering for host configuration overlays."""

from collections.abc import Callable, Mapping
from typing import Any

from lookout.config._common import ConfigError, is_table, reject_unknown_keys

_OVERLAY_KEYS = frozenset({"runtime", "streams", "packages"})


def validate_overlay_sections(overlay_raw: Mapping[str, Any], source_ctx: str) -> None:
    """Reject unknown top-level sections in a host overlay TOML document."""
    reject_unknown_keys(overlay_raw, _OVERLAY_KEYS, source_ctx)


def _merge_subtables(
    base_nested: Mapping[str, Any],
    patch_nested: Mapping[str, Any],
) -> dict[str, Any]:
    merged = dict(base_nested)
    for key, patch_val in patch_nested.items():
        base_val = merged.get(key)
        if is_table(base_val) and is_table(patch_val):
            merged[key] = {**base_val, **patch_val}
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
        combined["targets"] = _merge_subtables(base_targets, patch_targets)
    return combined


def _merge_package_entry(
    base_entry: Mapping[str, Any],
    patch_entry: Mapping[str, Any],
) -> dict[str, Any]:
    # Merge at the monitors map level so untouched sibling monitors survive, while
    # each overridden monitor identity replaces its base table as an indivisible unit.
    combined = {**base_entry, **patch_entry}
    base_monitors = base_entry.get("monitors")
    patch_monitors = patch_entry.get("monitors")
    if is_table(base_monitors) and is_table(patch_monitors):
        combined["monitors"] = {**base_monitors, **patch_monitors}
    return combined


def _merge_section(
    base_table: Mapping[str, Any],
    patch_table: Mapping[str, Any],
    entry_merger: Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    # Non-table patch values pass through untouched so the downstream parser
    # rejects them with uniform field context instead of duplicating validation here.
    merged = dict(base_table)
    for key, patch_val in patch_table.items():
        base_val = merged.get(key)
        if is_table(base_val) and is_table(patch_val):
            merged[key] = entry_merger(base_val, patch_val)
        else:
            merged[key] = patch_val
    return merged


def merge_stream_tables(
    base_streams: Mapping[str, Any],
    patch_streams: Mapping[str, Any],
) -> dict[str, Any]:
    """Merge raw [streams.<id>] overrides while merging target fields per target_id."""
    return _merge_section(base_streams, patch_streams, _merge_stream_entry)


def merge_package_tables(
    base_packages: Mapping[str, Any],
    patch_packages: Mapping[str, Any],
) -> dict[str, Any]:
    """Merge raw [packages.<pkg>] overrides while replacing touched monitors atomically."""
    return _merge_section(base_packages, patch_packages, _merge_package_entry)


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
