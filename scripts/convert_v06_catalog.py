# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Deterministic one-time converter from legacy v0.6 rules to a NextGen catalog directory."""

import argparse
import json
import stat
import sys
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final, Literal

import tomlkit

from lookout.config import ConfigError, atomic_write_bytes, canonical_digest
from lookout.config._common import parse_tuple, require_table, validate_track_id
from lookout.config.catalog import (
    decode_base_catalog,
    parse_toml_bytes,
    read_regular_bytes,
    render_catalog_entry,
    validate_declared_policies,
)
from lookout.config.packages import parse_packages
from lookout.config.versions import VersionTrack, parse_versions
from lookout.domains.upstream_version.collector._nvchecker import (
    VersionCollectError,
    is_permitted_track,
    render_nvchecker_toml,
)

type ConflictPolicy = Literal["fail", "prefer-v06", "prefer-target"]

_SPDX = "SPDX"
_REUSE_HEADER: Final[str] = (
    f"# {_SPDX}-FileCopyrightText: (C) 2026 Institute of Software, "
    "Chinese Academy of Sciences (ISCAS)\n"
    f"# {_SPDX}-FileCopyrightText: (C) 2026 openRuyi Project Contributors\n"
    f"# {_SPDX}-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>\n"
    "#\n"
    f"# {_SPDX}-License-Identifier: MulanPSL-2.0\n\n"
)


@dataclass(frozen=True, slots=True)
class CatalogConflict:
    """Explicit identity or policy divergence between v0.6 and an existing target catalog."""

    section: Literal["versions", "packages"]
    key: str
    changed_fields: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ConversionReport:
    """Structured audit summary of a v0.6 catalog conversion run."""

    on_conflict: ConflictPolicy
    written: bool
    catalog_digest: str | None
    track_count: int
    package_policy_count: int
    v06_only_track_count: int
    target_only_tracks: tuple[str, ...]
    preserved_target_extensions: tuple[str, ...]
    conflicts: tuple[CatalogConflict, ...]


def _read_target(path: Path) -> dict[str, Any] | None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(mode):
        raise ConfigError(f"{path}: refusing to replace a symbolic link")
    return parse_toml_bytes(read_regular_bytes(path), path)


def _changed_fields(left: Mapping[str, Any], right: Mapping[str, Any]) -> tuple[str, ...]:
    # Report field names, never raw URLs, credentials or monitor payloads.
    return tuple(
        key
        for key in sorted(left.keys() | right.keys())
        if canonical_digest(left.get(key)) != canonical_digest(right.get(key))
    )


def _read_tracks(path: Path, raw: Mapping[str, Any]) -> Mapping[str, VersionTrack]:
    tracks, options = parse_versions(raw, path)
    rejected = sorted(k for k, track in tracks.items() if not is_permitted_track(track))
    if rejected:
        raise ConfigError(f"{path}: unpermitted nvchecker tracks: {', '.join(rejected[:5])}")
    try:
        render_nvchecker_toml({}, options)
    except VersionCollectError as err:
        raise ConfigError(f"{path}: {err}") from err
    return tracks


def _translate_packages(
    source: Path,
    tracks: Mapping[str, VersionTrack],
) -> dict[str, dict[str, Any]]:
    # Resolve legacy names before mixing in destination-only tracks. They never
    # authorized new watches or supplied missing references in the old catalog.
    translated: dict[str, dict[str, Any]] = {}
    for name, value in parse_toml_bytes(read_regular_bytes(source), source).items():
        context = f"{source}: packages.{name}"
        entry = dict(require_table(value, context))
        comparable = entry.pop("comparable", True)
        if not isinstance(comparable, bool):
            raise ConfigError(f"{context}.comparable must be a boolean")
        if not comparable:
            previous = entry.get("compare", name if name in tracks else False)
            entry["compare"] = False
            if previous is not False:
                validate_track_id(previous, f"{context}.compare")
                watch = parse_tuple(entry.get("watch", []), f"{context}.watch", validate_track_id)
                if previous not in watch:
                    entry["watch"] = [*watch, previous]
        raw_monitors = entry.get("monitors")
        if isinstance(raw_monitors, dict) and "requires" in raw_monitors:
            monitors = dict(require_table(entry["monitors"], f"{context}.monitors"))
            monitors["upstream_requirements"] = monitors.pop("requires")
            entry["monitors"] = monitors
        translated[name] = entry
    return translated


def _merge_packages(
    source: Path,
    tracks: Mapping[str, VersionTrack],
    target: Path,
    existing: dict[str, Any],
    prefer_target: bool,
    conflicts: list[CatalogConflict],
) -> tuple[dict[str, Any], tuple[str, ...]]:
    imported = _translate_packages(source, tracks)
    old = parse_packages(imported, source)
    validate_declared_policies(old, imported, {}, tracks, source)
    current = parse_packages(existing, target)
    result = existing | imported
    extensions = sorted(current.keys() - old.keys())
    for name in sorted(old.keys() & current.keys()):
        prior = require_table(existing[name], f"{target}: packages.{name}")
        differs = old[name].shared.fingerprint != current[name].shared.fingerprint
        if differs:
            changed = _changed_fields(imported[name], prior)
            fields = tuple(k for k in changed if k not in {"branches", "notes"})
            conflicts.append(CatalogConflict("packages", name, fields))
        keep = {k: prior[k] for k in ("notes", "branches") if k in prior}
        extensions.extend(f"{name}.{k}" for k in keep)
        result[name] = imported[name] | keep if differs and not prefer_target else prior
    return result, tuple(extensions)


def _merge_tracks(
    legacy_raw: dict[str, Any],
    existing: dict[str, Any],
    prefer_target: bool,
    conflicts: list[CatalogConflict],
) -> dict[str, Any]:
    # Each source entry is indivisible. A field-wise merge can invent a third
    # provider identity that neither input declared.
    for key in sorted(legacy_raw.keys() & existing.keys()):
        if changed := _changed_fields(legacy_raw[key], existing[key]):
            conflicts.append(CatalogConflict("versions", key, changed))
    return legacy_raw | existing if prefer_target else existing | legacy_raw


def _render_file(path: Path, entries: Mapping[str, Any]) -> bytes:
    # Only the full-file writer can move section headers behind all inline keys.
    lines: list[str] = []
    sections: list[str] = []
    for name in sorted(entries, key=lambda k: (k != "__config__", k)):
        fields = entries[name]
        if path.name == "packages.toml" and "branches" in fields:
            sections.append(tomlkit.dumps({name: fields}).strip())
        else:
            lines.append(render_catalog_entry(name, fields))

    blocks = ["\n".join(lines), *sections]
    rendered = _REUSE_HEADER + "\n\n".join(filter(None, blocks)) + "\n"
    if canonical_digest(tomllib.loads(rendered)) != canonical_digest(entries):
        raise ConfigError(f"{path}: TOML round-trip verification failed")
    return rendered.encode("utf-8")


def convert_v06_catalog(
    v06_config_dir: Path,
    target_dir: Path,
    *,
    on_conflict: ConflictPolicy = "fail",
    dry_run: bool = False,
) -> ConversionReport:
    """Convert v0.6 nvchecker.toml and packages.toml into target_dir with conflict auditing."""
    if v06_config_dir.samefile(target_dir):
        raise ConfigError("source and target directories must be distinct")
    nv_path = v06_config_dir / "versions" / "nvchecker.toml"
    streams_path = target_dir / "streams.toml"
    versions_path = target_dir / "versions.toml"
    packages_path = target_dir / "packages.toml"
    streams = parse_toml_bytes(read_regular_bytes(streams_path), streams_path)
    legacy_raw = parse_toml_bytes(read_regular_bytes(nv_path), nv_path)
    target_raw = _read_target(versions_path)
    target_pkg = _read_target(packages_path)
    old = _read_tracks(nv_path, legacy_raw)
    current = _read_tracks(versions_path, target_raw or {})
    conflicts: list[CatalogConflict] = []
    prefer_target = on_conflict == "prefer-target"
    versions = _merge_tracks(legacy_raw, target_raw or {}, prefer_target, conflicts)
    packages, extensions = _merge_packages(
        v06_config_dir / "packages.toml",
        old,
        packages_path,
        target_pkg or {},
        prefer_target,
        conflicts,
    )

    digest = None
    changes: dict[Path, bytes] = {}
    if not conflicts or on_conflict != "fail":
        catalog = decode_base_catalog(
            streams,
            versions,
            packages,
            streams_source=streams_path,
            versions_source=versions_path,
            packages_source=packages_path,
            source_dir=target_dir,
        ).catalog
        digest = catalog.catalog_digest
        # Do not canonicalize a hand-maintained file merely because the audit ran.
        if target_raw is None or canonical_digest(versions) != canonical_digest(target_raw):
            changes[versions_path] = _render_file(versions_path, versions)
        if target_pkg is None or canonical_digest(packages) != canonical_digest(target_pkg):
            changes[packages_path] = _render_file(packages_path, packages)
        if not dry_run:
            for path, payload in changes.items():
                atomic_write_bytes(path, payload)

    return ConversionReport(
        on_conflict=on_conflict,
        written=bool(changes) and not dry_run,
        catalog_digest=digest,
        track_count=len(old.keys() | current.keys()),
        package_policy_count=len(packages),
        v06_only_track_count=len(old.keys() - current.keys()),
        target_only_tracks=tuple(sorted(current.keys() - old.keys())),
        preserved_target_extensions=extensions,
        conflicts=tuple(conflicts),
    )


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser for one-time v0.6 catalog conversion and conflict auditing."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--v06-config-dir",
        type=Path,
        required=True,
        help="Path to legacy v0.6 config directory containing versions/nvchecker.toml",
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        required=True,
        help="Path to target NextGen catalog directory containing streams.toml",
    )
    parser.add_argument(
        "--on-conflict",
        choices=("fail", "prefer-v06", "prefer-target"),
        default="fail",
        help="How to resolve identity/policy conflicts with existing target files (default: fail)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Audit and report conversion differences as JSON without writing files",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run v0.6 catalog conversion and emit a structured JSON audit report."""
    args = build_parser().parse_args(argv)
    try:
        report = convert_v06_catalog(
            args.v06_config_dir,
            args.target_dir,
            on_conflict=args.on_conflict,
            dry_run=args.check,
        )
    except (ConfigError, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    print(json.dumps(asdict(report), indent=2, ensure_ascii=False))
    if report.conflicts and args.on_conflict == "fail":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
