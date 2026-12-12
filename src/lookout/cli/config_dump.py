# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Diagnostic CLI subcommand that inspects a resolved configuration catalog."""

import argparse
import json
import sys
from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from pathlib import Path
from typing import Any, cast

from lookout.config import ConfigError, load_catalog_dir

HELP = "Inspect resolved catalog configuration"


def _json_default(value: object) -> object:
    # Safe for public catalog dataclasses; re-audit before passing secret-bearing settings.
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: getattr(value, field.name) for field in fields(value)}
    if isinstance(value, Mapping):
        return dict(cast(Mapping[str, Any], value))
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def run(args: argparse.Namespace) -> int:
    """Load the requested catalog directory and print its JSON diagnostic summary."""
    try:
        catalog = load_catalog_dir(args.catalog_dir)
    except ConfigError as err:
        # Match argparse exit code 2 for config errors and keep stdout clean for jq.
        print(f"error: {err}", file=sys.stderr)
        return 2

    summary = {
        "catalog_digest": catalog.catalog_digest,
        "package_policy_count": len(catalog.packages),
        "track_count": len(catalog.tracks),
        "streams": catalog.streams,
    }
    # Keep insertion order (no sort_keys) so targets preserve TOML column order.
    print(json.dumps(summary, indent=2, ensure_ascii=False, default=_json_default))
    return 0


def configure_parser(parser: argparse.ArgumentParser) -> None:
    """Register CLI arguments and bind the subcommand execution handler."""
    parser.add_argument(
        "--catalog-dir",
        type=Path,
        required=True,
        help="Directory containing streams.toml, versions.toml, and packages.toml",
    )
    parser.set_defaults(handler=run)
