# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Diagnostic CLI subcommand that inspects a resolved configuration catalog."""

import argparse
import json
from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from pathlib import Path
from typing import Any, cast

from lookout.cli._common import add_catalog_arguments
from lookout.config import CatalogManager, SecretToken

HELP = "Inspect resolved catalog configuration"


def _json_default(value: object) -> object:
    # Redact SecretToken first; only public catalog and runtime fields may reach fields().
    if isinstance(value, (SecretToken, Path)):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: getattr(value, field.name) for field in fields(value)}
    if isinstance(value, Mapping):
        return dict(cast(Mapping[str, Any], value))
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def run(manager: CatalogManager, args: argparse.Namespace) -> int:
    """Load the requested catalog (and optional overlay) and print its JSON summary."""
    catalog = manager.current
    summary: dict[str, Any] = {
        "catalog_digest": catalog.catalog_digest,
        "package_policy_count": len(catalog.packages),
        "track_count": len(catalog.tracks),
        "streams": catalog.streams,
    }
    if args.overlay is not None:
        summary["runtime"] = manager.settings
    # Keep insertion order (no sort_keys) so targets preserve TOML column order.
    print(json.dumps(summary, indent=2, ensure_ascii=False, default=_json_default))
    return 0


def configure_parser(parser: argparse.ArgumentParser) -> None:
    """Register CLI arguments and bind the subcommand execution handler."""
    add_catalog_arguments(parser)
    parser.set_defaults(handler=run)
