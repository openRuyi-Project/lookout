# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Take a verified online backup without opening a collector or its credentials."""

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from lookout.cli._common import add_catalog_arguments
from lookout.config import CatalogManager
from lookout.kernel import StorageError, backup_database

HELP = "Save a verified, non-overwriting online SQLite snapshot"


def run(manager: CatalogManager, args: argparse.Namespace) -> int:
    dest = args.output
    if args.directory is not None:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        dest = args.directory / f"lookout-{stamp}.sqlite3"
    try:
        print(backup_database(manager.settings.db_path, dest))
    except (StorageError, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


def configure_parser(parser: argparse.ArgumentParser) -> None:
    add_catalog_arguments(parser)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--output", type=Path, help="New file; the parent must exist")
    target.add_argument("--directory", type=Path, help="Existing directory for a UTC-named backup")
    parser.set_defaults(handler=run)
