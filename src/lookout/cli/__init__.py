# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Unified command-line router for openRuyi Lookout."""

import argparse
import sys
from collections.abc import Callable, Sequence

from lookout import __version__
from lookout.cli import backup, collect, config_dump, monitor, serve
from lookout.config import CatalogManager, ConfigError

type CommandHandler = Callable[[CatalogManager, argparse.Namespace], int]


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argument parser and subcommand registry."""
    parser = argparse.ArgumentParser(
        prog="lookout",
        description="Package engineering observatory for openRuyi distributions",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    config_dump.configure_parser(subparsers.add_parser("config-dump", help=config_dump.HELP))
    backup.configure_parser(subparsers.add_parser("backup", help=backup.HELP))
    collect.configure_parser(subparsers.add_parser("collect", help=collect.HELP))
    serve.configure_parser(subparsers.add_parser("serve", help=serve.HELP))
    monitor.configure_parsers(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and dispatch to the selected subcommand handler."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler: CommandHandler | None = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 0
    try:
        manager = CatalogManager(args.catalog_dir, args.overlay)
        return handler(manager, args)
    except ConfigError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2


__all__ = ["CommandHandler", "build_parser", "main"]
