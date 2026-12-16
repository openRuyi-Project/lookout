# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Shared catalog arguments for CLI commands."""

import argparse
from pathlib import Path


def add_catalog_arguments(parser: argparse.ArgumentParser) -> None:
    """Register --catalog-dir and optional --overlay arguments on a subcommand parser."""
    parser.add_argument(
        "--catalog-dir",
        type=Path,
        required=True,
        help="Directory containing streams.toml, versions.toml, and packages.toml",
    )
    parser.add_argument(
        "--overlay",
        type=Path,
        default=None,
        help="Optional host overlay TOML file",
    )
