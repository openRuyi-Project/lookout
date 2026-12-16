# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Read-only HTTP and SSR web server CLI entrypoint backed by FastAPI and Uvicorn."""

import argparse

from lookout.cli._common import add_catalog_arguments
from lookout.config import CatalogManager
from lookout.config.runtime import parse_listen_host, parse_listen_port

HELP = "Run the read-only FastAPI and Jinja2 web server"


def run(manager: CatalogManager, args: argparse.Namespace) -> int:
    """Start the read-only Web service with process-local bind overrides."""
    settings = manager.settings
    host = settings.listen_host if args.host is None else parse_listen_host(args.host, "--host")
    port = settings.listen_port if args.port is None else parse_listen_port(args.port, "--port")

    import uvicorn

    from lookout.web.app import create_app

    uvicorn.run(
        create_app(manager=manager),
        host=host,
        port=port,
        # An application instance cannot inherit multiple workers from WEB_CONCURRENCY.
        workers=1,
        ws="none",
        proxy_headers=False,
        server_header=False,
    )
    return 0


def configure_parser(parser: argparse.ArgumentParser) -> None:
    """Register CLI arguments for `lookout serve`."""
    add_catalog_arguments(parser)
    parser.add_argument("--host", help="Override [runtime].listen_host bind address")
    parser.add_argument(
        "--port", type=int, help="Override [runtime].listen_port TCP port (1..65535)"
    )
    parser.set_defaults(handler=run)
