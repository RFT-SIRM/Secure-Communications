"""Command-line entry point for the local relay service."""
from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path
import re
import sys

from sirm_relay.server import create_server
from sirm_relay.store import RelayStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sirm-relay")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="start the opaque message relay")
    serve.add_argument("--host", default=os.environ.get("SIRM_RELAY_HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int, default=int(os.environ.get("SIRM_RELAY_PORT", "8780")))
    serve.add_argument(
        "--database",
        type=Path,
        default=Path(
            os.environ.get(
                "SIRM_RELAY_DATABASE",
                str(Path.home() / ".local" / "state" / "sirm-relay" / "relay.sqlite3"),
            )
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    admin_token = os.environ.get("SIRM_RELAY_ADMIN_TOKEN", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", admin_token):
        parser.error(
            "SIRM_RELAY_ADMIN_TOKEN must be a 43-character URL-safe random token"
        )
    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    try:
        store = RelayStore(args.database)
        server = create_server((args.host, args.port), store, admin_token)
    except (OSError, ValueError) as exc:
        print(f"sirm-relay: {exc}", file=sys.stderr)
        return 2

    if args.host not in {"127.0.0.1", "localhost"}:
        logging.warning(
            "non-loopback bind selected: expose this service only behind a "
            "TLS-terminating reverse proxy with network restrictions and request limits"
        )
    logging.info("relay listening on %s:%s", *server.server_address[:2])
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        logging.info("shutting down")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
