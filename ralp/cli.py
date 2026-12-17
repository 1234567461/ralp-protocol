"""RALP command-line entry point.

Subcommands:
- ``parse``: decode a captured binary RALP frame stream offline;
- ``server``: start the reference server;
- ``client``: connect with the reference client;
- ``admin``: manage local users;
- ``bench``: run the handshake/authentication benchmark;
- ``version``: print the package version.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, admin, bench, parser, protocol
from .client import RalpClient
from .server import HOST, PORT, RalpServer


def _cmd_parse(args: argparse.Namespace) -> int:
    if args.file == "-":
        data = sys.stdin.buffer.read()
    else:
        data = Path(args.file).read_bytes()

    frames = parser.parse_bytes(data)
    records = []
    for frame in frames:
        summary = parser.frame_summary(frame.message)
        records.append(
            {
                "index": frame.index,
                "frame_size": frame.frame_size,
                **summary,
            }
        )

    if args.json:
        print(json.dumps(records, ensure_ascii=False, indent=2))
        return 0

    if not records:
        print("no frames")
        return 0

    for record in records:
        payload_keys = ", ".join(record["payload_keys"]) or "-"
        session_id = record["session_id"] or "-"
        print(
            f"#{record['index']} size={record['frame_size']} "
            f"type={record['type']} seq={record['seq']} "
            f"session={session_id} payload={payload_keys}"
        )
        if args.show_payload:
            print(json.dumps(record["payload"], ensure_ascii=False, indent=2))
    return 0


def _cmd_server(args: argparse.Namespace) -> int:
    server = RalpServer(host=args.host, port=args.port)
    server._load_users()
    if not server.users:
        server.add_user("root", "1ASGE32WW")
    server.serve()
    return 0


def _cmd_client(args: argparse.Namespace) -> int:
    versions = ("1.0",) if args.v10 else ("1.1", "1.0")
    client = RalpClient(
        args.username,
        args.password,
        host=args.host,
        port=args.port,
        mode=args.mode,
        versions=versions,
        allow_legacy=not args.require_v11,
        require_v11=args.require_v11,
    )
    if not client.connect():
        return 1
    print(f"negotiated protocol version: {client.negotiated_version}")
    client.close("cli finished")
    return 0


def _cmd_admin(args: argparse.Namespace) -> int:
    return admin.main(args.admin_args)


def _cmd_bench(args: argparse.Namespace) -> int:
    bench.run(args.workers)
    return 0


def build_parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="ralp",
        description="RALP protocol server, client, admin tool, and binary frame parser.",
    )
    root.add_argument("--version", action="version", version=f"ralp {__version__}")
    sub = root.add_subparsers(dest="command", required=True)

    parse = sub.add_parser("parse", help="parse a captured RALP binary frame stream")
    parse.add_argument("file", nargs="?", default="-", help="binary file; '-' reads stdin")
    parse.add_argument("--json", action="store_true", help="print decoded frames as JSON")
    parse.add_argument(
        "--show-payload", action="store_true", help="print full payload for each frame"
    )
    parse.set_defaults(handler=_cmd_parse)

    server = sub.add_parser("server", help="start the RALP reference server")
    server.add_argument("--host", default=HOST)
    server.add_argument("--port", type=int, default=PORT)
    server.set_defaults(handler=_cmd_server)

    client = sub.add_parser("client", help="connect with the RALP reference client")
    client.add_argument("username")
    client.add_argument("password")
    client.add_argument("--host", default=HOST)
    client.add_argument("--port", type=int, default=PORT)
    client.add_argument("--mode", choices=("terminal", "desktop"), default="terminal")
    client.add_argument("--require-v11", action="store_true", help="refuse v1.0 fallback")
    client.add_argument("--v10", action="store_true", help="negotiate v1.0 only")
    client.set_defaults(handler=_cmd_client)

    admin_cmd = sub.add_parser("admin", help="manage local RALP users")
    admin_cmd.add_argument("admin_args", nargs="*", help="arguments passed to ralp.admin")
    admin_cmd.set_defaults(handler=_cmd_admin)

    bench_cmd = sub.add_parser("bench", help="run handshake/authentication benchmark")
    bench_cmd.add_argument("workers", nargs="?", type=int, default=40)
    bench_cmd.set_defaults(handler=_cmd_bench)

    return root


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (protocol.ProtocolError, protocol.ConnectionClosed, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
