"""Start the ingest API.   python -m server.run --port 8000

Plain HTTP is only allowed on the loopback address. To listen on other addresses use TLS
(--ssl-certfile and --ssl-keyfile) or put the server behind a reverse proxy that does.
"""

import argparse
import ipaddress

import uvicorn

from brain.envfile import load_env
from server.app import create_app


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main(argv=None) -> int:
    load_env()
    parser = argparse.ArgumentParser(description="Fluxo ingest API")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--ssl-certfile")
    parser.add_argument("--ssl-keyfile")
    parser.add_argument(
        "--allow-plain-http",
        action="store_true",
        help="allow HTTP on a non-loopback address (not recommended)",
    )
    args = parser.parse_args(argv)
    tls = bool(args.ssl_certfile and args.ssl_keyfile)
    if not tls and not _is_loopback(args.host) and not args.allow_plain_http:
        print(
            "Refusing to serve plain HTTP on a non-loopback address: tokens would cross the network unencrypted.\n"
            "Use --ssl-certfile and --ssl-keyfile, run behind a TLS proxy, or listen on 127.0.0.1."
        )
        return 2
    uvicorn.run(
        create_app(),
        host=args.host,
        port=args.port,
        ssl_certfile=args.ssl_certfile,
        ssl_keyfile=args.ssl_keyfile,
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
