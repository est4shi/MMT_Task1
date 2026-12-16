"""Start the server:   python server.py [--host 127.0.0.1] [--port 9000] [--udp-port 9001]

Stop it with Ctrl+C.
"""

import argparse
import logging
import sys

from app.accounts import AccountStore
from app.server import ChatServer
from common import config

log = logging.getLogger("server")


def main() -> None:
    parser = argparse.ArgumentParser(description="LAN collaboration server")
    parser.add_argument("--host", default=config.SERVER_HOST, help="IP to listen on")
    parser.add_argument("--port", type=int, default=config.SERVER_TCP_PORT, help="TCP port")
    parser.add_argument("--udp-port", type=int, default=config.SERVER_UDP_PORT, help="UDP port")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format=config.LOG_FORMAT,
                        datefmt=config.LOG_TIME_FORMAT)

    accounts = AccountStore(config.USERS_FILE)
    log.info("%d accounts in %s", len(accounts.names()), config.USERS_FILE)
    try:
        server = ChatServer(accounts, args.host, args.port, args.udp_port)
    except OSError as exc:
        sys.exit(f"Can't listen on {args.host} (TCP {args.port}, UDP {args.udp_port}): {exc}\n"
                 "Is another server already running?")
    except ValueError as exc:  # a damaged shared.key
        sys.exit(f"{exc}. Delete it to make a new one (then copy it to every client's folder).")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("stopped with Ctrl+C")


if __name__ == "__main__":
    main()
