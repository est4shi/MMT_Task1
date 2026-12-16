"""Start a client:   python client.py [--ip 127.x.y.z] [--port 8080] [--server IP:PORT]
                                     [--no-browser] [--console [--user NAME] [--register]]

By default (step 9) it serves its own page at http://<its 127.x.y.z>:8080/ and
opens it in the browser; you log in there. Stop it with Ctrl+C.

With --console it is the text chat of steps 5-8 instead. The password is
typed in, never put on the command line.

    hello everyone            to everyone
    /msg bob are you there?   only to bob
    /who                      who is online
    /send bob C:\\docs\\a.pdf   offer a file to bob
    /accept 1   /reject 1     answer file offer number 1
    /files                    every transfer and how far it got
    /quit                     log out

Both front ends use the same ClientApp (app/client_app.py).
"""

import argparse
import getpass
import logging
import sys
import threading
import time
import webbrowser

from app.client_app import ClientApp, reason_text
from app.client_files import FileError, human
from app.client_tcp import random_loopback_ip
from common import config

HELP = ("Type to chat with everyone. /msg NAME TEXT = private, /who = who is online, "
        "/send NAME PATH = send a file, /accept N, /reject N, /files, /quit = log out.")


def parse_address(text: str) -> tuple[str, int]:
    """'127.0.0.1:9000' → ('127.0.0.1', 9000)"""
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit():
        raise argparse.ArgumentTypeError(f"expected IP:PORT, got {text!r}")
    return host, int(port)


# --- the browser front end (step 9) --------------------------------------------

def run_browser(app: ClientApp, port: int, open_browser: bool) -> None:
    from ui.http_bridge import HttpBridge  # only needed here
    try:
        bridge = HttpBridge(app, (app.ip, port))
    except OSError as exc:
        sys.exit(f"Can't serve the page on {app.ip}:{port}: {exc}")
    bridge.start()
    print(f"Open {bridge.url} in your browser and log in there. Ctrl+C quits.", flush=True)
    if open_browser:
        webbrowser.open(bridge.url)
    try:
        while True:
            time.sleep(0.5)  # the bridge's threads do the work; Ctrl+C lands here
    except KeyboardInterrupt:
        pass
    finally:
        app.close()
        bridge.stop()
        print("Logged out.")


# --- the console front end (steps 5-8) ------------------------------------------

def show(text: str, ts: float | None = None) -> None:
    print(f"[{time.strftime('%H:%M:%S', time.localtime(ts))}] {text}", flush=True)


def format_event(e: dict) -> str:
    kind = e["kind"]
    if kind == "chat":
        where = "" if e["to"] == "ALL" else f" -> {e['to']} (private)"
        line = f"#{e['chat_id']} {e['from']}{where}: {e['text']}"
        if e["delivered_ms"] is not None:
            line += f"   (delivered in {e['delivered_ms']} ms)"
        return line
    if kind == "presence":
        return f"* {e['user']} " + ("is online" if e["state"] == "ONLINE"
                                    else f"went offline ({e['reason']})")
    if kind == "fail":
        return f"! not delivered: {e['to']} {e['text']}"
    if kind == "lost":
        return f"! {e['text']} Press Enter to quit."
    return e["text"] if kind == "info" else f"! {e['text']}"


def print_events(app: ClientApp, stop: threading.Event) -> None:
    """Thread: print each new event of the log, as the page would show it."""
    after = app.state()["next"]
    while not stop.is_set():
        state = app.state(after)
        for event in state["events"]:
            show(format_event(event), event.get("ts") or event["time"])
        after = state["next"]
        time.sleep(0.2)


def file_command(app: ClientApp, line: str) -> None:
    """/send NAME PATH, /accept N, /reject N, /files"""
    parts = line.split(maxsplit=2)
    try:
        if parts[0] == "/send" and len(parts) == 3:
            t = app.offer(parts[1], parts[2].strip('"'))
            show(f"offered {t.name} ({human(t.size)}) to {t.peer} as file {t.number}")
        elif parts[0] in ("/accept", "/reject") and len(parts) == 2 and parts[1].isdigit():
            answer = app.accept if parts[0] == "/accept" else app.reject
            t = answer(int(parts[1]))
            show(f"{parts[0][1:]}ed {t.name}")
        elif parts[0] == "/files":
            transfers = app.state()["transfers"]
            for t in transfers:
                arrow = f"-> {t['peer']}" if t["sending"] else f"<- {t['peer']}"
                extra = f" ({t['reason']})" if t["reason"] else ""
                show(f"{t['number']}. {t['name']} {arrow}: {t['state']} {t['percent']} %, "
                     f"attempt {t['attempt']}{extra}")
            if not transfers:
                show("no file transfers yet")
        else:
            show("usage: /send NAME PATH, /accept N, /reject N, /files")
    except FileError as exc:
        show(f"! {exc}")


def run_console(app: ClientApp, user: str | None, register: bool) -> None:
    user = user or input("Username: ")
    pw = getpass.getpass(f"Password for {user}: ")
    ok, reason = app.login(user, pw, register=register)
    if not ok:
        app.close()
        sys.exit(f"Refused: {reason_text(reason)}.")
    print(f"Logged in as {app.user} from {app.ip}. {HELP}", flush=True)
    stop = threading.Event()
    threading.Thread(target=print_events, args=(app, stop), daemon=True).start()
    while app.logged_in:
        try:
            line = input().strip()
        except (EOFError, KeyboardInterrupt):  # Ctrl+C or Ctrl+Z: log out
            break
        if not app.logged_in or line == "/quit":
            break  # the server is gone (any key quits), or the user is done
        if not line:
            continue
        if line == "/who":
            app.ask_who()
            show(f"online: {', '.join(app.state()['online'])}")
        elif line.startswith("/msg "):
            parts = line.split(maxsplit=2)
            if len(parts) < 3:
                show("usage: /msg NAME TEXT")
            else:
                app.tell(parts[1], parts[2])
        elif line.split()[0] in ("/send", "/accept", "/reject", "/files"):
            file_command(app, line)
        elif line.startswith("/"):
            show(HELP)
        else:
            app.say(line)
    lost = app.lost
    stop.set()
    app.close()
    print("Disconnected." if lost else "Logged out.")


def main() -> None:
    parser = argparse.ArgumentParser(description="LAN collaboration client")
    # A string default also goes through parse_address, like a typed value.
    parser.add_argument("--server", type=parse_address,
                        default=f"{config.SERVER_HOST}:{config.SERVER_TCP_PORT}",
                        help="server address, default %(default)s")
    parser.add_argument("--ip", default=None,
                        help="this client's own 127.x.y.z (default: a random one)")
    parser.add_argument("--port", type=int, default=config.HTTP_PORT,
                        help="port of this client's page, default %(default)s")
    parser.add_argument("--no-browser", action="store_true",
                        help="don't open the browser, only print the address")
    parser.add_argument("--console", action="store_true", help="text chat instead of the page")
    parser.add_argument("--user", help="--console: username (asked for if missing)")
    parser.add_argument("--register", action="store_true",
                        help="--console: create the account first, then log in")
    parser.add_argument("--verbose", action="store_true", help="show transport logs")
    args = parser.parse_args()
    # Only warnings by default: INFO lines would mix into the console chat.
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format=config.LOG_FORMAT, datefmt=config.LOG_TIME_FORMAT)

    app = ClientApp(args.server, args.ip or random_loopback_ip())
    if args.console:
        run_console(app, args.user, args.register)
    else:
        run_browser(app, args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    main()
