"""Desktop launcher used by the packaged app (Windows zip, Linux AppImage) and by `firasa-app`.

With no command it starts the local web app, opens the browser and stays running until the window is closed
or Ctrl+C is pressed. With a FiRasa command (`scan`, `runs`, ...) it runs the command line against the same
database, so one executable serves both uses.
"""

import argparse
import json
import os
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

from . import __version__

APP = "FiRasa"
DEFAULT_PORT = 8765


def app_dir():
    """Folder the user sees the app in: next to the .exe, or next to the AppImage file (not its temporary mount)."""
    if os.environ.get("APPIMAGE"):
        return Path(os.environ["APPIMAGE"]).resolve().parent
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path.cwd()


def data_dir(portable=False, explicit=None):
    """Where the database lives. Portable mode keeps it beside the app, so the whole folder can move (USB stick)."""
    if explicit:
        return Path(explicit).expanduser()
    if os.environ.get("FIRASA_HOME"):
        return Path(os.environ["FIRASA_HOME"]).expanduser()
    if portable or (app_dir() / "portable.txt").exists():
        return app_dir() / "FiRasa-data"
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / APP
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "firasa"


def _healthy(port, timeout=0.5):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=timeout) as r:
            return json.loads(r.read()).get("status") == "ok"
    except (OSError, ValueError):
        return False


def _free(port):
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _any_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _server(store, port):
    try:
        import uvicorn
    except ImportError:
        raise SystemExit('The FiRasa web app needs its web components. Install them with: pip install "firasa[web]"') from None

    from .webapp import create_app

    # Explicit pure-Python loop and HTTP parser: nothing optional to bundle, same behaviour on every platform.
    config = uvicorn.Config(
        create_app(store), host="127.0.0.1", port=port, loop="asyncio", http="h11", proxy_headers=False, log_level="warning"
    )
    return uvicorn.Server(config)


def check(db):
    """Self-test for release builds: start the bundled server on a spare port and fetch the page, assets and API."""
    from .core import Store

    server = _server(Store(db), _any_port())
    port = server.config.port
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    try:
        for _ in range(100):
            if _healthy(port):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("server did not start")
        base = f"http://127.0.0.1:{port}"
        page = urllib.request.urlopen(base + "/", timeout=5).read().decode()
        token = page.split('name="firasa-token" content="', 1)[1].split('"', 1)[0]
        for asset in ("/static/app.js", "/static/app.css", "/favicon.svg"):
            assert urllib.request.urlopen(base + asset, timeout=5).status == 200, asset
        req = urllib.request.Request(base + "/api/scan/status", headers={"X-FiRasa-Token": token})
        status = json.loads(urllib.request.urlopen(req, timeout=30).read())
        print(
            json.dumps(
                {"ok": True, "version": __version__, "scan_backend": status.get("backend"), "scan_available": status.get("available")}
            )
        )
        return 0
    finally:
        server.should_exit = True
        t.join(10)


def run_app(db, port, open_browser):
    from .core import Store
    from .webapp import start_retention

    if not _free(port):
        if _healthy(port):
            print(f"{APP} is already running at http://127.0.0.1:{port}/")
            if open_browser:
                webbrowser.open(f"http://127.0.0.1:{port}/")
            return 0
        port = _any_port()
    store = Store(db)
    start_retention(store)
    server = _server(store, port)
    url = f"http://127.0.0.1:{port}/"

    def announce():
        for _ in range(100):
            if _healthy(port):
                print(f"{APP} {__version__} is running at {url}")
                print(f"Data: {db}")
                print("Keep this window open while you use FiRasa. Close it or press Ctrl+C to stop.")
                if open_browser:
                    webbrowser.open(url)
                return
            time.sleep(0.1)
        print("FiRasa did not start. See the messages above.", file=sys.stderr)

    threading.Thread(target=announce, daemon=True).start()
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    return 0


def main(argv=None):
    from . import cli

    argv = list(sys.argv[1:] if argv is None else argv)
    # Data-folder options may come first; anything starting with a command word goes to the command line unchanged.
    portable, explicit, i = False, None, 0
    while i < len(argv) and argv[i] in ("--portable", "--data-dir"):
        if argv[i] == "--portable":
            portable, i = True, i + 1
        elif i + 1 < len(argv):
            explicit, i = argv[i + 1], i + 2
        else:
            break
    rest = argv[i:]
    if rest and (not rest[0].startswith("-") or rest[0] == "--db"):
        if rest[0] != "--db":
            folder = data_dir(portable, explicit)
            folder.mkdir(parents=True, exist_ok=True)
            rest = ["--db", str(folder / "firasa.sqlite3"), *rest]
        return cli.main(rest)
    p = argparse.ArgumentParser(
        prog="FiRasa",
        description="Start FiRasa in your browser. A FiRasa command (for example `scan`, `runs`, `forget`) runs the command line instead; "
        "see `FiRasa --help-commands`.",
    )
    p.add_argument("--portable", action="store_true", help="Keep data in a FiRasa-data folder next to the app")
    p.add_argument("--data-dir", help="Keep data in this folder")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--no-browser", action="store_true", help="Do not open the browser")
    p.add_argument("--check", action="store_true", help="Self-test the app and exit")
    p.add_argument("--help-commands", action="store_true", help="List the command-line commands")
    p.add_argument("--version", action="version", version=__version__)
    opts = p.parse_args(argv)
    if opts.help_commands:
        return cli.main(["--help"])
    if not 1 <= opts.port <= 65535:
        p.error("port must be 1-65535")
    folder = data_dir(opts.portable, opts.data_dir)
    folder.mkdir(parents=True, exist_ok=True)
    db = str(folder / "firasa.sqlite3")
    if opts.check:
        return check(db)
    return run_app(db, opts.port, not opts.no_browser)


if __name__ == "__main__":
    raise SystemExit(main())
