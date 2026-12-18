"""Start the source distribution in its own checkout on Linux."""
import argparse
import fcntl
import json
import zipfile
import os
import socket
import sys
from pathlib import Path
NAME = "vaultsense_v23"


def prepare(root):
    for item in ("database", "backend", "sandbox", "sandbox/backups",
                 "sandbox/restored", "sandbox/protected", "sandbox/external", "sandbox/feeds"):
        p = root / item
        if p.is_symlink():
            raise RuntimeError("Linked directory refused: " + item)
        p.mkdir(mode=0o700, exist_ok=True)
        if p.resolve() != p or not p.is_dir():
            raise RuntimeError("Invalid project path: " + item)
    db = root / "database/vaultsense.db"
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = db.with_name(db.name + suffix)
        if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink != 1)):
            raise RuntimeError("Invalid database path")
    if not db.exists():
        if any(any((root / "sandbox" / x).iterdir()) for x in ("backups", "restored")):
            raise RuntimeError("Missing database with existing recovery data. Restore the original database first.")
        from sqlalchemy import create_engine
        from sqlalchemy.engine import URL
        from database.models import Base
        from tempfile import TemporaryDirectory
        with TemporaryDirectory(dir=db.parent) as tmp:
            fresh = Path(tmp) / db.name
            init = create_engine(URL.create("sqlite", database=str(fresh)))
            try:
                Base.metadata.create_all(init)
                with init.begin() as conn:
                    conn.exec_driver_sql("PRAGMA user_version=1")
            finally:
                init.dispose()
            os.link(fresh, db)
    return db


def bind():
    for port in (8001, 8002, 8003):
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            sock.listen(128)
            return sock
        except OSError:
            sock.close()
    raise RuntimeError("Ports 8001 through 8003 are in use. No process was stopped.")


def terminal_codes(app, server):
    """Only a foreground controlling terminal may request a replacement."""
    import select

    if not sys.stdin or not sys.stdin.isatty() or not sys.stdout.isatty():
        return
    fd = sys.stdin.fileno()
    while not server.should_exit:
        try:
            if os.tcgetpgrp(fd) != os.getpgrp():
                return
            if not select.select([fd], [], [], 0.5)[0]:
                continue
            line = os.read(fd, 4096)
            if not line:
                return
            if line in (b"\n", b"\r\n") and not server.should_exit:
                value = app.state.local_sessions.reissue()
                print("  Stop copying. Use only in your local Kali Firefox tab.")
                print("  PRIVATE sign-in code   ", value, flush=True)
                del value
        except (OSError, ValueError):
            return


def launch():
    opts = argparse.ArgumentParser(description="VaultSense X 2.3, local lab")
    opts.add_argument("--check", action="store_true", help="Run isolated tests and exit")
    opts.add_argument("--app-only", action="store_true", help="Disable Linux process and move collection")
    args = opts.parse_args()
    if not sys.platform.startswith("linux") or sys.version_info < (3, 11):
        raise RuntimeError("Use Linux and Python 3.11 or newer.")
    os.umask(0o077)
    sys.dont_write_bytecode = True
    root = Path(__file__).resolve().parent
    os.chdir(root)
    sys.path.insert(0, str(root))
    from vaultsense_v23.tests.checks import selftest
    selftest()
    if args.check:
        return
    lock_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise RuntimeError("An existing server is using this checkout.") from None
    db = prepare(root)
    from database.connection import DB_PATH, engine
    from backend.app import health_check
    if DB_PATH != db:
        raise RuntimeError("Unexpected database location")
    health = health_check()
    engine.dispose()
    if not isinstance(health, dict) or health.get("status") != "HEALTHY" or not health.get("foreign_keys"):
        raise RuntimeError("Base schema verification failed.")
    import uvicorn
    from vaultsense_v23 import api as api_module

    api_module.WEB = root / NAME / "web"
    import http.client
    import secrets
    import threading
    import time

    from vaultsense_v23 import guard, store
    from vaultsense_v23.api import make_app
    from vaultsense_v23.monitor import Monitor

    with bind() as sock:
        port = sock.getsockname()[1]
        dest = store.provision(DB_PATH, root / "sandbox/backups")
        print(
            "[OK] Verified backup: " + str(dest)
            if dest
            else "[OK] Existing extension tables verified. No new migration."
        )
        feeds = root / "sandbox" / "feeds"
        if not feeds.exists() and not feeds.is_symlink():
            feeds.mkdir(mode=0o700)
        ep = store.register(DB_PATH)
        monitor = Monitor(root, DB_PATH, ep)
        monitor.trace22.enabled = not args.app_only
        try:
            monitor.start()
            print("[OK] Local endpoint registered. Monitor:", monitor.status["mode"])
            with monitor.lock, store.db(DB_PATH, True) as c:
                readiness = guard.verify(monitor, c, True)
            print("[CHECK] Current protected versions:", readiness["result"])
            if monitor.status["issues"]:
                print("[REVIEW] Incomplete scan:", monitor.status["issues"])
            code = secrets.token_urlsafe(16)
            print(
                "[OK] Payroll exercise, case review, encryption and restore checks passed in an isolated lab."
            )
            print(
                "[INFO] Protected sandbox versions are encrypted locally. Preserve sandbox/backups/vault10/master.key privately."
            )
            print(
                "[OK] Offline PDF text reader and watermark self-test passed. Use Live monitor for optional OCR."
            )
            print(
                "[OK] VaultSense X 2.3 · Open Risk center → Response for the drill or Recovery to check restored copies."
            )
            modes = {
                "KERNEL": "Linux file events",
                "HANDLE": "Possible writers from open handles",
                "MOVES": "Move pairs only",
                "APP": "Console actions only",
            }
            sensor = monitor.trace22.status()
            print(
                "[INFO] Local evidence:",
                modes[sensor["mode"]],
                "· Scope: sandbox/protected + sandbox/external",
            )
            if sensor["warning"]:
                print("[REVIEW]", sensor["warning"])
            app = make_app(monitor, port, code, health_check)
            cfg = uvicorn.Config(
                app,
                host="127.0.0.1",
                port=port,
                log_level="warning",
                access_log=False,
                proxy_headers=False,
                ws="none",
                lifespan="off",
                server_header=False,
            )
            server = uvicorn.Server(cfg)

            def verify():
                nonlocal code
                for _ in range(60):
                    if not server.started:
                        time.sleep(0.1)
                        continue
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
                    try:
                        conn.request("GET", "/api/health")
                        response = conn.getresponse()
                        if response.status == 200 and json.loads(response.read()).get(
                            "extension_ready"
                        ):
                            print(
                                f"[OK] Local HTTP health check passed on port {port}."
                            )
                            print(
                                f"\n  Open in Kali Firefox    http://127.0.0.1:{port}/"
                            )
                            print(
                                "  Stop copying output here. Sign in using the next line only in Kali Firefox."
                            )
                            print("  PRIVATE sign-in code   ", code)
                            code = None
                            print("  One use within 10 minutes. Never share this code.")
                            print(
                                "  Press Enter here for a fresh code. Ctrl+C stops the monitor.\n",
                                flush=True,
                            )
                            terminal_codes(app, server)
                            return
                    except (OSError, ValueError, http.client.HTTPException):
                        pass
                    finally:
                        conn.close()
                    time.sleep(0.1)
                print(
                    "[STOP] Local health check failed. No sign-in code issued.",
                    flush=True,
                )
                server.should_exit = True

            thread = threading.Thread(target=verify, daemon=True)
            thread.start()
            server.run(sockets=[sock])
        finally:
            monitor.stop()
            engine.dispose()
            print("Local monitor stopped.")
    os.close(lock_fd)


if __name__ == "__main__":
    try:
        launch()
    except KeyboardInterrupt:
        pass
    except (OSError, RuntimeError, ValueError, ImportError, zipfile.BadZipFile) as exc:
        print("[STOP]", type(exc).__name__, str(exc), file=sys.stderr)
        sys.exit(1)
