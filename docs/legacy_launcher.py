"""Execute with the existing project .venv/bin/python -I -B VSX_Kali_v23.zip."""

import argparse
import fcntl
import hashlib
import json
import os
import shutil
import socket
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

NAME = "vaultsense_v23"


def check_root(root):
    if Path(sys.prefix).name != ".venv" or sys.prefix == sys.base_prefix:
        raise RuntimeError("Use the .venv/bin/python inside the Step 10 project.")
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Run the ZIP inside Kali Linux.")
    for name in (
        "backend",
        "database",
        "sandbox",
        "sandbox/protected",
        "sandbox/external",
        "sandbox/backups",
    ):
        p = root / name
        if p.is_symlink() or not p.is_dir() or p.resolve() != p:
            raise RuntimeError("Expected the real project folder " + name)
    for name in (
        "backend/app.py",
        "database/connection.py",
        "database/models.py",
        "database/vaultsense.db",
    ):
        p = root / name
        if p.is_symlink() or not p.is_file() or p.stat().st_nlink != 1:
            raise RuntimeError("Missing or linked Step 10 file: " + name)


def unpack(root, archive, check=False):
    """Stage and validate a fresh private folder. Reuse identical releases only."""
    target = root / NAME
    with zipfile.ZipFile(archive) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        paths = bundle.namelist()
        if (
            not manifest
            or len(paths) != len(set(paths))
            or set(manifest) != {n for n in paths if n.startswith(NAME + "/")}
        ):
            raise RuntimeError("Incomplete or ambiguous package manifest")
        files = {}
        for name, digest in manifest.items():
            parts = PurePosixPath(name).parts
            if len(parts) < 2 or parts[0] != NAME or ".." in parts or "\\" in name:
                raise RuntimeError("Unexpected archive path")
            data = bundle.read(name)
            if hashlib.sha256(data).hexdigest() != digest:
                raise RuntimeError("Damaged archive. Download again.")
            if name.endswith(".py"):
                compile(data, name, "exec")
            files[Path(*parts[1:])] = data
    if target.is_symlink():
        raise RuntimeError("Unexpected link in destination")
    if target.exists():
        for rel, data in files.items():
            p = target / rel
            if p.resolve() != p or not p.is_file() or p.read_bytes() != data:
                raise RuntimeError(
                    "Existing extension differs. No files replaced: " + str(rel)
                )
        print("[OK] Existing v2.3.0 verified. No source files replaced.")
        return
    if check:
        return
    stage = Path(tempfile.mkdtemp(prefix=".vsx-staging-", dir=root))
    try:
        for rel, data in files.items():
            file = stage / rel
            file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with file.open("xb") as stream:
                stream.write(data)
        if target.exists() or target.is_symlink():
            raise RuntimeError("Destination appeared during installation")
        stage.rename(target)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    print("[OK] New extension:", target)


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


def rollback(root):
    previous = root / "VSX_Kali_v22.zip"
    expected = "560410769e02a8c3ffcce8558b7dd83780fffce0fbc399e3cc6851f1263e6b54"
    if (
        previous.is_symlink()
        or not previous.is_file()
        or previous.stat().st_size != 5957060
        or hashlib.sha256(previous.read_bytes()).hexdigest() != expected
    ):
        raise RuntimeError(
            "Local verified v2.2 ZIP missing or changed. No project files replaced."
        )
    print(
        "[OK] Launching verified v2.2. Database, key and v2.3 retained. New v2.3 features will be inactive.",
        flush=True,
    )
    os.execv(sys.executable, [sys.executable, "-I", "-B", str(previous)])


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
    opts = argparse.ArgumentParser(description="VaultSense X 2.3 · local lab")
    actions = opts.add_mutually_exclusive_group()
    actions.add_argument(
        "--rollback",
        action="store_true",
        help="Run the verified local v2.2 ZIP, keeping database and backups",
    )
    actions.add_argument(
        "--check", action="store_true", help="Run preflight and isolated tests only"
    )
    opts.add_argument(
        "--app-only",
        action="store_true",
        help="Disable local Linux process and move collection",
    )
    args = opts.parse_args()
    sys.dont_write_bytecode = True
    os.umask(0o077)
    root = Path(sys.prefix).resolve().parent
    archive = Path(sys.argv[0]).resolve()
    check_root(root)
    lock_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise RuntimeError(
            "A VaultSense X session is already using this project. Stop it in its own terminal with Ctrl+C, then retry."
        ) from None
    if args.rollback:
        rollback(root)
    sys.path.insert(0, str(root))
    os.chdir(root)
    from backend.app import health_check
    from database.connection import DB_PATH, engine

    if DB_PATH != root / "database/vaultsense.db":
        raise RuntimeError("Unexpected project database path")
    health = health_check()
    if not isinstance(health, dict) or not (
        health.get("status") == "HEALTHY"
        and health.get("schema_version") == 1
        and health.get("tables_verified") == 5
        and health.get("foreign_keys")
    ):
        raise RuntimeError("Step 10 check failed. No migration performed.")
    engine.dispose()
    print("[OK] Existing backend, database and five Step 9 tables")
    import uvicorn

    if str(archive) in sys.path:
        sys.path.remove(str(archive))
    sys.path.insert(0, str(archive))
    from vaultsense_v23.tests.checks import selftest

    unpack(root, archive, check=True)
    selftest()
    if args.check:
        return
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
        unpack(root, archive)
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
