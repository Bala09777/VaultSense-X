"""Standalone Python 3.10+ signed inventory exporter for a single authorized test folder.
No installation, network connection, persistence or privilege elevation. Files are not sent.
Run with --help. Paste the one-time displayed pairing secret only into this program.
"""

import argparse
import getpass
import hashlib
import hmac
import json
import os
import platform
import re
import stat
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


def packed(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")
    ).encode()


def snapshot(directory, host, key, removable=False):
    latest = []
    total = 0
    skip = 0
    for n, f in enumerate(directory.iterdir()):
        if n >= 300:
            skip += 1
            break
        s = f.lstat()
        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_nlink != 1
            or s.st_size > 4194304
            or total + s.st_size > 67108864
        ):
            skip += 1
            continue
        with f.open("rb") as h:
            if not os.path.samestat(os.fstat(h.fileno()), s):
                skip += 1
                continue
            raw = h.read(4194305)
            t = os.fstat(h.fileno())
        if s.st_size != len(raw) or s.st_mtime_ns != t.st_mtime_ns:
            skip += 1
            continue
        total += len(raw)
        latest.append(
            [
                hmac.new(
                    key, f.name.encode("utf-8", "replace"), hashlib.sha256
                ).hexdigest()[:24],
                hashlib.sha256(raw).hexdigest(),
            ]
        )
    out = dict(
        host=host,
        os=platform.system(),
        stamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        seq=time.time_ns(),
        items=latest,
        skipped=skip,
        media="removable" if removable else "folder",
    )
    return {
        "snapshot": out,
        "mac": hmac.new(key, packed(out), hashlib.sha256).hexdigest(),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--folder", type=Path, required=True)
    p.add_argument("--host", required=True, help="Paired endpoint name")
    p.add_argument(
        "--output",
        type=Path,
        required=True,
        help="New JSON file outside the monitored folder",
    )
    p.add_argument(
        "--watch",
        type=int,
        metavar="SECONDS",
        help="Refresh this signed output while the program is open (minimum 30 seconds)",
    )
    p.add_argument(
        "--removable",
        action="store_true",
        help="Label an explicitly selected removable folder",
    )
    a = p.parse_args()
    if (
        not re.fullmatch(r"[A-Za-z0-9._-]{1,48}", a.host)
        or a.folder.is_symlink()
        or not a.folder.is_dir()
    ):
        p.error("Invalid host or folder")
    if a.output.resolve().is_relative_to(a.folder.resolve()):
        p.error("Use a separate output directory")
    if a.watch is not None and a.watch < 30:
        p.error("Minimum refresh interval is 30 seconds")
    key = bytes.fromhex(getpass.getpass("Pairing secret (hidden): ").strip())
    if len(key) != 32:
        p.error("Expected a 64-character hexadecimal key")
    os.umask(0o077)
    body = snapshot(a.folder, a.host, key, a.removable)
    with a.output.open("xb") as f:
        f.write(packed(body))
    if a.watch:
        print("Watching selected folder only. Press Ctrl+C to stop.", flush=True)
        try:
            while True:
                time.sleep(a.watch)
                if a.folder.is_symlink() or not a.folder.is_dir():
                    raise OSError("Selected directory unavailable")
                if (
                    a.output.is_symlink()
                    or a.output.stat().st_size > 262144
                    or a.output.read_bytes() != packed(body)
                ):
                    raise OSError("Output changed. Stopping without replacing it.")
                new = snapshot(a.folder, a.host, key, a.removable)
                handle, temp = tempfile.mkstemp(dir=a.output.parent)
                try:
                    with os.fdopen(handle, "wb") as f:
                        f.write(packed(new))
                    os.replace(temp, a.output)
                finally:
                    if os.path.exists(temp):
                        os.unlink(temp)
                body = new
        except KeyboardInterrupt:
            print("Stopped.")
        return
    print(
        "Signed snapshot saved.",
        len(body["snapshot"]["items"]),
        "files.",
        body["snapshot"]["skipped"],
        "skipped.",
    )


if __name__ == "__main__":
    main()
