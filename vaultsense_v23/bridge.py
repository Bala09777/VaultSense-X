"""Opt-in, local-only read adapters. Fixed SQL, fixed source paths and bounded batches."""

import json
import os
import sqlite3
import stat
from pathlib import Path

from . import signals, store


def trusted(root, f):
    try:
        if (
            not f.is_absolute()
            or f.resolve(strict=True) != f
            or not f.is_relative_to(root)
        ):
            return False
        st = f.lstat()
        return (
            stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
        )
    except (RuntimeError, OSError):
        return False


def options(root):
    home = root.parent
    trace = [
        home / n / sub / "alerts.jsonl"
        for n in ("TraceForge", "traceforge", "TraceForge-main", "trace-forge")
        for sub in ("", "output", "reports")
    ]
    cs = [
        home / n / "data/cyber_sentinel_x.db"
        for n in ("cyber-sentinel/cyber-sentinel-x", "cyber-sentinel-x")
    ]

    def choose(key, paths):
        if os.environ.get(key):
            paths = [Path(os.environ[key])]
        return next((p for p in paths if trusted(home, p)), None)

    return choose("VSX_TRACE_PATH", trace), choose("VSX_SENTINEL_DB", cs)


def csx(path):
    con = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.25)
    try:
        con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA trusted_schema=OFF")
        con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1024 * 1024)
        con.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 4096)
        if (
            con.execute(
                "SELECT 1 FROM sqlite_master WHERE name='alerts' AND type='table' AND sql LIKE 'CREATE TABLE %'"
            ).fetchone()
            is None
        ):
            raise ValueError("Expected a local alerts table")
        con.row_factory = sqlite3.Row
        return [
            dict(x)
            for x in con.execute("""SELECT timestamp, severity, title, source_ip, alert_id AS source_id
                               FROM alerts ORDER BY id DESC LIMIT 300""")
        ]
    finally:
        con.close()


def trace(path):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as h:
        if not stat.S_ISREG(os.fstat(h.fileno()).st_mode):
            raise ValueError("Invalid feed")
        start = max(0, os.fstat(h.fileno()).st_size - 262144)
        h.seek(start)
        lines = h.read(262144).splitlines()
    result = []
    for line in lines[int(bool(start)) :][-500:]:
        try:
            result.append(json.loads(line))
        except (ValueError, RecursionError):
            continue
    return result


def pull(m, c):
    if not m.policy["bridge"]:
        for name in signals.NAMES[:2]:
            m.feeds.pop(name, None)
        return
    for name, path, reader in zip(signals.NAMES, options(m.root), (trace, csx)):
        if not path:
            m.feeds[name] = "Source not found · import file or set path"
            continue
        try:
            mark = tuple(
                (p.stat().st_mtime_ns, p.stat().st_size)
                for p in (path, Path(str(path) + "-wal"))
                if p.is_file()
            )
            if m.feed_seen.get(name) == mark and name in m.feeds:
                continue
            items = reader(path)
            added = skipped = 0
            for entry in items:
                try:
                    added += signals.add(c, signals.normalize(name, entry))
                except (TypeError, ValueError, OverflowError):
                    skipped += 1
            if added:
                store.audit(c, "READ_ONLY_SYNC", f"{name} · {added}", actor="system")
            m.feeds[name] = (
                f"Connected · {len(items)} reviewed · {added} new · {skipped} excluded"
            )
            m.feed_seen[name] = mark
        except (OSError, ValueError, sqlite3.Error):
            m.feeds[name] = "Unavailable or unsupported source"
