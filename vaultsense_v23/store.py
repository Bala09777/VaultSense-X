"""Versioned, additive extension to the user's five Step 9 tables."""

import json
import os
import platform
import secrets
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime

from . import secure

BASE = {"protected_files", "file_events", "security_alerts", "endpoints", "audit_logs"}
EXTRA = {"vsx_meta", "vsx_files", "vsx_evidence", "vsx_baselines", "vsx_examples"}
SCHEMA = [
    "CREATE TABLE vsx_meta (name TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE vsx_files (
       file_id INTEGER PRIMARY KEY REFERENCES protected_files(id), present INTEGER NOT NULL CHECK(present IN(0,1)),
       mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL, reasons TEXT NOT NULL,
       origin TEXT NOT NULL CHECK(origin IN('SIMULATED','SANDBOX')))""",
    """CREATE TABLE vsx_evidence (
       event_id INTEGER PRIMARY KEY REFERENCES file_events(id), sha256 TEXT NOT NULL, prior_sha256 TEXT,
       classification TEXT NOT NULL, reasons TEXT NOT NULL, mode INTEGER NOT NULL,
       detail TEXT NOT NULL)""",
    """CREATE TABLE vsx_baselines (
       id INTEGER PRIMARY KEY, endpoint_id INTEGER NOT NULL REFERENCES endpoints(id),
       captured TEXT NOT NULL, snapshot TEXT NOT NULL)""",
    "CREATE TABLE vsx_examples (file_path TEXT PRIMARY KEY, sha256 TEXT NOT NULL)",
    "CREATE INDEX vsx_event_origin ON file_events(data_source,observed_at)",
]


def now():
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def db(path, write=False):
    if not path.is_file() or path.is_symlink():
        raise OSError("The project database is missing or unsafe")
    mode = "rw" if write else "ro"
    con = sqlite3.connect(
        path.as_uri() + "?mode=" + mode, uri=True, timeout=5, isolation_level=None
    )
    try:
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield con
        if write and secure.active(con):
            secure.seal(con, path)
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


def rows(con, sql, params=()):
    return [dict(r) for r in con.execute(sql, params)]


def audit(con, action, target, result="SUCCESS", actor=None):
    actor = actor or secure.operator.get()
    con.execute(
        "INSERT INTO audit_logs(actor,action,target,result) VALUES (?,?,?,?)",
        (actor, action, target, result),
    )


def check(con):
    if con.execute("PRAGMA user_version").fetchone()[0] != 1:
        raise RuntimeError("Step 9 schema v1 is required")
    names = {
        r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if not BASE <= names:
        raise RuntimeError("Missing Step 9 tables")
    if (
        con.execute("PRAGMA quick_check").fetchone()[0] != "ok"
        or con.execute("PRAGMA foreign_key_check").fetchone()
    ):
        raise RuntimeError("Database check failed")
    if EXTRA & names:
        if (
            not EXTRA <= names
            or not con.execute(
                "SELECT 1 FROM vsx_meta WHERE name='revision' AND value='2'"
            ).fetchone()
        ):
            raise RuntimeError("Unrecognized extension schema. Nothing migrated.")
        return True
    return False


def backup(path, folder):
    if folder.is_symlink() or not folder.is_dir():
        raise RuntimeError("Unsafe or missing backup folder")
    name = (
        "before-vsx23-"
        + datetime.now(UTC).strftime("%Y%m%d-%H%M%S-")
        + secrets.token_hex(4)
        + ".db"
    )
    dest = folder / name
    fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    with db(path) as src:
        target = sqlite3.connect(dest)
        try:
            src.backup(target)
            check(target)
        finally:
            target.close()
    return dest


def provision(path, folder):
    from . import evidence15, guard, response20, live21, trace22, response23

    with db(path) as c:
        installed = check(c)
        existing = installed and secure.check(c, path)
        complete = existing and guard.exists(c)
        if (
            complete
            and c.execute(
                "SELECT 1 FROM sqlite_master WHERE name='v15_evidence' AND type='table'"
            ).fetchone()
        ):
            c.execute("SELECT cid,digest,pdf FROM v15_evidence LIMIT 0")
            if (
                response20.exists(c)
                and live21.exists(c)
                and trace22.exists(c)
                and response23.exists(c)
            ):
                return None
    dest = backup(path, folder)
    with db(path, True) as c:
        if check(c) != installed:
            raise RuntimeError("Concurrent setup detected")
        c.execute(evidence15.TABLE)
        if complete:
            if not secure.check(c, path) or not guard.exists(c):
                raise RuntimeError("Unexpected schema during upgrade")
            response20.install(c)
            live21.install(c)
            trace22.install(c)
            response23.install(c)
            audit(c, "EXTENSION_INSTALLED", "2.3.0-local-lab", actor="system")
            check(c)
            return dest
        if not installed:
            for sql in SCHEMA:
                c.execute(sql)
            c.executemany(
                "INSERT INTO vsx_meta VALUES (?,?)",
                [("revision", "2"), ("key", "vsx-" + uuid.uuid4().hex)],
            )
        if existing:
            if not secure.check(c, path) or guard.exists(c):
                raise RuntimeError("Unexpected schema during upgrade")
        else:
            secure.migrate(c, path)
        guard.install(c)
        response20.install(c)
        live21.install(c)
        trace22.install(c)
        response23.install(c)
        audit(c, "EXTENSION_INSTALLED", "2.3.0-local-lab", actor="system")
        check(c)
        secure.check(c, path)
    return dest


def register(path):
    with db(path, True) as c:
        key = c.execute("SELECT value FROM vsx_meta WHERE name='key'").fetchone()[0]
        c.execute(
            """INSERT INTO endpoints(device_key,hostname,operating_system,last_seen,status)
          VALUES(?,?,?,CURRENT_TIMESTAMP,'ONLINE') ON CONFLICT(device_key) DO UPDATE SET
          hostname=excluded.hostname, operating_system=excluded.operating_system,
          last_seen=CURRENT_TIMESTAMP, status='ONLINE'""",
            (
                key,
                platform.node() or "Unknown",
                platform.system() + " " + platform.release(),
            ),
        )
        endpoint = c.execute(
            "SELECT id FROM endpoints WHERE device_key=?", (key,)
        ).fetchone()[0]
        audit(c, "MONITOR_STARTED", "endpoint:" + str(endpoint), actor="system")
    return endpoint


def close_endpoint(path, endpoint):
    with db(path, True) as c:
        c.execute(
            "UPDATE endpoints SET status='OFFLINE',last_seen=CURRENT_TIMESTAMP WHERE id=?",
            (endpoint,),
        )
        audit(c, "MONITOR_STOPPED", "endpoint:" + str(endpoint), actor="system")


FILES_SQL = """SELECT f.id,f.file_path,f.file_size,f.sha256,f.classification,f.last_scanned,
     x.present,x.mode,x.uid,x.gid,x.reasons,x.origin
     FROM protected_files f JOIN vsx_files x ON f.id=x.file_id WHERE f.endpoint_id=? """


def files(c, endpoint):
    data = rows(c, FILES_SQL + " AND x.present=1 ORDER BY f.file_path", (endpoint,))
    for row in data:
        row["reasons"] = json.loads(row["reasons"])
    return data


def baseline_items(inventory):
    return {
        r["file_path"]: {
            k: r[k] for k in ("sha256", "mode", "uid", "gid", "classification")
        }
        for r in inventory
        if r["file_path"].startswith("protected/") and r["origin"] == "SANDBOX"
    }


def compare(previous, current):
    changes = []
    for name in sorted(set(previous) | set(current)):
        before = previous.get(name)
        after = current.get(name)
        reasons = []
        if not after:
            reasons.append("Missing")
        elif not before:
            reasons.append("New file")
        else:
            if before["sha256"] != after["sha256"]:
                reasons.append("Content changed")
            if before["mode"] != after["mode"]:
                reasons.append(
                    "Mode bits added"
                    if after["mode"] & ~before["mode"]
                    else "Mode bits removed"
                )
            if any(before[k] != after[k] for k in ("uid", "gid")):
                reasons.append("Owner or group changed")
        if reasons:
            changes.append(
                {"path": name, "before": before, "after": after, "reasons": reasons}
            )
    return changes


def recovery(c, endpoint, inventory, incomplete, base_id=None):
    options = rows(
        c,
        "SELECT id,captured FROM vsx_baselines WHERE endpoint_id=? ORDER BY id DESC",
        (endpoint,),
    )
    current = baseline_items(inventory)
    result = {
        "options": options,
        "available": len(current),
        "selected": None,
        "changes": [],
        "state": "NO BASELINE",
    }
    if not options:
        return result
    selected = base_id or options[0]["id"]
    saved = c.execute(
        "SELECT id,captured,snapshot FROM vsx_baselines WHERE endpoint_id=? AND id=?",
        (endpoint, selected),
    ).fetchone()
    if saved is None:
        raise ValueError("Baseline not found")
    before = json.loads(saved["snapshot"])
    result.update(selected=selected, captured=saved["captured"], count=len(before))
    if incomplete:
        result["state"] = "INCOMPLETE"
    else:
        result["changes"] = compare(before, current)
        result["state"] = "REVIEW" if result["changes"] else "NO DRIFT"
    return result
