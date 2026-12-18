"""Bind console receipts, paired local moves and Linux observations to one revision."""

import hmac
import json
import os

from . import secure, store

TABLE = "v22_trace"
COLUMNS = ["event_id", "proof", "seal"]
BIND = (
    "id",
    "fid",
    "path",
    "stamp",
    "kind",
    "digest",
    "prior",
    "label",
    "host",
    "trigger",
)


def exists(c):
    names = {
        r[0]
        for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'v22_*'"
        )
    }
    rev = c.execute("SELECT value FROM vsx_meta WHERE name='suite22'").fetchone()
    if not names and not rev:
        return False
    if (
        not rev
        or rev[0] != "2.2.0"
        or names != {TABLE}
        or [r[1] for r in c.execute("PRAGMA table_info(v22_trace)")] != COLUMNS
    ):
        raise RuntimeError("Unexpected v2.2 evidence schema. No changes made.")
    return True


def install(c):
    if not exists(c):
        c.execute("""CREATE TABLE v22_trace(event_id INTEGER PRIMARY KEY REFERENCES file_events(id),
                    proof TEXT NOT NULL,seal TEXT NOT NULL)""")
        c.execute("INSERT INTO vsx_meta VALUES('suite22','2.2.0')")
        exists(c)


def seal(key, endpoint, event, value):
    binding = [endpoint, *(event[k] for k in BIND), value]
    return hmac.digest(key, secure.encode(binding), "sha256").hex()


def _receipt(c, path, digest, proof, kind):
    action = proof["action"]
    if action == "TRANSFER" and kind == "CREATED":
        return c.execute(
            """SELECT 1 FROM v10_transfers WHERE id=? AND state='APPROVED'
                         AND destination=? AND digest=? AND source=? AND requester=? AND decision=?""",
            (
                proof["ref"],
                path,
                digest,
                proof["source"],
                proof["requester"],
                proof["account"],
            ),
        ).fetchone()
    if action == "DECOY" and kind == "CREATED":
        return c.execute(
            "SELECT 1 FROM v10_decoys WHERE path=? AND digest=?", (path, digest)
        ).fetchone()
    if action == "ISOLATE" and kind == "DELETED":
        return c.execute(
            "SELECT 1 FROM v10_holds WHERE id=? AND source=? AND digest=? AND status='HELD'",
            (proof["ref"], path, digest),
        ).fetchone()
    return False


def _validated_moves(recent, m, found):
    for _, path, stamp, p in recent:
        if p["method"] != "MOVE":
            continue
        source = p["source"]
        before, after = m.cache.get(source), found.get(path)
        if (
            before
            and after
            and source not in found
            and before.digest == after.digest
            and before.stamp[:2] == after.stamp[:2]
            and after.stamp == stamp
        ):
            yield p


def save(c, m, after, found, trigger):
    if trigger == "STARTUP" or not m.status["last_scan"]:
        return
    recent = m.trace22.recent()
    if not recent:
        return
    events = store.rows(
        c,
        """SELECT e.id,e.file_id AS fid,e.source_path AS path,e.event_type AS kind,
            e.observed_at AS stamp,v.sha256 AS digest,v.prior_sha256 AS prior,v.classification AS label,h.host,h.trigger
            FROM file_events e JOIN vsx_evidence v ON v.event_id=e.id
            JOIN v21_events h ON h.eid=e.id JOIN protected_files f ON f.id=e.file_id
            WHERE e.id>? AND e.data_source='SANDBOX' AND f.endpoint_id=?""",
        (after, m.endpoint),
    )
    if not events:
        return
    # The same path, inode, timestamps, mode, owner and byte count must still match.
    moves = {}
    for p in _validated_moves(recent, m, found):
        for name in (p["source"], p["destination"]):
            moves[name] = p
    key = None
    for ev in events:
        path, kind, digest = ev["path"], ev["kind"], ev["digest"]
        if kind not in ("CREATED", "MODIFIED", "DELETED"):
            continue
        if kind == "MODIFIED" and ev["prior"] == digest:
            continue
        obj = m.cache.get(path) if kind == "DELETED" else found.get(path)
        if not obj or obj.digest != digest:
            continue
        item = dict(console=None, linux=[], movement=moves.get(path), excess=False)
        people = {}
        for _, name, stamp, p in recent:
            if path != name or stamp != obj.stamp:
                continue
            if p["method"] == "APP":
                if p["digest"] == digest and _receipt(c, path, digest, p, kind):
                    item["console"] = p
            elif kind != "DELETED" and p["method"] in ("WRITE", "CLOSE", "HANDLE"):
                ident = (p["pid"], p["uid"], p["app"])
                if ident not in people or p["method"] == "WRITE":
                    people[ident] = p
        item["linux"] = list(people.values())[:5]
        item["excess"] = len(people) > 5
        if not (item["console"] or item["linux"] or item["movement"]):
            continue
        if key is None:
            key = secure.key(m.path, "evidence22")
        payload = secure.encode(item).decode("ascii")
        c.execute(
            "INSERT INTO v22_trace VALUES(?,?,?)",
            (ev["id"], payload, seal(key, m.endpoint, ev, payload)),
        )


def attach(c, m, events):
    from .live21 import correlate

    if not events:
        return
    records = {
        r[0]: (r[1], r[2])
        for r in c.execute(
            "SELECT event_id,proof,seal FROM v22_trace WHERE event_id IN ("
            + ",".join("?" for _ in events)
            + ")",
            tuple(e["id"] for e in events),
        )
    }
    key = secure.key(m.path, "evidence22") if records else None
    for ev in events:
        ev["observations"] = correlate(c, ev)
        row = records.get(ev["id"])
        facts = dict(console=None, linux=[], movement=None, excess=False)
        state = "UNKNOWN"
        if row:
            text, signature = row
            if (
                isinstance(text, str)
                and isinstance(signature, str)
                and signature.isascii()
                and hmac.compare_digest(seal(key, m.endpoint, ev, text), signature)
            ):
                facts = json.loads(text)
                state = "VERIFIED"
            else:
                state = "MISMATCH"
        ev["trace"] = {**facts, "integrity": state}


def probe(parent):
    """Test actual capture in a separate disposable project, with no forced fallback identity."""
    import subprocess
    import sys
    import tempfile
    import time
    from pathlib import Path

    from . import demo20, live21, service

    if not demo20._LOCK.acquire(False):
        raise ValueError("A temporary lab is already open.")
    try:
        with tempfile.TemporaryDirectory(prefix="vsx-identity-") as td:
            m = demo20.prepare(Path(td).resolve())
            m.probe21 = True
            m.capture22 = parent.trace22.enabled
            m.trace22.enabled = parent.trace22.enabled
            try:
                m.start()
                dest = m.root / "sandbox/protected/field-notes.txt"
                # Keep this known test process alive just long enough to measure observation.
                script = """import os,sys,select
with open(sys.argv[1], 'xb', buffering=0) as f:
    f.write(b'Classification: Public\\nTemporary classroom schedule\\n')
    os.fsync(f.fileno())
    select.select([sys.stdin],[],[],12)
"""
                start = time.monotonic()
                event = None
                with subprocess.Popen(
                    [sys.executable, "-I", "-B", "-c", script, str(dest)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env={},
                ) as proc:
                    try:
                        while time.monotonic() - start < 10 and proc.poll() is None:
                            time.sleep(0.12)
                            with store.db(m.path) as c:
                                rows = live21.activity(c, m.endpoint)
                                if rows:
                                    attach(c, m, rows)
                                    event = rows[0]
                                    break
                    finally:
                        proc.stdin.close()
                        proc.wait(timeout=3)
                if not event:
                    raise ValueError(
                        "The temporary watcher did not observe the file in time. Retry the test."
                    )
                took = round(time.monotonic() - start, 2)
                who = event["trace"]["linux"]
                matched = bool(
                    len(who) == 1
                    and who[0]["pid"] == proc.pid
                    and who[0]["uid"] == os.geteuid()
                    and who[0]["app"]
                    == os.path.basename(os.path.realpath(sys.executable))
                )

                def run(op, role="ADMIN", **fields):
                    return service.work(m, None, "", role, dict(op=op, **fields))

                with secure.actor("training-requester"):
                    # No user credentials or identity claims are imported into this lab.
                    with store.db(m.path, True) as c:
                        c.execute(
                            "INSERT INTO v10_users(username,role,dept,enabled) VALUES('training-requester','ANALYST','Lab',1)"
                        )
                    run(
                        "request",
                        role="ANALYST",
                        id=event["fid"],
                        digest=event["digest"],
                    )
                with store.db(m.path) as c:
                    rid = c.execute(
                        "SELECT id FROM v10_transfers WHERE state='PENDING'"
                    ).fetchone()[0]
                with secure.actor("local-admin"):
                    dst = run("approve", id=rid)["result"]
                with store.db(m.path) as c:
                    rows = live21.activity(c, m.endpoint)
                    attach(c, m, rows)
                copied = next((r for r in rows if r["path"] == dst), None)
                receipt = copied["trace"]["console"] if copied else None
                ok = bool(
                    receipt
                    and receipt["account"] == "local-admin"
                    and receipt["requester"] == "training-requester"
                    and receipt["source"] == event["path"]
                    and receipt["destination"] == dst
                    and copied["digest"] == event["digest"]
                    and copied["trace"]["integrity"] == "VERIFIED"
                )
                return dict(
                    sensor=m.trace22.status(),
                    writer=who[0] if matched else None,
                    seconds=took,
                    operator_ok=ok,
                    host=event["host"],
                    observed=event["stamp"],
                    trigger=event["trigger"],
                    receipt=receipt if ok else None,
                    source=event["path"],
                    destination=dst,
                )
            finally:
                m.stop()
    finally:
        demo20._LOCK.release()
