"""Scan provenance, conservative audit matches, exact feedback and recovery tests."""

import hashlib
import time
from . import guard, secure, store, delivery, recovery11, trace22

TABLES = {
    "v21_runs": "id INTEGER PRIMARY KEY,endpoint INTEGER,stamp TEXT,trigger TEXT,seen INTEGER,changes INTEGER,examples INTEGER,alerts INTEGER,partial INTEGER,elapsed INTEGER",
    "v21_events": "eid INTEGER PRIMARY KEY REFERENCES file_events(id),trigger TEXT,host TEXT",
    "v21_feedback": "fid INTEGER,rule TEXT,digest TEXT,choice TEXT,aid INTEGER,actor TEXT,stamp TEXT,PRIMARY KEY(fid,rule,digest)",
    "v21_attempts": "id INTEGER PRIMARY KEY,kind TEXT,job INTEGER,channel TEXT,priority TEXT,stamp TEXT,status TEXT,subject INTEGER",
    "v21_ocr": "fid INTEGER,digest TEXT,page INTEGER,policy TEXT,stamp TEXT,label TEXT,reasons TEXT,PRIMARY KEY(fid,digest,page,policy)",
    "v21_drills": "id INTEGER PRIMARY KEY,endpoint INTEGER,stamp TEXT,origin TEXT,state TEXT,files INTEGER,detail TEXT",
}


def exists(c):
    names = {
        r[0]
        for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'v21_*'"
        )
    }
    rev = c.execute("SELECT value FROM vsx_meta WHERE name='suite21'").fetchone()
    if not names and not rev:
        return False
    if not rev or rev[0] != "2.1.0" or not TABLES.keys() <= names:
        raise RuntimeError("Incomplete v2.1 extension. No changes made.")
    for t, ddl in TABLES.items():
        cols = [x[1] for x in c.execute("PRAGMA table_info(" + t + ")")]
        if cols != [s.split()[0] for s in ddl.split(",PRIMARY KEY")[0].split(",")]:
            raise RuntimeError("Unexpected v2.1 table layout. No changes made.")
    return True


def install(c):
    if exists(c):
        return
    for name, ddl in TABLES.items():
        c.execute(f"CREATE TABLE {name} ({ddl})")
    c.execute("CREATE INDEX v21_sha ON vsx_evidence(sha256,event_id)")
    c.execute("CREATE INDEX v21_time ON v10_signals(source,host,stamp)")
    c.execute("CREATE INDEX v21_file ON file_events(file_id,data_source,id)")
    c.execute("CREATE INDEX v21_limit ON v21_attempts(channel,stamp)")
    c.execute("CREATE INDEX v21_job ON v21_attempts(kind,job,channel)")
    c.execute("INSERT INTO vsx_meta VALUES('suite21','2.1.0')")
    c.execute("INSERT INTO vsx_meta VALUES('drill_days21','1')")
    exists(c)


def record(c, m, after, trigger, seen, partial, start):
    if getattr(m, "isolated20", False) and not getattr(m, "probe21", False):
        return
    extra, events = c.execute(
        """SELECT count(*) FILTER (WHERE data_source='SIMULATED'),
      count(*) FILTER (WHERE data_source='SANDBOX') FROM file_events WHERE id>?""",
        (after,),
    ).fetchone()
    if (
        not events
        and not extra
        and trigger in ("WATCH", "POLL", "ACTION")
        and not partial
    ):
        return
    if events:
        c.execute(
            """INSERT INTO v21_events(eid,trigger,host)
        SELECT e.id,?,d.hostname FROM file_events e JOIN protected_files f ON f.id=e.file_id
        JOIN endpoints d ON d.id=f.endpoint_id WHERE e.id>? AND d.id=? AND e.data_source='SANDBOX'""",
            (trigger, after, m.endpoint),
        )
    alerts = (
        c.execute(
            """SELECT COUNT(*) FROM file_events e JOIN security_alerts a ON a.event_id=e.id
                      WHERE e.id>? AND e.data_source='SANDBOX'""",
            (after,),
        ).fetchone()[0]
        if events
        else 0
    )
    c.execute(
        """INSERT INTO v21_runs(endpoint,stamp,trigger,seen,changes,examples,alerts,partial,elapsed)
    VALUES(?,CURRENT_TIMESTAMP,?,?,?,?,?,?,?)""",
        (
            m.endpoint,
            trigger,
            seen,
            events,
            extra,
            alerts,
            int(partial),
            round(1000 * (time.monotonic() - start)),
        ),
    )
    c.execute("DELETE FROM v21_runs WHERE id<=(SELECT max(id)-200 FROM v21_runs)")


def recent_auto(c, m):
    return c.execute(
        """SELECT count(*) FROM file_events e JOIN v21_events h ON h.eid=e.id
    JOIN protected_files f ON e.file_id=f.id WHERE f.endpoint_id=? AND e.data_source='SANDBOX'
    AND e.observed_at BETWEEN datetime('now','-10 minutes') AND CURRENT_TIMESTAMP AND h.trigger IN ('WATCH','POLL')""",
        (m.endpoint,),
    ).fetchone()[0]


def pulse(c, m, after):
    latest = c.execute("SELECT COALESCE(max(id),0) FROM security_alerts").fetchone()[0]
    counts = dict(
        c.execute(
            """SELECT a.severity,count(DISTINCT e.id) FROM security_alerts a
     JOIN file_events e ON e.id=a.event_id JOIN protected_files f ON f.id=e.file_id
     WHERE a.id>? AND e.data_source='SANDBOX' AND f.endpoint_id=? AND a.status IN ('OPEN','INVESTIGATING')
     AND a.severity IN ('HIGH','CRITICAL') GROUP BY a.severity""",
            (after, m.endpoint),
        )
    )
    return {
        "cursor": latest,
        "high": counts.get("HIGH", 0),
        "critical": counts.get("CRITICAL", 0),
    }


def feedback(c, m, aid, choice):
    if choice not in ("EXPECTED", "FALSE_POSITIVE", "CONFIRMED", "RESET"):
        raise ValueError("Choose a review outcome")
    a = c.execute(
        """SELECT e.file_id,a.rule_id,v.sha256 FROM security_alerts a JOIN file_events e ON e.id=a.event_id
        JOIN protected_files f ON f.id=e.file_id JOIN vsx_evidence v ON v.event_id=e.id
        WHERE a.id=? AND f.endpoint_id=? AND e.data_source='SANDBOX'""",
        (aid, m.endpoint),
    ).fetchone()
    if not a:
        raise ValueError("Select a finding in My sandbox")
    if choice == "RESET":
        c.execute(
            "DELETE FROM v21_feedback WHERE fid=? AND rule=? AND digest=?", tuple(a)
        )
    else:
        c.execute(
            "INSERT OR REPLACE INTO v21_feedback VALUES(?,?,?,?,?,?,CURRENT_TIMESTAMP)",
            (*a, choice, aid, secure.operator.get()),
        )
    store.audit(c, "FEEDBACK_" + choice, "Finding #" + str(aid))
    return {"result": "Review updated. Alerts and responses are unchanged."}


def activity(c, ep, fid=0):
    where = " AND e.file_id=?" if fid else ""
    items = store.rows(
        c,
        """SELECT e.id,e.observed_at AS stamp,e.file_id AS fid,e.source_path AS path,
    e.event_type AS kind,v.sha256 AS digest,v.prior_sha256 AS prior,v.classification AS label,
    coalesce(h.trigger,'UNKNOWN') AS trigger,h.host FROM file_events e JOIN protected_files f ON f.id=e.file_id
    JOIN vsx_evidence v ON v.event_id=e.id LEFT JOIN v21_events h ON h.eid=e.id
    WHERE e.data_source='SANDBOX' AND f.endpoint_id=?"""
        + where
        + " ORDER BY e.id DESC LIMIT 60",
        (ep, fid) if fid else (ep,),
    )
    if not items:
        return items
    index = {i["id"]: i for i in items}
    for i in items:
        i["rules"] = []
    for r in store.rows(
        c,
        """SELECT a.id,a.event_id AS eid,a.rule_id AS rule,a.severity,a.title,a.status,l.cid,
     b.choice,b.actor,b.stamp AS reviewed,b.aid AS original FROM security_alerts a JOIN file_events e ON e.id=a.event_id
     JOIN vsx_evidence v ON v.event_id=e.id LEFT JOIN v10_links l ON l.aid=a.id
     LEFT JOIN v21_feedback b ON b.fid=e.file_id AND b.rule=a.rule_id AND b.digest=v.sha256
     WHERE a.event_id IN ("""
        + ",".join("?" for i in items)
        + ") ORDER BY a.id",
        tuple(index),
    ):
        index[r["eid"]]["rules"].append(r)
    return items


def correlate(c, ev):
    if not ev["host"]:
        return []
    key = hashlib.sha256(ev["path"].encode()).hexdigest()
    return store.rows(
        c,
        """SELECT DISTINCT stamp,actor,process,kind,
      CASE WHEN path_id=? AND digest=? THEN 'Path and SHA-256' WHEN path_id=? THEN 'Path' ELSE 'SHA-256' END AS basis
      FROM v10_signals WHERE source='Endpoint audit' AND host=? AND stamp BETWEEN datetime(?,'-10 seconds') AND datetime(?,'+10 seconds')
      AND (actor<>'' OR process<>'') AND (path_id=? OR digest=?) AND (path_id='' OR path_id=?) AND (digest='' OR digest=?)
      ORDER BY stamp DESC LIMIT 5""",
        (
            key,
            ev["digest"],
            key,
            ev["host"],
            ev["stamp"],
            ev["stamp"],
            key,
            ev["digest"],
            key,
            ev["digest"],
        ),
    )


def journey(c, m, fid):
    events = activity(c, m.endpoint, fid)
    if not events:
        raise ValueError("No sandbox events for this file")
    trace22.attach(c, m, events)
    hashes = list({ev["digest"] for ev in events if ev["digest"]})
    others = (
        store.rows(
            c,
            """SELECT e.source_path AS path,e.observed_at AS stamp,e.event_type AS kind,e.file_id AS fid,
      v.sha256 AS digest FROM vsx_evidence v JOIN file_events e ON e.id=v.event_id
      JOIN protected_files f ON f.id=e.file_id WHERE f.endpoint_id=? AND e.data_source='SANDBOX'
      AND e.file_id<>? AND v.sha256 IN ("""
            + ",".join("?" for _ in hashes)
            + ") ORDER BY e.id DESC LIMIT 20",
            (m.endpoint, fid, *hashes),
        )
        if hashes
        else []
    )
    # Only explicit transfer receipts can identify a VaultSense request or decision.
    receipts = (
        store.rows(
            c,
            """SELECT t.id,t.stamp,t.source,t.destination,t.digest,t.requester,t.decision,t.state
      FROM v10_transfers t JOIN protected_files f ON f.id=t.fid WHERE f.endpoint_id=?
      AND (t.fid=? OR t.destination=?) AND t.digest IN ("""
            + ",".join("?" for _ in hashes)
            + ") ORDER BY t.id DESC LIMIT 20",
            (m.endpoint, fid, events[0]["path"], *hashes),
        )
        if hashes
        else []
    )
    return {"events": events, "matches": others, "fid": fid, "transfers": receipts}


def schedule(c, days):
    if type(days) is not int or days not in (0, 1, 7):
        raise ValueError("Choose daily, weekly or off")
    c.execute("UPDATE vsx_meta SET value=? WHERE name='drill_days21'", (str(days),))
    store.audit(c, "RECOVERY_SCHEDULE", f"{days} days")
    return {"result": "Schedule saved"}


def plan(c, m):
    days = int(
        c.execute("SELECT value FROM vsx_meta WHERE name='drill_days21'").fetchone()[0]
    )
    latest = c.execute(
        "SELECT stamp FROM v21_drills WHERE endpoint=? ORDER BY id DESC LIMIT 1",
        (m.endpoint,),
    ).fetchone()
    due = (
        c.execute("SELECT datetime(?,?)", (latest[0], f"+{days} days")).fetchone()[0]
        if days and latest
        else None
    )
    return days, due


def due(m, now=False):
    if not now:
        t = time.monotonic()
        if t < getattr(m, "next_check21", 0):
            return
        m.next_check21 = t + 60
        with store.db(m.path) as c:
            days, stamp = plan(c, m)
            if not days or (stamp and stamp > store.now()):
                return
    with m.lock:
        if now:
            m.scan(trigger="ACTION")
        with store.db(m.path, True) as c:
            days, stamp = plan(c, m)
            if not now and (not days or (stamp and stamp > store.now())):
                return
            origin = "MANUAL" if now else "SCHEDULED"
            state = "PASSED"
            count = 0
            if m.status["issues"] or m.status["error"] or not m.status["last_scan"]:
                state, detail = "INCOMPLETE", "Resolve scan warnings and retest."
            elif not any(
                x["origin"] == "SANDBOX" and x["file_path"].startswith("protected/")
                for x in store.files(c, m.endpoint)
            ):
                state, detail = "EMPTY", "No protected sandbox files to test."
            else:
                try:
                    for row in recovery11.selection(m, c, 0):
                        guard.verified_bytes(m, c, row["id"])
                        count += 1
                    detail = f"Verified {count} current {'version' if count == 1 else 'versions'} in memory."
                except (ValueError, OSError, RuntimeError):
                    state, detail = (
                        "FAILED",
                        "Missing or invalid version. Keep the originals and review Coverage.",
                    )
                    guard.warn(
                        c,
                        "Restore test",
                        f"{m.endpoint}/{store.now()[:10]}",
                        "Restore test needs review",
                        detail,
                        "Verify current versions in Coverage.",
                        level="HIGH",
                        outbound=False,
                    )
            c.execute(
                "INSERT INTO v21_drills(endpoint,stamp,origin,state,files,detail) VALUES(?,CURRENT_TIMESTAMP,?,?,?,?)",
                (m.endpoint, origin, state, count, detail),
            )
            c.execute(
                "DELETE FROM v21_drills WHERE id<=(SELECT MAX(id)-100 FROM v21_drills)"
            )
            # Step 9 restricts audit_logs.result to SUCCESS, FAILED or DENIED.
            # Keep the exact recovery state in v21_drills and in the audit detail.
            store.audit(
                c,
                "RESTORE_TEST_" + origin,
                f"{state} · {detail}",
                result="SUCCESS" if state == "PASSED" else "FAILED",
                actor=secure.operator.get() if now else "system",
            )
            return {"state": state, "result": detail, "files": count}


def snapshot(c, m, admin):
    events = activity(c, m.endpoint)
    trace22.attach(c, m, events)
    out = {
        "sensor": m.trace22.status(),
        "offset": m.policy["offset"],
        "events": events,
        "auto": recent_auto(c, m),
        "runs": store.rows(
            c,
            "SELECT * FROM v21_runs WHERE endpoint=? ORDER BY id DESC LIMIT 24",
            (m.endpoint,),
        ),
        "feedback": store.rows(
            c,
            """SELECT b.*,f.file_path AS path FROM v21_feedback b JOIN protected_files f ON f.id=b.fid
                WHERE f.endpoint_id=? ORDER BY b.stamp DESC,b.rowid DESC LIMIT 50""",
            (m.endpoint,),
        ),
        "drills": store.rows(
            c,
            "SELECT * FROM v21_drills WHERE endpoint=? ORDER BY id DESC LIMIT 12",
            (m.endpoint,),
        ),
    }
    if admin:
        from . import ocr21

        days, due_at = plan(c, m)
        out.update(
            days=days, due=due_at, ocr=ocr21.status(c, m), outbox=delivery.details(c)
        )
    return out


def test_monitor():
    """Exercise the actual background worker on a temporary endpoint with no providers."""
    from . import demo20
    from pathlib import Path
    import tempfile

    if not demo20._LOCK.acquire(False):
        raise ValueError("Another training session is running.")
    try:
        with tempfile.TemporaryDirectory(prefix="vsx-watch-") as td:
            m = demo20.prepare(Path(td).resolve())
            m.probe21 = True
            try:
                m.start()
                start = time.monotonic()
                target = m.root / "sandbox/external/watch-check.txt"
                target.write_text("Classification: Restricted\napi_key=VSX_DEMO_9915\n")
                while time.monotonic() - start < 11:
                    time.sleep(0.15)
                    with store.db(m.path) as c:
                        seen = activity(c, m.endpoint)
                    if seen and {"VS-01", "VS-14"} <= {
                        r["rule"] for r in seen[0]["rules"]
                    }:
                        took = round(time.monotonic() - start, 2)
                        extra = m.scan(manual=True)
                        return {
                            "ok": extra == 0
                            and seen[0]["trigger"] in ("WATCH", "POLL"),
                            "trigger": seen[0]["trigger"],
                            "rules": [r["rule"] for r in seen[0]["rules"]],
                            "seconds": took,
                            "extra": extra,
                        }
                raise ValueError(
                    "Monitor test timed out. Check the service and try again."
                )
            finally:
                m.stop()
    finally:
        demo20._LOCK.release()
