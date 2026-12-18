"""Risk proposals and short, explicit holds on transfers made through this app."""

from datetime import UTC, datetime, timedelta

from . import cases, secure, store

SCHEMA = {
    "v20_queue": """id INTEGER PRIMARY KEY, endpoint INTEGER NOT NULL, event INTEGER NOT NULL UNIQUE REFERENCES file_events(id),
 cid INTEGER NOT NULL REFERENCES v10_cases(id), rule TEXT NOT NULL, target TEXT NOT NULL, fid INTEGER NOT NULL,
 digest TEXT NOT NULL, created TEXT NOT NULL, until TEXT NOT NULL, state TEXT NOT NULL,
 actor TEXT, note TEXT, decided TEXT, release_note TEXT, released TEXT""",
    "v20_fleet": """id INTEGER PRIMARY KEY, name TEXT NOT NULL, media TEXT NOT NULL, seq INTEGER NOT NULL,
 reported TEXT NOT NULL, received TEXT NOT NULL, total INTEGER NOT NULL, matches INTEGER NOT NULL,
 skipped INTEGER NOT NULL, added INTEGER, changed INTEGER, absent INTEGER, UNIQUE(name,seq)""",
    "v20_inventory": """name TEXT NOT NULL, media TEXT NOT NULL, inventory TEXT NOT NULL, seq INTEGER NOT NULL,
 PRIMARY KEY(name,media)""",
}


def exists(c):
    names = {
        r[0]
        for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'v20_*'"
        )
    }
    rev = c.execute("SELECT value FROM vsx_meta WHERE name='suite20'").fetchone()
    if not names and not rev:
        return False
    if not rev or rev[0] != "2.0.0" or not SCHEMA.keys() <= names:
        raise RuntimeError("Incomplete v2 extension. No changes applied.")
    for table, ddl in SCHEMA.items():
        columns = {row[1] for row in c.execute("PRAGMA table_info(" + table + ")")}
        expected = {
            col.split()[0]
            for col in ddl.split(",")
            if len(col.split()) >= 2
            and not col.strip().startswith(("UNIQUE", "PRIMARY"))
        }
        if not expected <= columns:
            raise RuntimeError("Incompatible v2 table. No changes applied.")
    return True


def install(c):
    if exists(c):
        return
    for name, cols in SCHEMA.items():
        c.execute(f"CREATE TABLE {name} ({cols})")
    c.execute("CREATE INDEX v20_queue_live ON v20_queue(endpoint,state,until)")
    c.execute("CREATE INDEX v20_agent_series ON v20_fleet(name,media,id)")
    c.execute("CREATE INDEX v20_when ON file_events(observed_at)")
    c.execute(
        "CREATE INDEX v20_alert_event ON security_alerts(event_id,rule_id,status)"
    )
    c.execute("CREATE INDEX v20_queue_state ON v20_queue(state,until)")
    c.execute("INSERT INTO vsx_meta VALUES ('suite20','2.0.0')")
    exists(c)


def expiry(minutes):
    return (datetime.now(UTC) + timedelta(minutes=minutes)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )


def propose(c, m, after):
    rows = store.rows(
        c,
        "SELECT a.rule_id,l.cid,e.id,e.file_id,e.source_path,v.sha256 "
        + cases.JOIN
        + cases.LINK
        + """ WHERE e.id>? AND f.endpoint_id=? AND e.data_source='SANDBOX'
        AND a.rule_id IN ('VS-08','VS-10','VS-13','VS-14','VS-15')
        ORDER BY e.id,(a.rule_id='VS-15') DESC, a.risk_score DESC""",
        (after, m.endpoint),
    )
    for r in rows:
        target = (
            "FILE"
            if r["rule_id"] == "VS-14" and r["source_path"].startswith("protected/")
            else "ALL"
        )
        result = c.execute(
            """INSERT OR IGNORE INTO v20_queue(endpoint,event,cid,rule,target,fid,digest,created,until,state)
            VALUES(?,?,?,?,?,?,?,?,?,'PENDING')""",
            (
                m.endpoint,
                r["id"],
                r["cid"],
                r["rule_id"],
                target,
                r["file_id"],
                r["sha256"],
                store.now(),
                expiry(60),
            ),
        )
        if result.rowcount:
            store.audit(
                c,
                "RESPONSE_PROPOSED",
                f"#{result.lastrowid} / {r['rule_id']} / {target}",
                actor="system",
            )
            if r["rule_id"] == "VS-15":
                from . import response23

                response23.on_warning(m, c, result.lastrowid)


def sync(c):
    c.execute(
        """UPDATE v20_queue SET state='EXPIRED' WHERE state IN ('PENDING','ACTIVE') AND until<=CURRENT_TIMESTAMP"""
    )
    c.execute("""UPDATE v20_queue SET state='CLOSED' WHERE state='PENDING' AND NOT EXISTS
        (SELECT 1 FROM security_alerts a WHERE a.event_id=v20_queue.event AND a.rule_id=v20_queue.rule
        AND a.status IN ('OPEN','INVESTIGATING'))""")
    c.execute("""UPDATE v20_queue SET state='STALE' WHERE target='FILE' AND state='PENDING' AND NOT EXISTS
       (SELECT 1 FROM protected_files f JOIN vsx_files x ON x.file_id=f.id
       WHERE f.id=v20_queue.fid AND f.sha256=v20_queue.digest AND x.origin='SANDBOX' AND x.present=1)""")


def enforce(c, ep, fid, digest):
    row = c.execute(
        """SELECT id FROM v20_queue WHERE endpoint=? AND state='ACTIVE' AND until>CURRENT_TIMESTAMP
        AND (target='ALL' OR (fid=? AND digest=?)) LIMIT 1""",
        (ep, fid, digest),
    ).fetchone()
    if row:
        raise ValueError(
            f"Transfer paused by response #{row[0]}. Check Risk center for the end time."
        )


def decide(m, c, qid, choice, note):
    from . import vault

    if (
        choice not in ("approve", "decline", "release")
        or not isinstance(note, str)
        or not 3 <= len(note.strip()) <= 240
    ):
        raise ValueError("Choose a response and enter a reason of 3 to 240 characters.")
    sync(c)
    row = c.execute(
        "SELECT * FROM v20_queue WHERE id=? AND endpoint=?", (qid, m.endpoint)
    ).fetchone()
    required = "ACTIVE" if choice == "release" else "PENDING"
    if not row or row["state"] != required:
        raise ValueError("The proposal has changed or expired. Refresh Risk center.")
    user = secure.operator.get()
    if not c.execute(
        "SELECT 1 FROM v10_users WHERE username=? AND role='ADMIN' AND enabled=1",
        (user,),
    ).fetchone():
        raise ValueError("An active administrator must review the action.")
    if choice == "approve" and row["target"] == "FILE":
        f = vault.eligible(m, c, row["fid"], row["digest"])
        vault.read(m, f["file_path"], row["digest"])
    if choice == "release":
        c.execute(
            "UPDATE v20_queue SET state='RELEASED',release_note=?,released=? WHERE id=?",
            (note.strip(), store.now(), qid),
        )
        message = "Transfer pause released"
    else:
        state = "ACTIVE" if choice == "approve" else "DECLINED"
        c.execute(
            """UPDATE v20_queue SET state=?,until=?,actor=?,note=?,decided=? WHERE id=?""",
            (
                state,
                expiry(15) if choice == "approve" else store.now(),
                user,
                note.strip(),
                store.now(),
                qid,
            ),
        )
        message = (
            "In-app transfer pause active for 15 minutes"
            if state == "ACTIVE"
            else "Proposal declined"
        )
    store.audit(c, "RESPONSE_" + choice.upper(), f"#{qid} / {row['target']}")
    return {"result": message}


def counts(c, ep):
    where = """SELECT q.state,COUNT(*) FROM v20_queue q WHERE q.endpoint=? AND q.until>CURRENT_TIMESTAMP AND
    (q.state='ACTIVE' OR (q.state='PENDING' AND EXISTS (
     SELECT 1 FROM security_alerts a WHERE a.event_id=q.event AND a.rule_id=q.rule
     AND a.status IN ('OPEN','INVESTIGATING')))) GROUP BY q.state"""
    totals = dict(c.execute(where, (ep,)))
    return dict(active=totals.get("ACTIVE", 0), pending=totals.get("PENDING", 0))


def queue(m, c, admin):
    cols = ",q.note,q.release_note,q.actor" if admin else ""
    return store.rows(
        c,
        """SELECT q.id,q.cid,q.rule,q.target,q.created,q.until,
        CASE WHEN q.state IN ('PENDING','ACTIVE') AND q.until<=CURRENT_TIMESTAMP THEN 'EXPIRED'
             WHEN q.state='PENDING' AND NOT EXISTS (SELECT 1 FROM security_alerts a WHERE
               a.event_id=q.event AND a.rule_id=q.rule AND a.status IN ('OPEN','INVESTIGATING')) THEN 'CLOSED'
             ELSE q.state END AS status,e.source_path AS path"""
        + cols
        + """
        FROM v20_queue q JOIN file_events e ON e.id=q.event WHERE q.endpoint=?
        ORDER BY CASE status WHEN 'ACTIVE' THEN 0 WHEN 'PENDING' THEN 1 ELSE 2 END,q.id DESC LIMIT 100""",
        (m.endpoint,),
    )


def pattern(changes):
    changed = {r[1] for r in changes if r[2] in ("EDIT", "MISSING", "RANDOM")}
    missing = {r[1] for r in changes if r[2] == "MISSING"}
    noisy = {r[1] for r in changes if r[2] == "RANDOM"}
    suffix = {r[1] for r in changes if r[2] == "SUFFIX"}
    if len(noisy) >= 3 or (
        len(changed) >= 5 and max(len(missing), len(noisy), len(suffix)) >= 2
    ):
        return f"{len(changed)} changed or missing protected paths in 60 seconds. {len(missing)} missing, {len(noisy)} sharp entropy increases, {len(suffix)} new unusual suffixes."
    return None


def observe(c, m, found, after, tick):
    """Never infer mass changes from a first inventory, an incomplete walk or synthetic examples."""
    recent = [r for r in getattr(m, "changes20", ()) if 0 <= tick - r[0] <= 60]
    last = getattr(m, "alert20", -120.0)
    if not m.status["last_scan"]:
        return [], last
    rows = store.rows(
        c,
        """SELECT e.id,e.event_type,e.source_path FROM file_events e JOIN protected_files f ON e.file_id=f.id
        WHERE f.endpoint_id=? AND e.id>? AND e.data_source='SANDBOX' AND e.source_path LIKE 'protected/%'
        ORDER BY e.id""",
        (m.endpoint, after),
    )
    anchor = None
    for r in rows:
        name = r["source_path"]
        a = m.cache.get(name)
        b = found.get(name)
        kind = None
        if r["event_type"] == "DELETED" and a:
            kind = "MISSING"
        elif r["event_type"] == "CREATED" and name.lower().endswith(
            (".encrypted", ".locked", ".crypt")
        ):
            kind = "SUFFIX"
        elif a and b and a.digest != b.digest:
            kind = (
                "RANDOM"
                if a.entropy is not None
                and b.entropy is not None
                and b.entropy >= 7.7
                and b.entropy - a.entropy >= 1.5
                else "EDIT"
            )
        if kind:
            recent.append((tick, name, kind))
            anchor = r["id"]
    recent = recent[-1800:]
    reason = pattern(recent)
    if anchor and tick - last >= 60 and reason:
        from .monitor import finding

        finding(
            c,
            anchor,
            "VS-15",
            reason
            + " Check scheduled edits, sync jobs and version history before responding.",
        )
        last = tick
    return recent, last
