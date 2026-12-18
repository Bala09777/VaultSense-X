"""Group related evidence. A case is a review aid, never an attribution."""

from . import secure, store

JOIN = """ FROM security_alerts a JOIN file_events e ON e.id=a.event_id
 JOIN vsx_evidence v ON v.event_id=e.id JOIN protected_files f ON f.id=e.file_id """
LINK = " JOIN v10_links l ON l.aid=a.id "


def group(c, notify=True):
    pending = store.rows(
        c,
        """SELECT a.id,a.event_id,f.endpoint_id,e.data_source,e.file_id,e.observed_at,
      v.sha256,a.severity,a.status """
        + JOIN
        + """ LEFT JOIN v10_links l ON l.aid=a.id
      WHERE l.aid IS NULL ORDER BY a.id""",
    )
    touched = set()
    for a in pending:
        when = a["observed_at"]
        existing = c.execute(
            """SELECT k.id """
            + JOIN
            + LINK
            + """ JOIN v10_cases k ON k.id=l.cid
            WHERE k.endpoint=? AND k.scope=? AND k.closed=0 AND e.observed_at BETWEEN datetime(?,'-30 minutes') AND ?
            AND (e.file_id=? OR v.sha256=?) ORDER BY a.id DESC LIMIT 1""",
            (a["endpoint_id"], a["data_source"], when, when, a["file_id"], a["sha256"]),
        ).fetchone()
        if existing:
            cid = existing[0]
            c.execute("UPDATE v10_cases SET updated=? WHERE id=?", (when, cid))
        else:
            cid = c.execute(
                "INSERT INTO v10_cases(endpoint,scope,opened,updated) VALUES(?,?,?,?)",
                (a["endpoint_id"], a["data_source"], when, when),
            ).lastrowid
        c.execute("INSERT INTO v10_links VALUES(?,?)", (a["id"], cid))
        touched.add(cid)
        if (
            notify
            and a["data_source"] == "SANDBOX"
            and a["severity"] in ("HIGH", "CRITICAL")
        ):
            from .delivery import channels

            for ch, enabled in channels().items():
                if enabled and (ch != "Voice" or a["severity"] == "CRITICAL"):
                    c.execute(
                        """INSERT OR IGNORE INTO v10_notify(cid,channel,priority,stamp,status)
                       VALUES(?,?,?,?,?)""",
                        (cid, ch, a["severity"], store.now(), "QUEUED"),
                    )
    for cid in touched:
        sync_case(c, cid)


def sync_case(c, cid):
    live = c.execute(
        """SELECT COUNT(*) FROM v10_links l JOIN security_alerts a ON a.id=l.aid
           WHERE l.cid=? AND a.status IN ('OPEN','INVESTIGATING')""",
        (cid,),
    ).fetchone()[0]
    c.execute("UPDATE v10_cases SET closed=? WHERE id=?", (int(not live), cid))
    from . import evidence15

    evidence15.refresh(c, cid)


def overview(c, ep, scope):
    out = store.rows(
        c,
        """SELECT * FROM v10_cases WHERE endpoint=? AND scope=?
                 ORDER BY closed,updated DESC,id DESC LIMIT 100""",
        (ep, scope),
    )
    for k in out:
        items = store.rows(
            c,
            """SELECT a.id,a.rule_id,a.risk_score,a.severity,a.status,e.source_path,
                    a.title,e.observed_at,v.sha256"""
            + JOIN
            + LINK
            + " WHERE l.cid=? ORDER BY a.id DESC",
            (k["id"],),
        )
        rules = list(dict.fromkeys(a["rule_id"] for a in items))
        top = max(items, key=lambda a: a["risk_score"] or 0)
        score = top["risk_score"] or 0
        bonus = min(15, 5 * (len(rules) - 1))
        k.update(
            rules=rules,
            title=top["title"],
            path=top["source_path"],
            total=len(items),
            score=min(score + bonus, 100),
            why=f"Highest rule {score} + {bonus} for additional distinct rules",
            status=(
                "DISMISSED"
                if all(a["status"] == "DISMISSED" for a in items)
                else "RESOLVED"
            )
            if k["closed"]
            else (
                "INVESTIGATING"
                if any(a["status"] == "INVESTIGATING" for a in items)
                else "OPEN"
            ),
            notes=c.execute(
                "SELECT count(*) FROM v10_notes WHERE cid=?", (k["id"],)
            ).fetchone()[0],
        )
    return out


def detail(c, ep, cid):
    k = c.execute(
        "SELECT * FROM v10_cases WHERE id=? AND endpoint=?", (cid, ep)
    ).fetchone()
    if not k:
        raise ValueError("Unknown case")
    a = store.rows(
        c,
        """SELECT a.id,a.rule_id,a.status,a.severity,a.title,e.source_path,e.observed_at,v.sha256,
               a.description"""
        + JOIN
        + LINK
        + "WHERE l.cid=? ORDER BY a.id DESC LIMIT 200",
        (cid,),
    )
    timeline = store.rows(
        c,
        """SELECT e.id,e.observed_at,e.event_type,e.source_path,v.detail,v.sha256,
          v.classification FROM file_events e JOIN vsx_evidence v ON v.event_id=e.id
          JOIN protected_files f ON f.id=e.file_id WHERE f.endpoint_id=? AND e.data_source=?
          AND e.observed_at BETWEEN datetime(?,'-30 minutes') AND datetime(?,'+30 minutes')
          AND (e.file_id IN (SELECT e.file_id """
        + JOIN
        + LINK
        + """ WHERE l.cid=?) OR
          v.sha256 IN (SELECT v.sha256 """
        + JOIN
        + LINK
        + """ WHERE l.cid=?))
          ORDER BY e.id DESC LIMIT 100""",
        (ep, k["scope"], k["opened"], k["updated"], cid, cid),
    )
    notes = store.rows(
        c, "SELECT * FROM v10_notes WHERE cid=? ORDER BY id DESC LIMIT 50", (cid,)
    )
    return dict(case=dict(k), alerts=a, events=timeline[::-1], notes=notes)


def update(c, ep, cid, payload):
    if not c.execute(
        "SELECT 1 FROM v10_cases WHERE id=? AND endpoint=?", (cid, ep)
    ).fetchone():
        raise ValueError("Case no longer available")
    note = payload.get("note", "").strip()
    action = payload.get("action", "")
    who = payload.get("assignee", "")
    if not isinstance(who, str) or (
        who
        and not c.execute(
            "SELECT 1 FROM v10_users WHERE username=? AND enabled=1 AND role!='VIEWER'",
            (who,),
        ).fetchone()
    ):
        raise ValueError("Choose an active reviewer")
    if action not in ("", "INVESTIGATING", "RESOLVED", "DISMISSED", "OPEN"):
        raise ValueError("Invalid review action")
    if len(note) > 600 or (action in ("DISMISSED", "RESOLVED") and not note):
        raise ValueError("Include a reason when closing a case. Limit 600 characters.")
    if note:
        c.execute(
            "INSERT INTO v10_notes(cid,actor,stamp,body) VALUES(?,?,?,?)",
            (cid, secure.operator.get(), store.now(), note),
        )
    if action:
        c.execute(
            """UPDATE security_alerts SET status=?
           WHERE id IN (SELECT aid FROM v10_links WHERE cid=?)""",
            (action, cid),
        )
        sync_case(c, cid)
    c.execute(
        "UPDATE v10_cases SET assignee=?,verdict=? WHERE id=?", (who, action, cid)
    )
    store.audit(
        c, "CASE_" + (action or "UPDATED"), f"#{cid} · " + (who or "unassigned")
    )


def related(c, ep, cid):
    """Suggest leads with explicit join fields. Never infer an account from a file owner."""
    host = c.execute("SELECT hostname FROM endpoints WHERE id=?", (ep,)).fetchone()[0]
    rows = store.rows(
        c,
        "SELECT e.observed_at,v.sha256 "
        + JOIN
        + LINK
        + " WHERE l.cid=? ORDER BY a.id DESC LIMIT 100",
        (cid,),
    )
    if not rows:
        return []
    signals = store.rows(
        c,
        """SELECT source,host,stamp,actor,process,ip,digest,kind FROM v10_signals
            WHERE stamp BETWEEN datetime(?,'-10 minutes') AND datetime(?,'+10 minutes')
            ORDER BY stamp DESC LIMIT 500""",
        (rows[-1]["observed_at"], rows[0]["observed_at"]),
    )

    def close(a, b):
        from datetime import datetime

        return (
            abs((datetime.fromisoformat(a) - datetime.fromisoformat(b)).total_seconds())
            <= 600
        )

    first = []
    second = []
    for s in signals:
        for x in rows:
            field = (
                "SHA-256"
                if s["digest"] == x["sha256"]
                else "host"
                if s["host"] == host
                else ""
            )
            if field and close(s["stamp"], x["observed_at"]):
                first.append({**s, "join": field + " + time"})
                break
        else:
            second.append(s)
    connected = []
    for s in second:
        if s["ip"] and any(
            s["ip"] == r["ip"]
            and s["source"] != r["source"]
            and close(s["stamp"], r["stamp"])
            for r in first
        ):
            connected.append({**s, "join": "via shared IP + time"})
    return sorted(first[:20] + connected[:10], key=lambda s: s["stamp"])
