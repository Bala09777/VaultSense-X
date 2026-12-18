"""Coverage, authenticated version review and the analyst attention queue."""

import hashlib
import json
import secrets
import subprocess
from datetime import UTC, datetime, timedelta

from . import scanner, secure, store, vault

TABLES = {
    "v11_checkpoints": """vid INTEGER PRIMARY KEY REFERENCES v10_vault(id), checked TEXT, status TEXT""",
    "v11_attention": """id INTEGER PRIMARY KEY, token TEXT UNIQUE, channel TEXT, title TEXT, detail TEXT,
                         level TEXT, action TEXT, observed TEXT, state TEXT DEFAULT 'OPEN', actor TEXT, note TEXT""",
    "v11_usb": """fingerprint TEXT PRIMARY KEY, label TEXT, state TEXT, changed TEXT""",
    "v11_receipts": "agent TEXT PRIMARY KEY,received TEXT,skipped INTEGER",
    "v11_stamps": "code TEXT PRIMARY KEY,path TEXT,digest TEXT,marked TEXT,created TEXT,actor TEXT",
    "v11_mail": "fingerprint TEXT PRIMARY KEY,seen TEXT,parts INTEGER,flagged INTEGER,skipped INTEGER",
    "v11_dispatch": "issue INTEGER,channel TEXT,state TEXT,stamp TEXT,PRIMARY KEY(issue,channel)",
    "v11_runs": "id INTEGER PRIMARY KEY,stamp TEXT,kind TEXT,files INTEGER,detail TEXT",
}
PREFS = {
    "mail": False,
    "guard_copy": True,
    "usb": False,
    "stale": 15,
    "strict_review": False,
    "notify": False,
}


def exists(c):
    names = {
        x[0]
        for x in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'v11_%'"
        )
    }
    version = c.execute("SELECT value FROM vsx_meta WHERE name='suite11'").fetchone()
    if not names and not version:
        return False
    if not TABLES.keys() <= names or not version or version[0] != "1.1.0":
        raise RuntimeError("Incomplete 1.1 schema. No changes made.")
    return True


def install(c):
    for name, defs in TABLES.items():
        c.execute(f"CREATE TABLE {name} ({defs})")
    c.execute("INSERT INTO vsx_meta(name,value) VALUES('suite11','1.1.0')")
    c.execute("CREATE INDEX IF NOT EXISTS v11_signals_stamp ON v10_signals(stamp)")
    c.execute(
        "CREATE INDEX IF NOT EXISTS v11_attention_state ON v11_attention(state,id)"
    )
    exists(c)


def prefs(c):
    row = c.execute("SELECT value FROM vsx_meta WHERE name='preferences11'").fetchone()
    return {**PREFS, **(json.loads(row[0]) if row else {})}


def configure(c, x):
    if (
        not isinstance(x, dict)
        or x.keys() != PREFS.keys()
        or any(type(x[k]) != type(v) for k, v in PREFS.items())
        or not 2 <= x["stale"] <= 1440
    ):
        raise ValueError("Use the listed controls and a 2–1440 minute timeout")
    c.execute(
        "INSERT OR REPLACE INTO vsx_meta(name,value) VALUES('preferences11',?)",
        (secure.encode(x).decode(),),
    )
    store.audit(c, "COVERAGE_POLICY_UPDATED", "Media, mail, approvals and freshness")


def warn(c, channel, key, title, detail, action, level="HIGH", outbound=True):
    token = hashlib.sha256(secure.encode([channel, key])).hexdigest()
    row = c.execute(
        """INSERT OR IGNORE INTO v11_attention(token,channel,title,detail,level,action,observed)
        VALUES(?,?,?,?,?,?,?)""",
        (token, channel, title, detail, level, action, store.now()),
    )
    if not row.rowcount:
        return
    iid = row.lastrowid
    if outbound and level in ("HIGH", "CRITICAL") and prefs(c)["notify"]:
        from .delivery import channels

        for name, on in channels().items():
            if on and (name != "Voice" or level == "CRITICAL"):
                c.execute(
                    "INSERT INTO v11_dispatch VALUES(?,?,'QUEUED',?)",
                    (iid, name, store.now()),
                )
    store.audit(c, "REVIEW_OPENED", channel + " #" + str(iid), actor="system")


def review(c, iid, p):
    state = p.get("state")
    note = p.get("note", "")
    if not isinstance(note, str):
        raise ValueError("Enter a review note")
    note = note.strip()
    if state not in ("OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED") or not (
        1 <= len(note) <= 350
    ):
        raise ValueError("Add a short review note, up to 350 characters.")
    changed = c.execute(
        "UPDATE v11_attention SET state=?,actor=?,note=? WHERE id=?",
        (state, secure.operator.get(), note, iid),
    )
    if not changed.rowcount:
        raise ValueError("Review item not found")
    store.audit(c, "REVIEW_" + state, "#" + str(iid))


def present(c, ep):
    return store.rows(
        c,
        """SELECT f.file_path AS path,f.sha256 AS digest,f.classification,x.reasons,
        v.id AS vid,v.size,z.checked,coalesce(z.status,'PENDING') AS status
        FROM protected_files f JOIN vsx_files x ON x.file_id=f.id
        LEFT JOIN v10_vault v ON v.path=f.file_path AND v.digest=f.sha256
        LEFT JOIN v11_checkpoints z ON z.vid=v.id
        WHERE f.endpoint_id=? AND x.present=1 AND x.origin='SANDBOX' AND f.file_path LIKE 'protected/%'
        ORDER BY f.file_path""",
        (ep,),
    )


def verified_bytes(m, c, vid):
    row = c.execute("SELECT * FROM v10_vault WHERE id=?", (vid,)).fetchone()
    if not row:
        raise ValueError("Version missing")
    data = secure.decrypt(
        m.path, "content", row["path"] + "\n" + row["digest"], row["data"]
    )
    if len(data) != row["size"] or hashlib.sha256(data).hexdigest() != row["digest"]:
        raise ValueError("Integrity mismatch")
    return data


def verify(m, c, all_current=False):
    cutoff = (datetime.now(UTC) - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    items = present(c, m.endpoint)
    todo = [
        i
        for i in items
        if i["vid"] and (all_current or not i["checked"] or i["checked"] < cutoff)
    ]
    n = failed = 0
    for item in todo if all_current else todo[:12]:
        try:
            verified_bytes(m, c, item["vid"])
            state = "VERIFIED"
        except (ValueError, OSError):
            state = "FAILED"
            failed += 1
            warn(
                c,
                "Recovery",
                item["vid"],
                "Version verification failed",
                "Version #" + str(item["vid"]) + " did not pass authentication.",
                "Preserve the database and key. Check an independent backup before recovery.",
                "CRITICAL",
            )
        n += 1
        c.execute(
            "INSERT OR REPLACE INTO v11_checkpoints VALUES(?,?,?)",
            (item["vid"], store.now(), state),
        )
    if all_current:
        store.audit(c, "VERSIONS_CHECKED", f"{n} checked · {failed} failed")
    return {
        "result": f"{n - failed} verified · {failed} failed · {sum(not x['vid'] for x in items)} missing"
    }


def check_update(m, c):
    # A short batch per background cycle keeps the local file monitor responsive.
    verify(m, c)
    if not m.audit_check.get("ok", True) and m.audit_check.get("ok") is not None:
        warn(
            c,
            "Audit",
            "ledger",
            "Audit history changed",
            "The local HMAC check failed.",
            "Preserve the database and verify an independent copy.",
            "CRITICAL",
        )


def age(s):
    if not s:
        return None
    return (
        datetime.now(UTC).replace(tzinfo=None) - datetime.fromisoformat(s)
    ).total_seconds() / 60


def endpoints(c, alert=False):
    items = store.rows(
        c,
        """SELECT a.name,h.received,h.skipped,s.stamp,s.os,s.items FROM v10_agents a
        LEFT JOIN v11_receipts h ON h.agent=a.name LEFT JOIN v10_sessions s ON s.name=a.name
        WHERE a.enabled=1 ORDER BY a.name""",
    )
    limit = prefs(c)["stale"]
    for i in items:
        local = age(i["received"])
        reported = age(i["stamp"])
        i["health"] = (
            "WAITING"
            if local is None or reported is None
            else "CLOCK"
            if reported < -5 or local < -5
            else "STALE"
            if max(local, reported) > limit
            else "PARTIAL"
            if i["skipped"]
            else "RECENT"
        )
        if alert and i["health"] in ("STALE", "CLOCK"):
            warn(
                c,
                "Agent",
                [i["name"], i["received"]],
                "Endpoint report needs review",
                i["name"]
                + " · "
                + i["health"]
                + " · last received "
                + i["received"]
                + " UTC",
                "Check the exporter clock, process and approved file delivery. Silence alone cannot prove a host is offline.",
                "MEDIUM",
            )
    return items


def metrics(m, c, role):
    files = present(c, m.endpoint)
    for x in files:
        x["coverage"] = "HASH ONLY" if "hash only" in x["reasons"] else "TEXT CHECKED"
        if not x["vid"]:
            x["status"] = "MISSING"
        elif x["status"] == "VERIFIED" and age(x["checked"]) > 1440:
            x["status"] = "DUE"
        del x["reasons"]
    verified = sum(i["status"] == "VERIFIED" for i in files)
    bad = [
        r for r in files if r["status"] != "VERIFIED" or r["coverage"] == "HASH ONLY"
    ]
    out = dict(
        total=len(files),
        checked=verified,
        saved=sum(bool(x["vid"]) for x in files),
        hashed=sum(r["coverage"] == "HASH ONLY" for r in files),
        sensitive=sum(r["classification"] in scanner.SENSITIVE for r in files),
        problems=bad,
        percent=round(100 * verified / len(files), 1) if files else None,
        uncertain=bool(m.status["issues"] or m.status["error"]),
        settings=prefs(c),
        open=c.execute(
            "SELECT count(*) FROM v11_attention WHERE state IN ('OPEN','INVESTIGATING')"
        ).fetchone()[0],
        drills=[
            dict(x)
            for x in c.execute("SELECT * FROM v11_runs ORDER BY id DESC LIMIT 6")
        ]
        if role == "ADMIN"
        else [],
    )
    if role != "VIEWER":
        out.update(
            fleet=endpoints(c),
            reviews=store.rows(
                c,
                """SELECT * FROM v11_attention
          ORDER BY state IN ('OPEN','INVESTIGATING') DESC,id DESC LIMIT 100""",
            ),
            reviews_total=store.rows(
                c, "SELECT state,COUNT(*) AS n FROM v11_attention GROUP BY state"
            ),
            usb=m.guard_usb,
            mail=m.guard_mail,
            errors=m.guard_errors,
            notices=store.rows(
                c, "SELECT * FROM v11_dispatch ORDER BY stamp DESC LIMIT 12"
            )
            if role == "ADMIN"
            else [],
        )
    return out


def activity_alerts(m, c):
    from .signals import behaviour, match

    rows = store.rows(
        c, "SELECT * FROM v10_signals ORDER BY stamp DESC,id DESC LIMIT 1200"
    )
    for s in behaviour(rows, m.policy):
        if s["score"] >= 50:
            warn(
                c,
                "Behaviour",
                [s["host"], s["actor"], s["bucket"]],
                "Unusual account activity",
                f"{s['actor']} on {s['host']} · {s['bucket']}:00 UTC · {s['score']}/100 · "
                + ", ".join(s["why"]),
                "Check authentication and endpoint logs for this hour. Verify the activity with the account owner.",
            )
    for x in rows[:200]:
        if (
            x["source"] in ("Cloud audit", "Signed inventory", "Endpoint audit")
            and x["digest"]
            and match(c, m.endpoint, x["digest"])
        ):
            warn(
                c,
                x["source"],
                x["ref"],
                "Sensitive fingerprint observed",
                x["kind"]
                + " · "
                + (x["host"] or "Unknown device")
                + " · "
                + x["stamp"]
                + " UTC",
                "Compare the original event and approval record. Identical bytes cannot establish who moved the file.",
            )


def watermark(m, c, fid, digest):
    from .documents import bundled

    f = vault.eligible(m, c, fid, digest)
    raw = vault.read(m, f["file_path"], digest)
    if not raw.startswith(b"%PDF-"):
        raise ValueError("Choose a text PDF, up to 30 pages.")
    code = "VSX-" + secrets.token_hex(8).upper()
    try:
        derived = bundled(raw, code)
    except (OSError, ValueError, TimeoutError, subprocess.SubprocessError):
        raise ValueError(
            "Cannot mark this document. Check page count, encryption and page size."
        ) from None
    target = vault.write(m, "marked", code + ".pdf", derived)
    sig = hashlib.sha256(derived).hexdigest()
    vault.read(m, target, sig)
    c.execute(
        "INSERT INTO v11_stamps VALUES(?,?,?,?,?,?)",
        (code, f["file_path"], digest, sig, store.now(), secure.operator.get()),
    )
    store.audit(c, "PDF_MARKED", code)
    return {"result": "New copy · sandbox/" + target}


def trace_mark(c, path, sample, origin):
    if origin != "SANDBOX" or not path.startswith("external/"):
        return
    mark = c.execute(
        "SELECT code,path FROM v11_stamps WHERE marked=?", (sample.digest,)
    ).fetchone()
    if mark:
        warn(
            c,
            "Watermark",
            [mark[0], path],
            "Marked PDF in external staging",
            f"{mark[0]} · exact stamped copy at {path} · source {mark[1]}",
            "Verify the intended destination and approval. The document ID identifies a copy, not its sender.",
        )


def lookup(c, code):
    if not isinstance(code, str):
        raise ValueError("Use a document ID")
    x = c.execute(
        "SELECT code,path,created,actor FROM v11_stamps WHERE code=?",
        (code.strip().upper(),),
    ).fetchone()
    if not x:
        raise ValueError("No local record for this document ID")
    return {"result": f"{x['path']} · marked by {x['actor']} · {x['created']} UTC"}
