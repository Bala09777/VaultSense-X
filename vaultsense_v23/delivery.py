"""Optional redacted notifications. No network operations unless a channel is enabled at launch."""

import base64
import http.client
import json
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import urlencode

from . import store


def env(k):
    return os.environ.get("VSX_" + k, "")


fields = {
    "Email": ["SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "EMAIL_TO"],
    "Telegram": ["BOT_TOKEN", "CHAT_ID"],
    "Voice": ["TWILIO_SID", "TWILIO_TOKEN", "CALL_FROM", "CALL_TO"],
}


def channels():
    return {
        n: env(n.upper()) == "ON" and all(env(k) for k in keys)
        for n, keys in fields.items()
    }


def post(host, path, data, headers):
    h = http.client.HTTPSConnection(host, timeout=5)
    try:
        h.request(
            "POST",
            path,
            urlencode(data),
            {"Content-Type": "application/x-www-form-urlencoded", **headers},
        )
        res = h.getresponse()
        if res.status not in (200, 201, 202):
            raise ValueError("Provider rejected request")
        if host == "api.telegram.org" and not json.loads(res.read(16384))["ok"]:
            raise ValueError("Provider rejected message")
    finally:
        h.close()


def send(channel, cid, priority):
    if not channels().get(channel) or priority not in ("HIGH", "CRITICAL"):
        raise ValueError("Inactive")
    label = "case" if cid > 0 else "review item"
    body = f"VaultSense X. {priority} sandbox finding. Open {label} {abs(int(cid))} in the local console."
    if channel == "Email":
        msg = EmailMessage()
        msg["From"] = env("SMTP_FROM") or env("SMTP_USER")
        msg["To"] = env("EMAIL_TO")
        msg["Subject"] = "VaultSense X · " + priority
        msg.set_content(body)
        with smtplib.SMTP_SSL(
            env("SMTP_HOST"),
            int(env("SMTP_PORT") or 465),
            timeout=5,
            context=ssl.create_default_context(),
        ) as client:
            client.login(env("SMTP_USER"), env("SMTP_PASSWORD"))
            refused = client.send_message(msg)
            if isinstance(refused, dict) and refused:
                raise ValueError("A recipient was refused")
    elif channel == "Telegram":
        if not re.fullmatch(r"[\w:-]+", env("BOT_TOKEN")):
            raise ValueError("Check token format")
        post(
            "api.telegram.org",
            "/bot" + env("BOT_TOKEN") + "/sendMessage",
            {"chat_id": env("CHAT_ID"), "text": body},
            {},
        )
    else:
        sid = env("TWILIO_SID")
        if priority != "CRITICAL" or not re.fullmatch("AC[0-9a-fA-F]{32}", sid):
            raise ValueError("Invalid voice configuration")
        auth = base64.b64encode((sid + ":" + env("TWILIO_TOKEN")).encode()).decode()
        post(
            "api.twilio.com",
            "/2010-04-01/Accounts/" + sid + "/Calls.json",
            {
                "To": env("CALL_TO"),
                "From": env("CALL_FROM"),
                "Twiml": "<Response><Say>" + body + "</Say></Response>",
            },
            {"Authorization": "Basic " + auth},
        )


def drain(m):
    if not any(channels().values()):
        return
    with store.db(m.path, True) as c:
        from .guard import prefs

        r = c.execute("""SELECT n.cid,n.id,n.channel,n.priority,k.closed,n.stamp FROM v10_notify n JOIN v10_cases k ON k.id=n.cid
                WHERE n.status='QUEUED'
                UNION ALL SELECT -i.id,i.id,d.channel,i.level,i.state IN ('RESOLVED','DISMISSED'),d.stamp FROM v11_dispatch d
                JOIN v11_attention i ON d.issue=i.id WHERE d.state='QUEUED' ORDER BY stamp LIMIT 1""").fetchone()
        if not r:
            return
        is_review = r["cid"] < 0
        limit = 1 if r["channel"] == "Voice" else 6
        recent = attempt_count(c, r["channel"])
        state = (
            "SKIPPED"
            if (
                r["closed"]
                or recent >= limit
                or not channels().get(r["channel"])
                or (is_review and not prefs(c)["notify"])
            )
            else "SUBMITTING"
        )

        def update(con, status):
            if is_review:
                con.execute(
                    "UPDATE v11_dispatch SET state=?,stamp=CURRENT_TIMESTAMP WHERE issue=? AND channel=?",
                    (status, r["id"], r["channel"]),
                )
            else:
                con.execute(
                    "UPDATE v10_notify SET status=?,stamp=CURRENT_TIMESTAMP WHERE id=?",
                    (status, r["id"]),
                )

        update(c, state)
        attempt = c.execute(
            """INSERT INTO v21_attempts(kind,job,channel,priority,stamp,status,subject)
           VALUES(?,?,?,?,CURRENT_TIMESTAMP,?,?)""",
            (
                "review" if is_review else "case",
                r["id"],
                r["channel"],
                r["priority"],
                state,
                abs(r["cid"]),
            ),
        ).lastrowid
    if state == "SKIPPED":
        return
    try:
        send(r["channel"], r["cid"], r["priority"])
        state = "SUBMITTED"
    except Exception:
        state = "FAILED"
    with store.db(m.path, True) as c:
        update(c, state)
        c.execute("UPDATE v21_attempts SET status=? WHERE id=?", (state, attempt))
        store.audit(
            c,
            "NOTIFICATION_" + state,
            r["channel"]
            + (" review #" if is_review else " case #")
            + str(abs(r["cid"])),
            "FAILED" if state == "FAILED" else "SUCCESS",
            "system",
        )


def attempt_count(c, channel):
    # Count individual attempts plus pre-upgrade rows with no attempt journal.
    return c.execute(
        """SELECT COUNT(*) FROM (
        SELECT channel,status,stamp FROM v21_attempts
        UNION ALL SELECT n.channel,n.status,n.stamp FROM v10_notify n WHERE NOT EXISTS
            (SELECT 1 FROM v21_attempts a WHERE a.kind='case' AND a.job=n.id AND a.channel=n.channel)
        UNION ALL SELECT d.channel,d.state,d.stamp FROM v11_dispatch d WHERE NOT EXISTS
            (SELECT 1 FROM v21_attempts a WHERE a.kind='review' AND a.job=d.issue AND a.channel=d.channel))
        WHERE channel=? AND status IN ('SUBMITTING','SUBMITTED','FAILED') AND stamp>=datetime('now','-10 minutes')""",
        (channel,),
    ).fetchone()[0]


JOBS = """SELECT 'case' AS kind,n.id AS job,n.cid AS subject,n.priority,n.channel,n.stamp,n.status,k.closed
      FROM v10_notify n JOIN v10_cases k ON k.id=n.cid WHERE k.scope='SANDBOX'
      UNION ALL SELECT 'review',d.issue,d.issue,i.level,d.channel,d.stamp,d.state,i.state IN ('RESOLVED','DISMISSED')
      FROM v11_dispatch d JOIN v11_attention i ON i.id=d.issue"""


def details(c):
    rows = store.rows(
        c, "SELECT * FROM (" + JOBS + ") ORDER BY stamp DESC,job DESC LIMIT 30"
    )
    for row in rows:
        row["attempts"] = c.execute(
            """SELECT count(*) FROM v21_attempts WHERE kind=? AND job=? AND channel=? AND status!='SKIPPED'""",
            (row["kind"], row["job"], row["channel"]),
        ).fetchone()[0]
    return {
        "jobs": rows,
        "history": store.rows(
            c, "SELECT * FROM v21_attempts ORDER BY id DESC LIMIT 30"
        ),
    }


def retry(c, job, kind, channel):
    from .guard import prefs

    if (
        kind not in ("review", "case")
        or not isinstance(channel, str)
        or not channels().get(channel)
    ):
        raise ValueError("Enable the configured channel first.")
    row = c.execute(
        "SELECT * FROM (" + JOBS + ") WHERE job=? AND kind=? AND channel=?",
        (job, kind, channel),
    ).fetchone()
    if (
        not row
        or row["status"] != "FAILED"
        or row["closed"]
        or (kind == "review" and not prefs(c)["notify"])
    ):
        raise ValueError("Only failed notifications for open items can be retried.")
    if row["priority"] not in ("HIGH", "CRITICAL") or (
        channel == "Voice" and row["priority"] != "CRITICAL"
    ):
        raise ValueError("Priority is ineligible.")
    if (
        c.execute(
            "SELECT count(*) FROM v21_attempts WHERE kind=? AND job=? AND channel=? AND status!='SKIPPED'",
            (kind, job, channel),
        ).fetchone()[0]
        >= 3
    ):
        raise ValueError("Three attempts already recorded for this item.")
    if attempt_count(c, channel) >= (1 if channel == "Voice" else 6):
        raise ValueError("Channel limit reached. Try after the ten-minute window.")
    if kind == "case":
        c.execute(
            "UPDATE v10_notify SET status='QUEUED',stamp=CURRENT_TIMESTAMP WHERE id=? AND status='FAILED'",
            (job,),
        )
    else:
        c.execute(
            "UPDATE v11_dispatch SET state='QUEUED',stamp=CURRENT_TIMESTAMP WHERE issue=? AND channel=? AND state='FAILED'",
            (job, channel),
        )
    store.audit(c, "RETRY_QUEUED", f"{channel} {kind} #{row['subject']}")
    return {"result": "Retry queued. Check the provider status shortly."}
