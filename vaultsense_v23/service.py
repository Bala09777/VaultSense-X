"""Background work and access checks for the local console."""

import re
import time

from fastapi import HTTPException

from . import (
    access,
    bridge,
    cases,
    delivery,
    guard,
    learn20,
    live21,
    ocr21,
    mail11,
    media11,
    recovery11,
    report,
    response20,
    scanner,
    secure,
    signals,
    store,
    vault,
)


def extras_cycle(m):
    errors = []
    for title, func in [
        ("Recovery", guard.check_update),
        ("Endpoint freshness", lambda m, c: guard.endpoints(c, True)),
        ("Signal review", guard.activity_alerts),
        ("Account model", learn20.review),
        ("Removable inventory", media11.check),
        ("Mail review", mail11.run),
    ]:
        try:
            if func is mail11.run:
                prepared = mail11.prepare(m)
                if prepared is None:
                    m.guard_mail = {"enabled": False}
                    continue
                with store.db(m.path, True) as c:
                    func(m, c, prepared)
            elif func is media11.check:
                devices = media11.volumes(m)
                with store.db(m.path, True) as c:
                    func(m, c, devices)
            else:
                with store.db(m.path, True) as c:
                    func(m, c)
        except Exception:
            errors.append(title + " unavailable")
            if func is media11.check:
                m.guard_usb = []
            if func is mail11.run:
                m.guard_mail = {}
                m.mail_seen.clear()
    m.guard_errors = errors


def run(m):
    last = -3600
    while not m.stop_flag.is_set():
        try:
            with store.db(m.path, True) as c:
                signals.sample_devices(m, c)
                signals.readfeeds(m, c)
                bridge.pull(m, c)
                if time.monotonic() - last >= 60:
                    report.schedule(m, c)
                    m.audit_check = secure.verify(c, m.path)
                    last = time.monotonic()
            extras_cycle(m)
            live21.due(m)
            delivery.drain(m)
            m.status["background"] = True
        except Exception:
            m.status["background"] = False
        m.stop_flag.wait(6)


def policy(body):
    if not isinstance(body, dict) or set(body) != set(secure.DEFAULTS):
        raise ValueError("Check policy fields")
    for name, lo, hi in [
        ("start", 0, 23),
        ("end", 1, 24),
        ("offset", -720, 840),
        ("burst", 2, 100),
        ("access_limit", 2, 500),
    ]:
        if type(body[name]) is not int or not lo <= body[name] <= hi:
            raise ValueError("Invalid value for " + name)
    if (
        body["end"] <= body["start"]
        or type(body["report"]) != int
        or body["report"] not in (0, 1, 7, 30)
    ):
        raise ValueError("Use daytime hours and a listed schedule")
    for k in ("versions", "after", "deny_restricted", "bridge"):
        if type(body[k]) is not bool:
            raise ValueError("Expected an on/off control")
    for key, pattern in (
        ("keywords", r"[\w .@-]{2,48}"),
        ("extension", r"\.[A-Za-z0-9_-]{1,16}"),
        ("departments", r"[A-Za-z0-9_@.$-]{1,48}"),
    ):
        words = body[key]
        if (
            not isinstance(words, list)
            or len(words) > 12
            or any(
                not isinstance(w, str) or not re.fullmatch(pattern, w) for w in words
            )
        ):
            raise ValueError("Check " + key + " (up to 12 plain entries)")
    body["extension"] = [s.casefold() for s in body["extension"]]
    return body


def extra(m, c, scope, role, username):
    admin = role == "ADMIN"
    review = role != "VIEWER"
    row = c.execute(
        "SELECT dept,totp is not null mfa FROM v10_users WHERE username=?", (username,)
    ).fetchone()
    out = dict(
        role=role,
        guard=guard.metrics(m, c, role),
        user=username,
        mfa=bool(row and row["mfa"]),
        dept=row["dept"] if row else "",
        cases=cases.overview(c, m.endpoint, scope),
        policy=secure.config(c) if admin else None,
        reviewers=[
            r[0]
            for r in c.execute(
                "SELECT username FROM v10_users WHERE enabled=1 AND role!='VIEWER'"
            )
        ]
        if review
        else [],
        audit_check=m.audit_check,
        scheduled=store.rows(
            c, "SELECT id,stamp,period FROM v10_reports ORDER BY id DESC LIMIT 30"
        )
        if review
        else [],
        decoys=c.execute("SELECT COUNT(*) FROM v10_decoys").fetchone()[0],
    )
    if admin:
        from .health15 import snapshot

        out["health15"] = snapshot(m, c, out["guard"], out["mfa"])
        out.update(
            users=store.rows(
                c,
                "SELECT username,dept,role,enabled,totp is not null mfa FROM v10_users",
            ),
            channels=delivery.channels(),
            queue=store.rows(c, "SELECT * FROM v10_notify ORDER BY id DESC LIMIT 25"),
        )
    if review:
        out.update(
            signals=signals.context(m, c),
            vault=vault.summary(c) if admin else None,
            response_counts=response20.counts(c, m.endpoint),
        )
    return out


def require(role, action):
    if action in ("mfa-start", "mfa-confirm", "mfa-disable", "paste"):
        return
    if role == "ADMIN":
        return
    if role == "ANALYST" and action in ("case", "request", "review", "feedback21"):
        return
    raise HTTPException(403, "This action requires a different role.")


def work(m, keys, token, role, p):
    if not isinstance(p, dict) or not isinstance(p.get("op"), str):
        raise ValueError("Invalid operation")
    op = p["op"]
    require(role, op)
    if op.startswith("mfa-"):
        return keys.mfa(token, op, p.get("otp", ""))
    if op == "paste":
        text = p.get("text")
        if not isinstance(text, str) or len(text) > 32000:
            raise ValueError("Paste at most 32,000 characters")
        label, reasons = scanner.classify(text.encode(), m.policy["keywords"])
        return {"result": label, "reasons": reasons}
    who = secure.operator.get()
    ident = p.get("id", 0)
    digest = p.get("digest", "")
    if type(ident) is not int or not (0 <= ident < 2**63):
        raise ValueError("Invalid identifier")
    if op == "exercise23":
        from . import response23

        return response23.drill()
    if op == "probe22":
        from . import trace22

        return trace22.probe(m)
    if op == "probe21":
        return live21.test_monitor()
    if op == "ocr21":
        return ocr21.analyse(m, ident, digest, p.get("page", 1))
    if op == "drill21":
        return live21.due(m, now=True)
    # Never hold the session lock during a database transaction.
    changed = None
    with m.lock:
        if op in (
            "request",
            "approve",
            "hold",
            "decoy",
            "response20",
            "versions-check",
            "bulk",
            "drill",
            "bundle",
            "stamp",
        ):
            m.scan()
        with store.db(m.path, True) as c:
            result = {"result": "Saved"}
            if op == "pause23":
                from . import response23

                return response23.configure(
                    m, c, p.get("enabled"), p.get("revision"), p.get("confirm")
                )
            if op == "copies23":
                from . import restore23

                return restore23.check_recent(m, c)
            if op == "feedback21":
                result = live21.feedback(c, m, ident, p.get("choice"))
            elif op == "schedule21":
                result = live21.schedule(c, p.get("days"))
            elif op == "retry21":
                result = delivery.retry(c, ident, p.get("kind"), p.get("channel"))
            elif op == "response20":
                result = response20.decide(m, c, ident, p.get("choice"), p.get("note"))
            elif op == "review":
                guard.review(c, ident, p)
            elif op == "settings11":
                guard.configure(c, p.get("settings"))
            elif op == "versions-check":
                result = guard.verify(m, c, True)
            elif op in ("drill", "bulk", "bundle"):
                result = recovery11.run(m, c, op, ident, p.get("secret"))
            elif op == "stamp":
                result = guard.watermark(m, c, ident, digest)
            elif op == "lookup":
                result = guard.lookup(c, p.get("code", ""))
            elif op == "usb-state":
                media11.record(m, c, p.get("key"), p.get("state"))
                media11.check(m, c)
            elif op == "case":
                cases.update(c, m.endpoint, ident, p)
            elif op == "policy":
                changed = policy(p.get("policy"))
                c.execute(
                    "INSERT OR REPLACE INTO vsx_meta VALUES('policy10',?)",
                    (secure.encode(changed).decode(),),
                )
                store.audit(
                    c, "POLICY_UPDATED", "work hours, classification and handling"
                )
            elif op == "verify-audit":
                m.audit_check = secure.verify(c, m.path)
                result = {
                    "result": "Audit check passed"
                    if m.audit_check["ok"]
                    else "Audit mismatch detected"
                }
            elif op == "decoy":
                result = vault.decoy(m, c)
            elif op in ("restore", "verify"):
                result = vault.recover(m, c, ident, op == "restore")
                if op == "restore":
                    from . import restore23

                    result["proof23"] = restore23.compare(
                        m, c, ident, result["result"], store.now()
                    )
            elif op == "request":
                dept = c.execute(
                    "SELECT dept FROM v10_users WHERE username=?", (who,)
                ).fetchone()[0]
                allowed = secure.config(c)["departments"]
                if role != "ADMIN" and allowed and dept not in allowed:
                    raise HTTPException(
                        403, "Your department cannot request transfers."
                    )
                result = vault.request(m, c, ident, digest)
            elif op in ("approve", "deny"):
                result = vault.decide(m, c, ident, op == "approve")
            elif op == "hold":
                result = vault.hold(m, c, ident, digest)
            elif op == "release":
                result = vault.release(m, c, ident)
            elif op == "account":
                result = access.create(c, p)
            elif op == "disable":
                name = p.get("name")
                if (
                    name == "local-admin"
                    or not c.execute(
                        "UPDATE v10_users SET enabled=0 WHERE username=? AND enabled=1",
                        (name,),
                    ).rowcount
                ):
                    raise ValueError("Select an active reviewer")
                store.audit(c, "ACCOUNT_DISABLED", name)
            elif op == "pair":
                result = signals.pair(m, c, p.get("name", ""))
            elif op == "unpair":
                if not c.execute(
                    "UPDATE v10_agents SET enabled=0 WHERE name=?", (p.get("name"),)
                ).rowcount:
                    raise ValueError("Unknown pairing")
                store.audit(c, "PAIRING_REVOKED", p["name"])
            elif op == "import":
                result = signals.ingest(m, c, p.get("source"), p.get("data", ""))
            else:
                raise ValueError("Unknown operation")
        if op == "disable":
            keys.revoke(name)
        if changed is not None:
            m.policy = changed
            m.ocr_index = ocr21.index(m)
        if op in ("policy", "approve", "hold", "decoy"):
            m.scan()
        if changed is not None:
            with store.db(m.path, True) as c:
                bridge.pull(m, c)
                report.schedule(m, c)
    return result
