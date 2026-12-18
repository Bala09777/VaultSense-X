"""Admin-only local readiness. No enterprise-wide score or inferred attribution."""

from . import cases, guard, store


def snapshot(m, c, coverage, mfa):
    checks = []

    def add(title, state, detail, link, page):
        checks.append(
            dict(title=title, state=state, detail=detail, link=link, page=page)
        )

    age = guard.age(m.status["last_scan"])
    blocked = (
        m.status["error"] or m.status["issues"] or m.status.get("background") is False
    )
    live = m.worker is not None and m.worker.is_alive()
    if blocked:
        add(
            "File monitor",
            "urgent",
            "Incomplete scan or service error. Last inventory may be stale.",
            "Inspect scan",
            "home",
        )
    elif age is None or not live:
        add(
            "File monitor",
            "unknown",
            "Waiting for a running monitor and a completed scan.",
            "Inspect scan",
            "home",
        )
    elif age > 2 or age < 0:
        add(
            "File monitor",
            "urgent",
            "Last scan is stale or the system clock changed.",
            "Inspect scan",
            "home",
        )
    else:
        add(
            "File monitor",
            "ok",
            m.status["mode"] + " · last scan within two minutes.",
            "Overview",
            "home",
        )
    unknown = blocked or not live or age is None or age < 0 or age > 2
    counts = dict(
        c.execute(
            "SELECT a.rule_id,COUNT(*) "
            + cases.JOIN
            + " WHERE f.endpoint_id=? AND e.data_source='SANDBOX' AND a.status IN ('OPEN','INVESTIGATING') GROUP BY a.rule_id",
            (m.endpoint,),
        )
    )
    partial = counts.get("VS-13", 0)
    secrets = counts.get("VS-14", 0)
    for title, count, what in [
        ("Possible secrets", secrets, "secret-pattern"),
        ("Protected excerpts", partial, "text-overlap"),
    ]:
        add(
            title,
            "urgent" if count else "unknown" if unknown else "ok",
            f"{count} active {what} "
            + ("finding" if count == 1 else "findings")
            + " in My sandbox.",
            "Review cases",
            "cases",
        )
    total, checked = coverage["total"], coverage["checked"]
    bad = coverage["saved"] < total or any(
        r["status"] == "FAILED" for r in coverage["problems"]
    )
    add(
        "Encrypted versions",
        "urgent"
        if bad
        else "unknown"
        if not total
        else "review"
        if checked != total or coverage["uncertain"]
        else "ok",
        f"Verified in 24 hours · {checked} of {total} current protected versions."
        if total
        else "No protected sandbox files to verify.",
        "View coverage",
        "coverage",
    )
    rows = store.rows(
        c,
        """SELECT x.mode,x.reasons,f.classification FROM protected_files f JOIN vsx_files x ON f.id=x.file_id
        WHERE f.endpoint_id=? AND x.present=1 AND x.origin='SANDBOX'""",
        (m.endpoint,),
    )
    wide = sum(
        bool(r["mode"] & 0o022)
        and r["classification"] in ("RESTRICTED", "CONFIDENTIAL")
        for r in rows
    )
    hashed = sum("hash only" in r["reasons"] for r in rows)
    add(
        "File permissions",
        "review" if wide else "unknown" if not rows or unknown else "ok",
        "One sensitive file allows group or other writes."
        if wide == 1
        else f"{wide} sensitive files allow group or other writes.",
        "Check files",
        "files",
    )
    add(
        "Text coverage",
        "review" if hashed else "unknown" if not rows or unknown else "ok",
        f"Hash-only coverage · {hashed} of {len(rows)} inventoried files.",
        "Inspect files",
        "files",
    )
    seal = m.audit_check
    add(
        "Audit integrity",
        "urgent"
        if seal["ok"] is False
        else "ok"
        if seal["ok"] and m.status.get("background") is not False
        else "unknown",
        "Audit verification found a mismatch."
        if seal["ok"] is False
        else f"{seal['n']} records at the last successful check."
        if seal["ok"]
        else "No completed audit check yet.",
        "Verify log",
        "audit",
    )
    add(
        "Admin sign-in",
        "ok" if mfa else "review",
        "One-time code and authenticator enabled."
        if mfa
        else "One-time code enabled. Authenticator is optional.",
        "Account settings",
        "settings",
    )
    failed = c.execute("""SELECT count(*) FROM (SELECT stamp,status FROM v10_notify UNION ALL SELECT stamp,state FROM v11_dispatch)
        WHERE status='FAILED' AND stamp>=datetime('now','-24 hours')""").fetchone()[0]
    add(
        "Delivery errors",
        "review" if failed else "ok",
        "One submission failed in 24 hours."
        if failed == 1
        else f"{failed} failed submissions in 24 hours. Receipt is unverified.",
        "See channels",
        "settings",
    )
    other = sum(counts.values()) - partial - secrets
    add(
        "Other alerts",
        "review" if other else "unknown" if unknown else "ok",
        "One other file alert is open or under review."
        if other == 1
        else f"{other} other file alerts are open or under review.",
        "Review alerts",
        "alerts",
    )
    order = ("urgent", "review", "unknown", "ok")
    return dict(
        checks=sorted(checks, key=lambda item: order.index(item["state"])),
        counts={k: sum(x["state"] == k for x in checks) for k in order},
        partial=partial,
        secrets=secrets,
        versions=checked,
        total=total,
    )
