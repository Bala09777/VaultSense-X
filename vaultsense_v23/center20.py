"""Local analysis for the Risk center. Signed inventory history and event heatmap."""

import json
from datetime import UTC, datetime, timedelta

from . import cases, discovery20, guard, learn20, response20, scanner, store


def record_snapshot(c, s, reported, skipped, matched):
    # Called only after signature, host, item, size and sequence validation.
    name = s["host"]
    mode = s.get("media", "folder")
    if mode not in ("folder", "removable"):
        raise ValueError("Unknown signed inventory type")
    entries = dict(s["items"])
    if len(entries) != len(s["items"]):
        raise ValueError("Duplicate inventory identifier")
    prior = c.execute(
        "SELECT inventory FROM v20_inventory WHERE name=? AND media=?", (name, mode)
    ).fetchone()
    add = changed = absent = None
    if not skipped:
        if prior:
            prev = json.loads(prior[0])
            add = len(entries.keys() - prev.keys())
            absent = len(prev.keys() - entries.keys())
            changed = sum(entries[k] != prev[k] for k in entries.keys() & prev.keys())
        c.execute(
            """INSERT OR REPLACE INTO v20_inventory(name,media,inventory,seq) VALUES(?,?,?,?)""",
            (name, mode, json.dumps(entries, separators=(",", ":")), s["seq"]),
        )
    c.execute(
        """INSERT INTO v20_fleet(name,media,seq,reported,received,total,matches,skipped,added,changed,absent)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (
            name,
            mode,
            s["seq"],
            reported,
            store.now(),
            len(entries),
            matched,
            skipped,
            add,
            changed,
            absent,
        ),
    )
    c.execute(
        """DELETE FROM v20_fleet WHERE id IN
          (SELECT id FROM v20_fleet WHERE name=? AND media=? ORDER BY id DESC LIMIT -1 OFFSET 24)""",
        (name, mode),
    )


def fleet(c):
    hosts = guard.endpoints(c)
    for h in hosts:
        h["history"] = store.rows(
            c,
            """SELECT media,seq,reported,received,total,matches,skipped,added,changed,absent
            FROM v20_fleet WHERE name=? ORDER BY id DESC LIMIT 12""",
            (h["name"],),
        )
        if h["history"]:
            current = c.execute(
                "SELECT last_seq FROM v10_agents WHERE name=?", (h["name"],)
            ).fetchone()[0]
            h["current"] = (
                h["history"][0] if h["history"][0]["seq"] == current else None
            )
        else:
            h["current"] = None
        for r in h["history"]:
            r.pop("seq")
    return sorted(hosts, key=lambda h: (h["health"] == "RECENT", h["name"]))


def heat(c, ep, offset, now=None):
    now = now or datetime.now(UTC).replace(tzinfo=None)
    shift = timedelta(minutes=offset)
    start = (now + shift).replace(
        hour=0, minute=0, second=0, microsecond=0
    ) - timedelta(days=6)

    def fmt(t):
        return t.strftime("%Y-%m-%d %H:%M:%S")

    days = [(start + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(7)]
    cells = [[dict(count=0, peak=0, latest=[]) for _ in range(8)] for _ in range(7)]
    # Count each observed event once even if several rules matched it.
    rows = c.execute(
        """SELECT e.id,e.observed_at,MAX(a.risk_score) AS risk,GROUP_CONCAT(DISTINCT a.rule_id) rules,
            MAX(l.cid) cid"""
        + cases.JOIN
        + cases.LINK
        + """
          WHERE f.endpoint_id=? AND e.data_source='SANDBOX' AND e.observed_at>=? AND e.observed_at<=?
          AND a.rule_id IN ('VS-01','VS-08','VS-13','VS-14')
          GROUP BY e.id ORDER BY e.observed_at DESC,e.id DESC""",
        (ep, fmt(start - shift), fmt(now)),
    )
    total = 0
    for r in rows:
        local = datetime.fromisoformat(r["observed_at"]) + shift
        cell = cells[(local - start).days][local.hour // 3]
        cell["count"] += 1
        total += 1
        cell["peak"] = max(cell["peak"], r["risk"])
        if len(cell["latest"]) < 5:
            cell["latest"].append(
                dict(
                    time=local.strftime("%H:%M:%S"),
                    id=r["id"],
                    rules=r["rules"],
                    cid=r["cid"],
                )
            )
    return dict(days=days, cells=cells, total=total, offset=offset)


def discovery(c, ep):
    files = [f for f in store.files(c, ep) if f["origin"] == "SANDBOX"]
    out = []
    for f in files:
        tags = discovery20.categories(f["reasons"])
        if f["classification"] in scanner.SENSITIVE or "Shared text" in tags:
            out.append(
                dict(
                    path=f["file_path"],
                    id=f["id"],
                    label=f["classification"],
                    categories=tags,
                    reasons=f["reasons"],
                    size=f["file_size"],
                )
            )
    out.sort(
        key=lambda f: (
            not f["path"].startswith("external/"),
            f["label"] != "RESTRICTED",
            f["path"],
        )
    )
    return dict(
        items=out,
        total=len(files),
        hashed=sum(any("hash only" in x for x in f["reasons"]) for f in files),
    )


def snapshot(m, c, role):
    from . import response23

    alert = store.rows(
        c,
        """SELECT a.id,a.description,a.status,e.observed_at,l.cid """
        + cases.JOIN
        + cases.LINK
        + """ WHERE f.endpoint_id=? AND e.data_source='SANDBOX' AND a.rule_id='VS-15'
              ORDER BY (a.status IN ('OPEN','INVESTIGATING')) DESC,a.id DESC LIMIT 10""",
        (m.endpoint,),
    )
    return dict(
        scope="SANDBOX",
        map=heat(c, m.endpoint, m.policy["offset"]),
        fleet=fleet(c),
        model=learn20.evaluate(m, c),
        discovery=discovery(c, m.endpoint),
        automation23=response23.policy(m, c),
        proposals=response20.queue(m, c, role == "ADMIN"),
        counts=response20.counts(c, m.endpoint),
        warnings=alert,
        uncertain=bool(m.status["issues"] or m.status["error"]),
        last=m.status["last_scan"],
        mode=m.status["mode"],
        authorised=role == "ADMIN",
    )
