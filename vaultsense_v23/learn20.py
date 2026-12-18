"""Small offline, unsupervised nearest-neighbour model for attributed active hours."""

import math
import re
import statistics
from collections import defaultdict
from datetime import UTC, datetime, timedelta

from . import store

MIN_HOURS = 24
MAX_HOURS = 96
LIMIT = 2400
FEATURES = ("events", "objects", "denials", "sensitive matches", "processes")
FLOORS = (1.0, 1.0, 1.0, 1.0, 1.0)
DENIED = re.compile(r"deni|fail|reject|unauthorized", re.I)


def vector(rows, sensitive):
    ids = {r["path_id"] or r["digest"] for r in rows}
    apps = {r["process"] for r in rows}
    return (
        len(rows),
        len(ids - {None, ""}),
        sum(bool(DENIED.search(r["kind"])) for r in rows),
        sum(r["digest"] in sensitive for r in rows if r["digest"]),
        len(apps - {None, ""}),
    )


def estimate(prior, current):
    # Fit robust per-feature scales and leave the most recent hour out of the training set.
    hist = prior[:MAX_HOURS]
    if len(hist) < MIN_HOURS:
        return dict(
            state="LEARNING", ratio=None, expected=None, reasons=[], distance=None
        )
    med = tuple(statistics.median(x) for x in zip(*hist))
    scale = tuple(
        max(floor, 1.4826 * statistics.median(abs(v - m) for v in col))
        for m, floor, col in zip(med, FLOORS, zip(*hist))
    )

    def standardize(v):
        return tuple((a - b) / s for a, b, s in zip(v, med, scale))

    train = list(map(standardize, hist))

    # Mean Euclidean distance to five nearest neighbours, including duplicate normal observations.
    def dist(x, skip=None):
        return (
            sum(sorted(math.dist(x, t) for j, t in enumerate(train) if j != skip)[:5])
            / 5
        )

    reference = sorted(dist(v, i) for i, v in enumerate(train))
    cutoff = max(3.0, 1.25 * reference[math.ceil(0.95 * len(reference)) - 1])
    z = standardize(current)
    score = dist(z)
    high = [i for i in sorted(range(len(z)), key=lambda i: -z[i]) if z[i] >= 2.0]
    unusual = bool(high) and score > cutoff
    return dict(
        state="UNUSUAL" if unusual else "TYPICAL",
        ratio=round(score / cutoff, 2),
        expected=round(cutoff, 2),
        distance=round(score, 2),
        reasons=[
            f"{FEATURES[i].capitalize()} {current[i]} vs median {med[i]:g}"
            for i in high[:3]
        ],
    )


def profiles(events, sensitive, now):
    by = defaultdict(lambda: defaultdict(list))
    for e in events:
        if not e["host"] or not e["actor"] or e["source"] == "Signed inventory":
            continue
        if not now - timedelta(days=30) <= datetime.fromisoformat(e["stamp"]) <= now:
            continue
        by[(e["source"], e["host"], e["actor"])][e["stamp"][:13]].append(e)
    result = []
    for (source, host, actor), hours in list(by.items())[:40]:
        latest, *past = sorted(hours, reverse=True)[: 1 + MAX_HOURS]
        v = vector(hours[latest], sensitive)
        fit = estimate([vector(hours[h], sensitive) for h in past], v)
        result.append(
            dict(
                source=source,
                host=host,
                actor=actor,
                bucket=latest + ":00",
                training=len(past),
                current=dict(zip(FEATURES, v)),
                **fit,
            )
        )
    result.sort(
        key=lambda z: (
            z["state"] != "UNUSUAL",
            z["state"] == "LEARNING",
            -(z["ratio"] or 0),
        )
    )
    return result


def evaluate(m, c):
    now = datetime.now(UTC).replace(tzinfo=None)
    tick = now.strftime("%Y-%m-%d %H:%M")
    count = c.execute("SELECT COALESCE(MAX(id),0) FROM v10_signals").fetchone()[0]
    hashes = frozenset(
        x[0]
        for x in c.execute(
            """SELECT f.sha256 FROM protected_files f JOIN vsx_files x ON f.id=x.file_id
         WHERE f.endpoint_id=? AND x.present=1 AND x.origin='SANDBOX' AND f.file_path LIKE 'protected/%'
         AND f.classification IN ('CONFIDENTIAL','RESTRICTED')""",
            (m.endpoint,),
        )
    )
    key = (tick, count, hashes)
    hit = getattr(m, "account_cache20", None)
    if hit and hit[0] == key:
        return hit[1]
    events = store.rows(
        c,
        """SELECT source,host,actor,stamp,kind,path_id,process,digest FROM v10_signals
        WHERE actor<>'' AND host<>'' AND stamp>=datetime('now','-30 days') AND stamp<=CURRENT_TIMESTAMP
        ORDER BY stamp DESC,id DESC LIMIT ?""",
        (LIMIT + 1,),
    )
    result = dict(
        profiles=profiles(events[:LIMIT], hashes, now),
        sample=min(len(events), LIMIT),
        capped=len(events) > LIMIT,
        minimum=MIN_HOURS,
    )
    m.account_cache20 = (key, result)
    return result


def review(m, c):
    from . import guard

    data = evaluate(m, c)
    for row in data["profiles"]:
        if row["state"] != "UNUSUAL":
            continue
        age = datetime.now(UTC).replace(tzinfo=None) - datetime.fromisoformat(
            row["bucket"]
        )
        if age > timedelta(hours=2):
            continue
        guard.warn(
            c,
            "Account model",
            [row[k] for k in ("source", "host", "actor", "bucket")],
            "Unusual account activity",
            f"{row['actor']} on {row['host']} · {row['bucket']} UTC · "
            + ", ".join(row["reasons"]),
            "Verify the source records and approved work. A statistical outlier cannot identify intent.",
            "MEDIUM",
            outbound=False,
        )
