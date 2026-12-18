"""Local cross-tool timeline. Never read arbitrary log paths, execute text or retain raw logs."""

import hashlib
import hmac
import ipaddress
import json
import math
import os
import random
import re
import secrets
import stat
import statistics
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import secure, store

NAMES = ("TraceForge", "Cyber Sentinel X", "Endpoint audit", "Cloud audit")
FEEDS = {
    "traceforge.jsonl": NAMES[0],
    "sentinel.jsonl": NAMES[1],
    "audit.jsonl": NAMES[2],
    "cloud.jsonl": NAMES[3],
}
ALLOWED = re.compile(r"[a-zA-Z0-9_@.$-]{1,48}")


def safe(v, size=48):
    return v if isinstance(v, str) and len(v) <= size and ALLOWED.fullmatch(v) else ""


def get(obj, *ks):
    for k in ks:
        if obj.get(k) not in ("", None):
            return obj[k]
    return ""


def stamp(s):
    if isinstance(s, (float, int)):
        try:
            s = datetime.fromtimestamp(s, UTC).isoformat()
        except OSError:
            raise ValueError("Invalid time") from None
    if not isinstance(s, str):
        raise ValueError("Use ISO 8601 timestamps")
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if not d.tzinfo:
        d = d.replace(tzinfo=UTC)
    return d.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")


def normalize(source, o):
    if not isinstance(o, dict) or source not in NAMES:
        raise ValueError("Unsupported event format")
    if (
        str(o.get("simulated", "")).lower() in ("true", "yes", "1")
        or "SIMULATED" in str(o.get("evidence_type", "")).upper()
        or str(o.get("data_source", "")).upper() in ("SIMULATED", "LAB", "DEMO")
        or "TRACEFORGE_TEST" in str(o.get("message", "")).upper()
    ):
        raise ValueError("Synthetic records are excluded from the review timeline")
    when = stamp(
        get(
            o,
            "timestamp",
            "observed_at",
            "time",
            "created_at",
            "detected_at",
            "last_seen",
            "timestamp_utc",
            "end_time",
            "ts",
            "time_utc",
            "first_seen_utc",
            "last_seen_utc",
            "generated_utc",
            "date",
        )
    )
    host = safe(get(o, "hostname", "host", "device", "endpoint", "asset"))
    actor = safe(get(o, "username", "actor", "user", "account", "login"))
    if host.casefold() in ("unknown", "none", "null", "-"):
        host = ""
    if actor.casefold() in ("unknown", "none", "null", "-"):
        actor = ""
    kind = get(
        o,
        "rule_id",
        "event_type",
        "incident_type",
        "kind",
        "type",
        "rule",
        "alert_type",
        "detection",
        "category",
        "action",
        "name",
        "evidence_type",
        "title",
    )
    if not kind and source == "TraceForge":
        kind = "Authentication event"
    if not kind and source == "Cyber Sentinel X":
        kind = "Network alert"
    if source == "Cyber Sentinel X" and isinstance(kind, str):
        kind = (
            re.sub(r"[^A-Za-z0-9_ .:/()-]", " ", kind).strip()[:80] or "Network alert"
        )
    if not isinstance(kind, str) or not re.fullmatch(
        r"[A-Za-z0-9_ .:/()-]{1,80}", kind
    ):
        raise ValueError("Missing event type")
    severity = str(get(o, "severity", "level", "risk_level")).upper()
    if severity not in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
        severity = "UNKNOWN"
    try:
        ip = str(
            ipaddress.ip_address(
                str(
                    get(
                        o,
                        "src_ip",
                        "source_ip",
                        "ip",
                        "client_ip",
                        "remote_ip",
                        "rhost",
                    )
                )
            )
        )
    except ValueError:
        ip = ""
    process = safe(str(get(o, "process", "comm", "executable", "unit")).split("/")[-1])
    digest = str(get(o, "sha256", "digest")).lower()
    if (
        source == "Endpoint audit"
        and digest
        and not re.fullmatch("[0-9a-f]{64}", digest)
    ):
        raise ValueError("Invalid audit fingerprint")
    if not re.fullmatch("[0-9a-f]{64}", digest):
        digest = ""
    path_id = str(get(o, "path_id", "object_id"))
    if (
        source == "Endpoint audit"
        and path_id
        and not re.fullmatch("[0-9a-f]{12,64}", path_id)
    ):
        raise ValueError("Invalid audit path identifier")
    path_id = path_id if re.fullmatch(r"[0-9a-f]{12,64}", path_id) else ""
    if source == "Endpoint audit" and "relative_path" in o:
        rel = o["relative_path"]
        if (
            not isinstance(rel, str)
            or not rel.startswith(("protected/", "external/"))
            or not rel.isprintable()
            or len(rel) > 512
            or any(p in ("", ".", "..") for p in rel.split("/"))
        ):
            raise ValueError("Expected a sandbox-relative path")
        name_hash = hashlib.sha256(rel.encode()).hexdigest()
        if path_id and path_id != name_hash:
            raise ValueError("Ambiguous audit path")
        path_id = name_hash
    return [source, host, when, actor, kind, severity, ip, process, digest, path_id]


def add(c, fields, ref=None):
    ref = ref or hashlib.sha256(secure.encode(fields)).hexdigest()
    return c.execute(
        """INSERT OR IGNORE INTO v10_signals(source,host,stamp,actor,kind,severity,ip,process,digest,path_id,ref)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (*fields, ref),
    ).rowcount


def pair(m, c, name):
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,48}", name):
        raise ValueError("Use a short endpoint name")
    if c.execute("SELECT 1 FROM v10_agents WHERE name=?", (name,)).fetchone():
        raise ValueError("Choose a new device name")
    k = secrets.token_bytes(32)
    c.execute(
        "INSERT INTO v10_agents(name,secret) VALUES(?,?)",
        (name, secure.encrypt(m.path, "agent", name, k)),
    )
    store.audit(c, "AGENT_PAIRED", name)
    return {"secret": k.hex()}


def ingest_snapshot(m, c, obj):
    s = obj["snapshot"]
    if not isinstance(s, dict):
        raise ValueError("Invalid snapshot")
    host = safe(s.get("host"))
    a = c.execute(
        "SELECT * FROM v10_agents WHERE name=? AND enabled=1", (host,)
    ).fetchone()
    if not a:
        raise ValueError("Pair this endpoint first")
    key = secure.decrypt(m.path, "agent", host, a["secret"])
    sig = hmac.new(key, secure.encode(s), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, str(obj.get("mac", ""))):
        raise ValueError("Snapshot signature rejected")
    if (
        not isinstance(s.get("os"), str)
        or not safe(s["os"])
        or s.get("media", "folder") not in ("folder", "removable")
    ):
        raise ValueError("Invalid signed metadata")
    if type(s["seq"]) != int or not a["last_seq"] < s["seq"] < 2**63:
        raise ValueError("Duplicate or older snapshot")
    when = stamp(s["stamp"])
    hostos = safe(s["os"])
    items = s["items"]
    if not isinstance(items, list) or len(items) > 300:
        raise ValueError("Expected up to 300 items")
    skipped = s.get("skipped", 0)
    if type(skipped) != int or not 0 <= skipped <= 99999:
        raise ValueError("Invalid skip count")
    identifiers = set()
    evidence = matched = 0
    for pair in items:
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not all(isinstance(y, str) for y in pair)
        ):
            raise ValueError("Invalid signed item")
        ident, digest = pair
        if not re.fullmatch("[a-f0-9]{24}", ident) or not re.fullmatch(
            "[a-f0-9]{64}", digest
        ):
            raise ValueError("Invalid item identifier")
        if ident in identifiers:
            raise ValueError("Duplicate inventory identifier")
        identifiers.add(ident)
    # Validate the whole report before any writes, including in a batch feed.
    for ident, digest in items:
        if match(c, m.endpoint, digest):
            matched += 1
            evidence += add(
                c,
                [
                    "Signed inventory",
                    host,
                    when,
                    "",
                    "Removable match"
                    if s.get("media") == "removable"
                    else "Endpoint match",
                    "HIGH",
                    "",
                    "",
                    digest,
                    ident,
                ],
                hashlib.sha256(
                    secure.encode([host, ident, digest, s.get("media")])
                ).hexdigest(),
            )
    from .center20 import record_snapshot

    record_snapshot(c, s, when, skipped, matched)
    c.execute(
        "INSERT OR REPLACE INTO v11_receipts VALUES(?,?,?)",
        (host, store.now(), skipped),
    )
    c.execute("UPDATE v10_agents SET last_seq=? WHERE name=?", (s["seq"], host))
    c.execute(
        "INSERT OR REPLACE INTO v10_sessions VALUES(?,?,?,?,?)",
        (host, when, host, hostos, len(items)),
    )
    if evidence or not a["last_seq"]:
        store.audit(
            c, "AGENT_SNAPSHOT", f"{host} · {len(items)} files · {evidence} matches"
        )
    return {
        "result": f"{len(items)} files · {evidence} sensitive matches · {int(s.get('skipped', 0))} skipped"
    }


def ingest(m, c, source, body):
    if not isinstance(body, str) or len(body.encode()) > 262144:
        raise ValueError("Import up to 256 KiB")
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        try:
            doc = [json.loads(x) for x in body.splitlines() if x.strip()]
        except (ValueError, RecursionError):
            raise ValueError("Expected JSON or one JSON object per line") from None
    if isinstance(doc, dict) and "snapshot" in doc:
        return ingest_snapshot(m, c, doc)
    if isinstance(doc, dict):
        doc = next(
            (
                doc[k]
                for k in ("alerts", "events", "incidents", "items", "data")
                if isinstance(doc.get(k), list)
            ),
            [doc],
        )
    if not isinstance(doc, list) or not 1 <= len(doc) <= 500:
        raise ValueError("Use 1–500 events")
    new = bad = 0
    for event in doc:
        try:
            fields = normalize(source, event)
        except (TypeError, ValueError, OverflowError):
            bad += 1
            continue
        new += add(c, fields)
    if bad == len(doc):
        raise ValueError("No supported events. Check timestamps and event types.")
    if new:
        store.audit(c, "EVENT_IMPORT", f"{source} · {new}")
    return {
        "result": f"{new} added · {bad} unsupported · {len(doc) - new - bad} duplicates"
    }


def match(c, ep, dig):
    return bool(
        dig
        and c.execute(
            """SELECT 1 FROM protected_files p JOIN vsx_files x ON x.file_id=p.id
             WHERE p.endpoint_id=? AND x.origin='SANDBOX' AND x.present=1 AND p.file_path LIKE 'protected/%'
             AND p.classification IN ('CONFIDENTIAL','RESTRICTED') AND p.sha256=?""",
            (ep, dig),
        ).fetchone()
    )


def readfeeds(m, c):
    folder = m.root / "sandbox" / "feeds"
    if folder.exists() and not folder.is_symlink():
        sources = dict(FEEDS)
        for x in c.execute("SELECT name FROM v10_agents WHERE enabled=1 LIMIT 32"):
            if safe(x[0]):
                sources[x[0] + ".vsx.json"] = "Signed inventory"
        for filename, source in sources.items():
            p = folder / filename
            if not p.exists():
                continue
            try:
                s = p.lstat()
                if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_size > 262144:
                    raise ValueError
                if m.feed_seen.get(filename) == (s.st_mtime_ns, s.st_ino):
                    continue
                with os.fdopen(
                    os.open(p, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), "rb"
                ) as f:
                    if not os.path.samestat(os.fstat(f.fileno()), s):
                        raise ValueError
                    body = f.read(262145).decode()
                if source == "Signed inventory":
                    doc = json.loads(body)
                    if (
                        not isinstance(doc, dict)
                        or not isinstance(doc.get("snapshot"), dict)
                        or doc["snapshot"].get("host") != filename[:-9]
                    ):
                        raise ValueError
                    if c.execute(
                        "SELECT last_seq FROM v10_agents WHERE name=?", (filename[:-9],)
                    ).fetchone()[0] == doc["snapshot"].get("seq"):
                        m.feeds[filename] = "No new snapshot"
                        m.feed_seen[filename] = (s.st_mtime_ns, s.st_ino)
                        continue
                res = ingest(m, c, source, body)
                m.feeds[filename] = res["result"]
                m.feed_seen[filename] = (s.st_mtime_ns, s.st_ino)
            except (ValueError, TypeError, KeyError, OSError, RecursionError):
                m.feeds[filename] = "Unsupported or incomplete file"


def devices():
    root = Path("/sys/class/block")
    if not root.is_dir():
        return None
    out = {}
    for p in root.iterdir():
        if (p / "partition").exists():
            continue
        try:
            removable = (p / "removable").read_text().strip() == "1"
            usb = any(re.fullmatch("usb[0-9]+", x) for x in p.resolve().parts)
            if not (usb or removable) or p.name.startswith("sr"):
                continue
            model = (
                (p / "device/model").read_text().strip()[:48]
                if (p / "device/model").is_file()
                else "Unknown"
            )
            out[p.name] = (model, int(removable))
        except OSError:
            continue
    return out


def sample_devices(m, c):
    now = devices()
    if now is None:
        return
    prev = m.media
    for k in set(prev or {}) | set(now):
        if k not in now:
            action = "Disconnected"
        elif not prev or k not in prev:
            action = "Present" if prev is None else "Connected"
        elif prev[k] != now[k]:
            action = "Changed"
        else:
            continue
        model, r = now.get(k) or prev[k]
        c.execute(
            "INSERT INTO v10_devices(stamp,action,label,model,removable) VALUES(?,?,?,?,?)",
            (store.now(), action, k, model, r),
        )
    m.media = now


def forest(values, x):
    """Deterministic one-dimensional isolation forest for active-hour counts."""
    rng = random.Random(9941)

    def norm(n):
        return (
            (2 * (math.log(n - 1) + 0.5772156649) - 2 * (n - 1) / n)
            if n > 2
            else (1 if n == 2 else 0)
        )

    def path(v, d):
        if d >= 7 or len(v) < 2 or min(v) == max(v):
            return d + norm(len(v))
        split = rng.uniform(min(v), max(v))
        return path([a for a in v if (a < split) == (x < split)], d + 1)

    n = min(len(values), 64)
    return round(
        2
        ** (
            -statistics.mean(path(rng.sample(values, n), 0) for _ in range(32))
            / norm(n)
        ),
        3,
    )


def behaviour(events, policy):
    groups = {}
    for a in events:
        if not a["actor"] or not a["host"]:
            continue
        groups.setdefault((a["host"], a["actor"]), []).append(a)
    out = []
    for (host, actor), ev in list(groups.items())[:40]:
        hours = {}
        for a in ev:
            hours.setdefault(a["stamp"][:13], []).append(a)
        bucket = next(iter(hours))
        recent = hours[bucket]
        prior = [len(v) for v in list(hours.values())[1:]]
        count = len(recent)
        denied = sum(
            bool(re.search("deni|fail|reject|unauthorized", x["kind"], re.I))
            for x in recent
        )
        unique = len(
            set(
                x["path_id"] or x["digest"]
                for x in recent
                if x["path_id"] or x["digest"]
            )
        )
        hour = (
            datetime.fromisoformat(recent[0]["stamp"])
            + timedelta(minutes=policy["offset"])
        ).hour
        score = 0
        why = []
        if denied >= 3:
            score += 35
            why.append("Repeated denials or failures")
        if unique >= policy["access_limit"]:
            score += 35
            why.append("Bulk object activity")
        if policy["after"] and not policy["start"] <= hour < policy["end"]:
            score += 15
            why.append("Outside work hours")
        if len(prior) >= 6 and count > statistics.mean(prior) + 3 * max(
            statistics.pstdev(prior), 1
        ):
            score += 20
            why.append("Above historical volume")
        model = (
            forest(prior, count) if len(prior) >= 24 and len(set(prior)) > 1 else None
        )
        if model and model > 0.65:
            score += 15
            why.append("Unusual active hour")
        if any(x["severity"] in ("HIGH", "CRITICAL") for x in recent):
            score += 20
            why.append("High source severity")
        out.append(
            dict(
                host=host,
                actor=actor,
                bucket=bucket,
                count=count,
                score=min(score, 100),
                why=why,
                training=len(prior),
                model=model,
            )
        )
    return sorted(out, key=lambda x: -x["score"])


def context(m, c):
    events = store.rows(
        c, "SELECT * FROM v10_signals ORDER BY stamp DESC,id DESC LIMIT 1200"
    )
    policy = secure.config(c)
    for row in events[:100]:
        row["links"] = []
        if row["digest"] and match(c, m.endpoint, row["digest"]):
            row["links"].append("Current protected fingerprint")
        when = datetime.fromisoformat(row["stamp"])
        for other in events[:200]:
            if (
                other["source"] == row["source"]
                or abs((when - datetime.fromisoformat(other["stamp"])).total_seconds())
                > 600
            ):
                continue
            shared = [
                k for k in ("ip", "host", "digest") if row[k] and row[k] == other[k]
            ]
            if shared:
                row["links"].append(other["source"] + " · " + ", ".join(shared))
        row["links"] = list(dict.fromkeys(row["links"]))[:6]
        if row["host"] or row["digest"]:
            related = store.rows(
                c,
                """SELECT DISTINCT l.cid FROM file_events e JOIN vsx_evidence v ON v.event_id=e.id
             JOIN protected_files f ON e.file_id=f.id JOIN endpoints d ON d.id=f.endpoint_id
             JOIN security_alerts a ON a.event_id=e.id JOIN v10_links l ON l.aid=a.id
             WHERE e.data_source='SANDBOX' AND f.endpoint_id=? AND e.observed_at BETWEEN datetime(?,'-10 minutes') AND datetime(?,'+10 minutes')
             AND (v.sha256=? OR d.hostname=?) ORDER BY l.cid DESC LIMIT 3""",
                (m.endpoint, row["stamp"], row["stamp"], row["digest"], row["host"]),
            )
            row["links"] += ["VaultSense case #" + str(r["cid"]) for r in related]
    return dict(
        events=events[:100],
        scores=behaviour(events, policy),
        feeds=dict(m.feeds),
        media=m.media,
        devices=store.rows(c, "SELECT * FROM v10_devices ORDER BY id DESC LIMIT 40"),
        agents=store.rows(
            c,
            """SELECT a.name,a.enabled,s.host,s.stamp,s.os,s.items FROM v10_agents a
             LEFT JOIN v10_sessions s ON s.name=a.name ORDER BY a.name""",
        ),
    )
