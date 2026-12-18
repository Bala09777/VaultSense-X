"""One local endpoint and two monitored, non-production folders."""

import hashlib
import json
import logging
import os
import secrets
import threading
import time
from collections import deque
from contextlib import suppress
from datetime import UTC, datetime, timedelta

from . import (
    cases,
    detection15,
    discovery20,
    live21,
    sensor22,
    trace22,
    ocr21,
    response20,
    scanner,
    secure,
    store,
    vault,
)
from .scanner import SENSITIVE

log = logging.getLogger("vaultsense")
RULES = {
    "VS-15": ("Ransomware early warning", "CRITICAL", 95),
    "VS-13": ("Possible protected excerpt", "HIGH", 82),
    "VS-14": ("Possible exposed secret", "HIGH", 88),
    "VS-09": ("Unusual file extension", "HIGH", 72),
    "VS-10": ("Decoy changed or missing", "CRITICAL", 95),
    "VS-11": ("Sensitive activity outside policy hours", "MEDIUM", 52),
    "VS-12": ("Possible rename", "LOW", 20),
    "VS-01": ("Sensitive file in external folder", "HIGH", 80),
    "VS-02": ("Restricted pattern identified", "HIGH", 75),
    "VS-03": ("Sensitive file changed", "MEDIUM", 50),
    "VS-04": ("Sensitive file removed", "MEDIUM", 55),
    "VS-05": ("Sensitive content reappeared", "HIGH", 78),
    "VS-06": ("Rapid changes across files", "HIGH", 85),
    "VS-07": ("File mode bits added", "MEDIUM", 60),
    "VS-08": ("Matching sensitive content outside", "HIGH", 85),
}


def finding(c, event, code, detail):
    title, level, score = RULES[code]
    c.execute(
        """INSERT INTO security_alerts(event_id,rule_id,title,description,severity,risk_score)
       VALUES (?,?,?,?,?,?)""",
        (event, code, title, detail, level, score),
    )


def write_event(
    c, fid, path, kind, origin, digest, prior, label, reasons, mode, details
):
    event = c.execute(
        """INSERT INTO file_events(file_id,event_type,source_path,data_source)
                         VALUES(?,?,?,?)""",
        (fid, kind, path, origin),
    ).lastrowid
    c.execute(
        "INSERT INTO vsx_evidence VALUES(?,?,?,?,?,?,?)",
        (event, digest, prior, label, reasons, mode, details),
    )
    return event


def permission_detail(before, after):
    changes = []
    if before["mode"] != after.mode:
        changes.append(f"Mode {before['mode']:04o} to {after.mode:04o}")
    if before["uid"] != after.uid or before["gid"] != after.gid:
        changes.append("Owner or group changed")
    return changes


class Monitor:
    def __init__(self, root, path, endpoint):
        self.root, self.path, self.endpoint = root, path, endpoint
        self.cache = {}
        self.ocr_gate = threading.Lock()
        self.cached_keywords = None
        with store.db(path) as c:
            self.policy = secure.config(c)
        self.ocr_index = ocr21.index(self)
        self.feed_seen = {}
        self.feeds = {}
        self.media = None
        self.guard_usb = []
        self.guard_mail = {}
        self.guard_errors = []
        self.guard_scans = {}
        self.mail_seen = {}
        self.background = None
        self.audit_check = {"ok": None, "n": 0}
        self.status_lock = threading.Lock()
        self.lock = threading.RLock()
        self.status = {
            "last_scan": None,
            "issues": {},
            "seen": 0,
            "elapsed_ms": None,
            "mode": "Manual",
            "error": None,
        }
        self.stop_flag = threading.Event()
        self.dirty = threading.Event()
        self.trace22 = sensor22.Sensor(root, self.dirty)
        self.capture22 = False
        self.observer = self.worker = None
        self.last_full = self.last_pulse = 0.0
        self.burst = deque()
        self.last_burst = -60.0

    def _sync(self, c, found, issues, tick, force, trigger):
        ep = self.endpoint
        after = c.execute("SELECT COALESCE(MAX(id),0) FROM file_events").fetchone()[0]
        prior = {
            r["file_path"]: r
            for r in c.execute(store.FILES_SQL + " AND x.present=1", (ep,))
        }
        examples = dict(c.execute("SELECT file_path,sha256 FROM vsx_examples"))
        lab_hashes = set(examples.values())
        origins = {
            p: ("SIMULATED" if v.digest in lab_hashes else "SANDBOX")
            for p, v in found.items()
        }
        protected = {
            (f.digest, origins[p])
            for p, f in found.items()
            if p.startswith("protected/") and f.classification in SENSITIVE
        }
        reuse = getattr(self, "overlap_cache", None)
        if reuse and self.cache == found and reuse[0] == origins:
            overlaps = reuse[1]
        else:
            overlaps = discovery20.expanded(found, origins, SENSITIVE)
        decoys = dict(c.execute("SELECT path,digest FROM v10_decoys"))
        policy = self.policy
        hour = (datetime.now(UTC) + timedelta(minutes=policy["offset"])).hour
        away = policy["after"] and not (policy["start"] <= hour < policy["end"])
        missing = {}
        total = 0
        recent = deque((t, p) for t, p in self.burst if tick - t < 30)
        last_burst = self.last_burst
        changed_event = None
        new_hits = set()
        if not issues:
            for path, row in prior.items():
                if path in found:
                    continue
                event = write_event(
                    c,
                    row["id"],
                    path,
                    "DELETED",
                    row["origin"],
                    row["sha256"],
                    row["sha256"],
                    row["classification"],
                    row["reasons"],
                    row["mode"],
                    "Absent on a complete rescan",
                )
                c.execute(
                    "UPDATE vsx_files SET present=0 WHERE file_id=?", (row["id"],)
                )
                missing.setdefault((row["origin"], row["sha256"]), []).append(path)
                if path in decoys:
                    finding(
                        c,
                        event,
                        "VS-10",
                        "A registered decoy was absent on a complete inventory.",
                    )
                if row["classification"] in SENSITIVE:
                    finding(
                        c,
                        event,
                        "VS-04",
                        "A previously sensitive path is absent. A rename is also possible.",
                    )
                if row["origin"] == "SANDBOX" and path.startswith("protected/"):
                    recent.append((tick, path))
                    changed_event = event
                total += 1

        for path, sample in sorted(found.items()):
            prev = prior.get(path)
            zone = path.split("/", 1)[0]
            origin = origins[path]
            from .guard import trace_mark

            trace_mark(c, path, sample, origin)
            label = sample.classification
            digest = sample.digest
            details = permission_detail(prev, sample) if prev else []
            content = bool(prev and prev["sha256"] != digest)
            old_reasons = json.loads(prev["reasons"]) if prev else []
            overlap = overlaps.get(path)
            reason_list = list(sample.reasons)
            if overlap:
                reason_list = [x for x in reason_list if x != "No rule matched"] + [
                    overlap
                ]
            elif issues and prev and not content and prev["origin"] == origin:
                # A partial walk cannot disprove a previously established local match.
                reason_list.extend(
                    x for x in old_reasons if x.startswith(detection15.PREFIX)
                )
            secrets_found = detection15.indications(sample.reasons)
            same_version = bool(prev and not content and prev["origin"] == origin)
            fresh_overlap = bool(
                overlap and (not same_version or overlap not in old_reasons)
            )
            fresh_secret = bool(
                secrets_found
                and (
                    not same_version or any(x not in old_reasons for x in secrets_found)
                )
            )
            previous_rules = set()
            if (
                same_version
                and not self.status["last_scan"]
                and (fresh_overlap or secrets_found or prev["classification"] != label)
            ):
                # A previous release can replace the current label and reasons. Check immutable
                # observations of this uninterrupted version before reissuing an alert.
                history = c.execute(
                    """SELECT a.rule_id, a.description FROM security_alerts a
                       JOIN file_events e ON e.id=a.event_id JOIN vsx_evidence v ON v.event_id=e.id
                       WHERE e.file_id=? AND e.data_source=? AND v.sha256=? AND e.id>COALESCE(
                       (SELECT MAX(e2.id) FROM file_events e2 JOIN vsx_evidence v2 ON v2.event_id=e2.id
                        WHERE e2.file_id=? AND (e2.event_type='DELETED' OR v2.sha256<>? OR e2.data_source<>?)),0)""",
                    (prev["id"], origin, digest, prev["id"], digest, origin),
                )
                for code, description in history:
                    previous_rules.add(code)
                    if (
                        code == "VS-13"
                        and overlap
                        and (description or "").startswith(overlap + ".")
                    ):
                        fresh_overlap = False
                # v1.4 already labelled private key headers but had no dedicated VS-14 rule.
                fresh_secret = bool(secrets_found and "VS-14" not in previous_rules)
            if (
                prev
                and prev["sha256"] == digest
                and prev["classification"] == label
                and old_reasons != reason_list
            ):
                c.execute(
                    "UPDATE vsx_files SET reasons=? WHERE file_id=?",
                    (json.dumps(reason_list), prev["id"]),
                )
            if (
                prev
                and not fresh_overlap
                and not fresh_secret
                and not details
                and not content
                and prev["classification"] == label
                and prev["origin"] == origin
            ):
                continue
            total += 1
            if content:
                details.append("SHA-256 changed")
            if not prev:
                details.append(
                    "First seen at this path since the last complete inventory"
                )
            reasons = json.dumps(reason_list)
            # Use bound paths; the app never opens any path provided by an HTTP request.
            c.execute(
                """INSERT INTO protected_files(endpoint_id,file_path,file_size,sha256,last_scanned,classification)
              VALUES(?,?,?,?,CURRENT_TIMESTAMP,?) ON CONFLICT(endpoint_id,file_path) DO UPDATE SET
              file_size=excluded.file_size,sha256=excluded.sha256,last_scanned=CURRENT_TIMESTAMP,
              classification=excluded.classification""",
                (ep, path, sample.size, digest, label),
            )
            fid = c.execute(
                "SELECT id FROM protected_files WHERE endpoint_id=? AND file_path=?",
                (ep, path),
            ).fetchone()[0]
            c.execute(
                """INSERT INTO vsx_files VALUES(?,1,?,?,?,?,?) ON CONFLICT(file_id) DO UPDATE SET
              present=1,mode=excluded.mode,uid=excluded.uid,gid=excluded.gid,reasons=excluded.reasons,origin=excluded.origin""",
                (fid, sample.mode, sample.uid, sample.gid, reasons, origin),
            )
            event = write_event(
                c,
                fid,
                path,
                ("SCANNED" if not (content or details) else "MODIFIED")
                if prev
                else ("CREATED" if self.status["last_scan"] else "SCANNED"),
                origin,
                digest,
                prev["sha256"] if prev else None,
                label,
                reasons,
                sample.mode,
                " · ".join(details)
                or (
                    "Exposure rule matched"
                    if fresh_overlap or fresh_secret
                    else "Classification updated"
                ),
            )
            if fresh_overlap:
                finding(
                    c,
                    event,
                    "VS-13",
                    overlap
                    + ". Review shared wording. This cannot establish direction or intent.",
                )
            if fresh_secret:
                finding(
                    c,
                    event,
                    "VS-14",
                    ", ".join(secrets_found)
                    + ". Value withheld. Check locally and rotate only if confirmed.",
                )
            if zone == "protected" and origin == "SANDBOX":
                if not prev or content:
                    if any(path.casefold().endswith(x) for x in policy["extension"]):
                        finding(
                            c,
                            event,
                            "VS-09",
                            "Filename matches a configured suffix. Check the application and version history.",
                        )
                    if away and self.status["last_scan"] and label in SENSITIVE:
                        finding(
                            c,
                            event,
                            "VS-11",
                            "Observed outside configured work hours. Time refers to observation, not author activity.",
                        )
                if path in decoys and digest != decoys[path] and (not prev or content):
                    finding(
                        c,
                        event,
                        "VS-10",
                        "A monitored test marker no longer matches its original digest.",
                    )
                candidates = missing.get((origin, digest), [])
                if not prev and len(candidates) == 1:
                    finding(
                        c,
                        event,
                        "VS-12",
                        "Same fingerprint disappeared at "
                        + candidates[0]
                        + " during this scan. A move is possible.",
                    )
            changed_label = bool(prev and prev["classification"] != label)
            if (
                zone == "external"
                and label in SENSITIVE
                and (not prev or content or changed_label)
                and ("VS-08" if (digest, origin) in protected else "VS-01")
                not in previous_rules
            ):
                match = (digest, origin) in protected
                finding(
                    c,
                    event,
                    "VS-08" if match else "VS-01",
                    "SHA-256 matches a sensitive file in protected/. Matching bytes do not prove who copied them."
                    if match
                    else "A content rule matched in external/. Review the file's intended location.",
                )
                new_hits.add((digest, origin))
            if (
                zone == "protected"
                and label == "RESTRICTED"
                and (not prev or content or changed_label)
                and "VS-02" not in previous_rules
            ):
                finding(
                    c,
                    event,
                    "VS-02",
                    "Review the local pattern. It may be a false positive.",
                )
            if prev and content and prev["classification"] in SENSITIVE:
                finding(
                    c,
                    event,
                    "VS-03",
                    "The prior file was classified as sensitive. Confirm the edit was approved.",
                )
            if prev and sample.mode & ~prev["mode"]:
                finding(
                    c,
                    event,
                    "VS-07",
                    "New Unix mode bits were observed. Check the owner and intended access.",
                )
            if zone == "protected" and origin == "SANDBOX" and prev and content:
                recent.append((tick, path))
                changed_event = event
            if label in SENSITIVE and not prev and zone == "protected":
                deleted = c.execute(
                    """SELECT 1 FROM vsx_evidence v JOIN file_events e ON e.id=v.event_id
                   JOIN protected_files f ON f.id=e.file_id WHERE e.event_type='DELETED' AND v.sha256=?
                   AND e.data_source=? AND f.endpoint_id=? AND e.source_path LIKE 'protected/%' LIMIT 1""",
                    (digest, origin, ep),
                ).fetchone()
                if deleted:
                    finding(
                        c,
                        event,
                        "VS-05",
                        "A previously removed fingerprint was seen again. Check for a move or restore.",
                    )
        # Observe either order: protected content may arrive after the external file.
        for path, item in found.items():
            if (
                not path.startswith("external/")
                or (item.digest, origins[path]) not in protected
            ):
                continue
            old = prior.get(path)
            if not old or (item.digest, origins[path]) in new_hits:
                continue
            earlier = c.execute(
                """SELECT 1 FROM security_alerts a JOIN file_events e ON e.id=a.event_id
                 JOIN vsx_evidence v ON v.event_id=e.id WHERE e.file_id=? AND v.sha256=? AND
                 a.rule_id='VS-08' LIMIT 1""",
                (old["id"], item.digest),
            ).fetchone()
            if not earlier:
                event = write_event(
                    c,
                    old["id"],
                    path,
                    "SCANNED",
                    origins[path],
                    item.digest,
                    item.digest,
                    item.classification,
                    json.dumps(item.reasons),
                    item.mode,
                    "Matching protected file now present",
                )
                finding(
                    c,
                    event,
                    "VS-08",
                    "Same SHA-256 in both folders. The direction of movement is unknown.",
                )
                total += 1
        count = len({p for _, p in recent})
        if changed_event and count >= policy["burst"] and tick - last_burst >= 30:
            finding(
                c,
                changed_event,
                "VS-06",
                f"{count} distinct protected paths changed or disappeared within 30 seconds. Review recent work.",
            )
            last_burst = tick
        if force and found:
            c.executemany(
                "UPDATE protected_files SET last_scanned=CURRENT_TIMESTAMP WHERE endpoint_id=? AND file_path=?",
                [(ep, p) for p in found],
            )
        if tick - self.last_pulse > 20 or force:
            c.execute(
                "UPDATE endpoints SET status='ONLINE',last_seen=CURRENT_TIMESTAMP WHERE id=?",
                (ep,),
            )
        signal20 = (
            ([], getattr(self, "alert20", -120.0))
            if (issues or self.status["issues"] or self.status["error"])
            else response20.observe(c, self, found, after, tick)
        )
        cases.group(c, notify=not getattr(self, "isolated20", False))
        response20.propose(c, self, after)
        response20.sync(c)
        if total or force:
            vault.protect(self, c, found, origins)
        live21.record(c, self, after, trigger, len(found), bool(issues), tick)
        if total or missing:
            trace22.save(c, self, after, found, trigger)
        return total, recent, last_burst, signal20, (origins, overlaps)

    def scan(self, force=True, manual=False, trigger=None):
        with self.lock:
            tick = time.monotonic()
            trigger = (
                "MANUAL"
                if manual
                else (
                    trigger or ("STARTUP" if not self.status["last_scan"] else "ACTION")
                )
            )
            force = force or not self.status["last_scan"] or tick - self.last_full > 60
            try:
                keywords = tuple(self.policy["keywords"])
                previous = self.cache if keywords == self.cached_keywords else {}
                directories = {} if self.capture22 and self.trace22.enabled else None
                found, issues = scanner.collect(
                    self.root,
                    {} if force else previous,
                    keywords,
                    previous,
                    directories,
                )
                if directories is not None:
                    self.trace22.configure(directories)
                if self.ocr_index:
                    ocr21.enrich(self, found)
                if (
                    not force
                    and self.cache == found
                    and self.status["issues"] == issues
                    and not self.status["error"]
                    and tick - self.last_pulse < 20
                ):
                    self.status.update(
                        last_scan=store.now(),
                        elapsed_ms=round((time.monotonic() - tick) * 1000, 1),
                    )
                    return 0
                with store.db(self.path, True) as c:
                    total, recent, last_burst, signal20, overlap_cache = self._sync(
                        c, found, issues, tick, force, trigger
                    )
                    if manual:
                        store.audit(
                            c, "MANUAL_SCAN", "partial" if issues else "complete"
                        )
                self.burst, self.last_burst = recent, last_burst
                self.changes20, self.alert20 = signal20
                self.overlap_cache = overlap_cache
                self.cache = found
                self.cached_keywords = keywords
                if tick - self.last_pulse > 20 or force:
                    self.last_pulse = tick
                if force:
                    self.last_full = tick
                self.status.update(
                    last_scan=store.now(),
                    issues=issues,
                    error=None,
                    seen=len(found),
                    elapsed_ms=round((time.monotonic() - tick) * 1000, 1),
                )
                return total
            except Exception:
                self.status["error"] = "Scan failed. Last known inventory retained."
                raise

    def baseline(self):
        with self.lock:
            self.scan()
            if self.status["issues"]:
                raise ValueError(
                    "Resolve incomplete coverage before saving a baseline."
                )
            with store.db(self.path, True) as c:
                current = store.baseline_items(store.files(c, self.endpoint))
                if not current:
                    raise ValueError(
                        "Add your own file to protected/ first. Lab examples are excluded."
                    )
                last = c.execute(
                    "SELECT snapshot FROM vsx_baselines WHERE endpoint_id=? ORDER BY id DESC LIMIT 1",
                    (self.endpoint,),
                ).fetchone()
                if last and json.loads(last[0]) == current:
                    raise ValueError("The current baseline already matches.")
                bid = c.execute(
                    "INSERT INTO vsx_baselines(endpoint_id,captured,snapshot) VALUES(?,?,?)",
                    (self.endpoint, store.now(), json.dumps(current)),
                ).lastrowid
                store.audit(c, "BASELINE_SAVED", str(bid))
                return bid

    def exposure_drill(self):
        """Create two synthetic lab records. No actual credential or outbound request."""
        with self.lock:
            self.scan()
            if (
                self.status["issues"]
                or len(self.cache) > scanner.MAX_FILES - 2
                or sum(x.size for x in self.cache.values()) > scanner.MAX_TOTAL - 2048
            ):
                raise ValueError(
                    "Check scan limits and resolve incomplete coverage first."
                )
            nonce = secrets.token_hex(6)
            name = "brief-" + nonce + ".txt"
            target = "excerpt-" + nonce + ".txt"
            fragment = (
                f"Team {nonce} will review the revised allocation for six regional offices before the annual planning meeting. "
                f"Send the approved schedule to desk {nonce} for the internal budget workshop."
            )
            original = (
                "Classification: Restricted\nConfidential planning memo "
                + nonce
                + "\n"
                + fragment
                + "\nAll changes require written approval.\n"
            ).encode()
            excerpt = (
                "Working draft\n"
                + fragment.upper()
                + "\napi_key = VSX_DEMO_"
                + nonce
                + "\n"
            ).encode()
            with store.db(self.path, True) as c:
                for path, raw in (
                    ("protected/" + name, original),
                    ("external/" + target, excerpt),
                ):
                    c.execute(
                        "INSERT INTO vsx_examples VALUES(?,?)",
                        (path, hashlib.sha256(raw).hexdigest()),
                    )
                store.audit(c, "EXPOSURE_DRILL_STARTED", name)
            vault.write(self, "protected", name, original)
            vault.write(self, "external", target, excerpt)
            self.scan()
            with store.db(self.path, True) as c:
                rows = store.rows(
                    c,
                    "SELECT l.cid,a.rule_id "
                    + cases.JOIN
                    + cases.LINK
                    + " WHERE e.data_source='SIMULATED' AND f.endpoint_id=? AND e.source_path=?",
                    (self.endpoint, "external/" + target),
                )
                ids = {x["cid"] for x in rows}
                if len(ids) != 1 or not {"VS-13", "VS-14"} <= {
                    x["rule_id"] for x in rows
                }:
                    raise ValueError(
                        "Drill incomplete. Review Lab examples and scan status."
                    )
                cid = ids.pop()
                store.audit(c, "EXPOSURE_DRILL_COMPLETED", "case #" + str(cid))
            return {"id": cid, "created": target}

    def payroll_drill(self):
        """Produce three observations on two new synthetic files and return the grouped case."""
        with self.lock:
            self.scan()
            if (
                self.status["issues"]
                or len(self.cache) > scanner.MAX_FILES - 2
                or sum(x.size for x in self.cache.values()) > scanner.MAX_TOTAL - 1024
            ):
                raise ValueError("Resolve incomplete scans and check the file limit.")
            nonce = secrets.token_hex(6)
            name = "payroll-lab-" + nonce + ".txt"
            source = "protected/" + name
            target = "external/" + name
            original = (
                "Classification: Restricted\nDemo employee: "
                + nonce
                + "\nSalary: 75000\n"
            ).encode()
            update = original + b"Training change: salary reviewed\n"
            with store.db(self.path, True) as c:
                for path, raw in ((source, original), (target, update)):
                    c.execute(
                        "INSERT INTO vsx_examples VALUES(?,?)",
                        (path, hashlib.sha256(raw).hexdigest()),
                    )
                store.audit(c, "PAYROLL_DRILL_STARTED", name)
            with vault.folder(self.root, "protected") as fd:
                fresh = os.open(
                    name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=fd,
                )
                with os.fdopen(fresh, "wb") as out:
                    out.write(original)
                    out.flush()
                    self.scan()
                    out.write(update[len(original) :])
                    out.flush()
            self.scan()
            vault.write(self, "external", name, update)
            self.scan()
            with store.db(self.path, True) as c:
                result = store.rows(
                    c,
                    """SELECT l.cid,a.rule_id """
                    + cases.JOIN
                    + cases.LINK
                    + """ WHERE e.data_source='SIMULATED' AND f.endpoint_id=? AND e.source_path IN (?,?)""",
                    (self.endpoint, source, target),
                )
                ids = {x["cid"] for x in result}
                if len(ids) != 1 or not {"VS-02", "VS-03", "VS-08"} <= {
                    x["rule_id"] for x in result
                }:
                    raise ValueError(
                        "Exercise incomplete. Inspect Lab examples and scan status."
                    )
                cid = ids.pop()
                store.audit(c, "PAYROLL_DRILL_COMPLETED", "case #" + str(cid))
            return {"id": cid, "created": name}

    def run_example(self):
        """Create only our own two synthetic files. No existing document is ever copied."""
        with self.lock:
            self.scan()
            if (
                self.status["issues"]
                or len(self.cache) > scanner.MAX_FILES - 2
                or sum(x.size for x in self.cache.values()) > scanner.MAX_TOTAL - 1024
            ):
                raise ValueError("Incomplete scan or no space within the lab limits.")
            nonce = secrets.token_hex(6)
            name = "vsx-example-" + nonce + ".txt"
            payload = (
                "Classification: confidential\nSynthetic contact: learner@example.invalid\nLab ID "
                + nonce
                + "\n"
            ).encode()
            sig = hashlib.sha256(payload).hexdigest()
            with store.db(self.path, True) as c:
                c.executemany(
                    "INSERT INTO vsx_examples VALUES(?,?)",
                    [(p + "/" + name, sig) for p in scanner.FOLDERS],
                )
                store.audit(c, "LAB_REQUESTED", name)
            try:
                parent = os.open(self.root / "sandbox", scanner.DIR)
                try:
                    for p in scanner.FOLDERS:
                        folder = os.open(p, scanner.DIR, dir_fd=parent)
                        try:
                            if os.fstat(folder).st_dev != os.fstat(parent).st_dev:
                                raise OSError("unsafe mount")
                            fd = os.open(
                                name,
                                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                0o600,
                                dir_fd=folder,
                            )
                            with os.fdopen(fd, "wb") as stream:
                                stream.write(payload)
                        finally:
                            os.close(folder)
                finally:
                    os.close(parent)
            finally:
                self.scan()
            with store.db(self.path, True) as c:
                store.audit(c, "LAB_CREATED", name)
            return name

    def start(self):
        if not getattr(self, "probe21", False):
            self.capture22 = self.trace22.enabled
        self.scan()
        self.status["mode"] = "Polling"
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer

            signal = self.dirty

            class Handler(FileSystemEventHandler):
                def on_any_event(self, event):
                    if event.event_type in {
                        "created",
                        "modified",
                        "moved",
                        "deleted",
                        "closed",
                    }:
                        signal.set()

            self.observer = Observer()
            for name in scanner.FOLDERS:
                self.observer.schedule(
                    Handler(), str(self.root / "sandbox" / name), recursive=False
                )
            self.observer.start()
            self.status["mode"] = "Watch + polling"
        except (ImportError, OSError, RuntimeError):
            if self.observer:
                with suppress(Exception):
                    self.observer.stop()
            self.observer = None

        def loop():
            while not self.stop_flag.is_set():
                watched = self.dirty.wait(4)
                if watched:
                    self.stop_flag.wait(0.45)
                self.dirty.clear()
                if self.stop_flag.is_set():
                    break
                try:
                    self.scan(force=False, trigger="WATCH" if watched else "POLL")
                except Exception as exc:  # noqa: BLE001 - keep monitoring after reporting a failed scan
                    log.warning(
                        "Scan interrupted (%s). Will retry.", type(exc).__name__
                    )

        self.worker = threading.Thread(
            target=loop, name="vsx-local-monitor", daemon=True
        )
        self.worker.start()
        if getattr(self, "probe21", False):
            return
        from . import service

        self.background = threading.Thread(
            target=service.run, args=(self,), name="vsx-services", daemon=True
        )
        self.background.start()

    def stop(self):
        self.stop_flag.set()
        self.dirty.set()
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=3)
        if self.worker:
            self.worker.join()
        if self.background:
            self.background.join(timeout=5)
        self.trace22.stop()
        store.close_endpoint(self.path, self.endpoint)
