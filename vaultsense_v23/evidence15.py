"""One metadata-only PDF per case. Scope, timeline and risk come from linked findings."""

import re
from hashlib import sha256

from . import cases, report, store

TABLE = """CREATE TABLE IF NOT EXISTS v15_evidence (
  cid INTEGER PRIMARY KEY REFERENCES v10_cases(id),
  digest TEXT NOT NULL, pdf BLOB NOT NULL)"""

ADVICE = {
    "VS-15": "Check batch jobs, recent edits and verified backups. Escalate unexpected rapid changes.",
    "VS-13": "Compare the overlapping passage locally. Check for shared templates and transfer approval.",
    "VS-14": "Check the source privately. If a real secret was exposed, revoke or rotate it and review use.",
    "VS-08": "Confirm the business reason for the matching copy and review who can access the destination.",
    "VS-01": "Confirm that sensitive material belongs in the external folder and review its permissions.",
    "VS-02": "Verify the classification with the file owner and check the current protected version.",
    "VS-03": "Compare the change with a known good version and check whether the edit was approved.",
    "VS-04": "Check for an approved move or deletion before requesting a recovery copy.",
    "VS-05": "Review restoration records to explain the reappearance of previously removed content.",
    "VS-06": "Review the burst of changes and verify backups before making any recovery decisions.",
    "VS-07": "Confirm the intended access with the owner and review the newly enabled permissions.",
    "VS-09": "Check which application created this extension and review the file history.",
    "VS-10": "Verify marker integrity and compare the observation with authorized test activity.",
    "VS-11": "Confirm the configured work hours and compare with the approved change schedule.",
    "VS-12": "Check for an approved rename and verify both paths against inventory history.",
}


def render(c, cid, ep=None):
    from .monitor import RULES

    case = c.execute("SELECT * FROM v10_cases WHERE id=?", (cid,)).fetchone()
    if not case or (ep is not None and case["endpoint"] != ep):
        raise ValueError("Unknown local case")
    where = (
        cases.JOIN
        + cases.LINK
        + " WHERE l.cid=? AND f.endpoint_id=? AND e.data_source=? "
    )
    args = (cid, case["endpoint"], case["scope"])
    stats = store.rows(
        c,
        "SELECT a.rule_id,MAX(a.risk_score) points,COUNT(*) n,MAX(a.status='INVESTIGATING') inv,MIN(a.status='DISMISSED') dismissed "
        + where
        + " GROUP BY a.rule_id ORDER BY points DESC,a.rule_id",
        args,
    )
    if not stats:
        raise ValueError("No local findings")
    recent = store.rows(
        c,
        "SELECT a.id,a.rule_id,e.observed_at,e.event_type,a.status "
        + where
        + " ORDER BY e.observed_at DESC,a.id DESC LIMIT 7",
        args,
    )
    codes = [r["rule_id"] for r in stats]
    total = sum(r["n"] for r in stats)
    peak = stats[0]["points"] or 0
    bonus = min(15, 5 * (len(codes) - 1))
    status = (
        ("DISMISSED" if all(r["dismissed"] for r in stats) else "RESOLVED")
        if case["closed"]
        else ("INVESTIGATING" if any(r["inv"] for r in stats) else "OPEN")
    )
    simulated = case["scope"] == "SIMULATED"
    drawing = []
    ink = "0.035 0.12 0.14"
    green = "0.02 0.39 0.29"
    mint = "0.48 0.98 0.75"
    pale = "0.915 0.978 0.955"
    muted = "0.27 0.36 0.4"
    white = "1 1 1"

    def box(x, y, w, h, fill):
        drawing.append(f"{fill} rg {x} {y} {w} {h} re f")

    def txt(x, y, value, size=10, bold=False, color=ink):
        value = (
            str(value)
            .replace("\\", "\\\\")
            .replace("(", "\\(")
            .replace(")", "\\)")
            .replace("\n", " ")
        )
        font = "B" if bold else "R"
        drawing.append(f"BT /{font} {size} Tf {color} rg {x} {y} Td ({value}) Tj ET")

    box(0, 728, 595, 114, ink)
    box(0, 726, 595, 3, mint)
    txt(36, 808, "VAULTSENSE X     /     CASE EVIDENCE", 10, True, mint)
    txt(436, 808, "LAB EXAMPLE" if simulated else "MY SANDBOX", 10, True, mint)
    txt(35, 767, f"Case #{cid}", 25, True, white)
    txt(
        37,
        744,
        "Opened "
        + case["opened"][:19]
        + " UTC     /     Latest finding "
        + case["updated"][:19]
        + " UTC",
        9,
        False,
        white,
    )
    for i, (label, value) in enumerate(
        [
            ("REVIEW SCORE", str(min(100, peak + bonus)) + " / 100"),
            ("FINDINGS", total),
            ("DISTINCT RULES", len(codes)),
            ("CASE STATE", status),
        ]
    ):
        x = 35 + 133 * i
        box(x, 652, 126, 55, pale)
        txt(x + 9, 687, label, 8, True, green)
        txt(x + 9, 665, value, 12 if i == 3 else 16, True)
    txt(35, 622, "Why this case was flagged", 14, True)
    txt(
        35,
        602,
        f"Highest rule {peak} points + {bonus} for additional rules, capped at 100. The score sets review priority.",
        9,
        False,
        muted,
    )
    for i, key in enumerate(codes[:3]):
        y = 581 - 17 * i
        txt(36, y, key if key in RULES else "Other", 9, True, green)
        label = RULES.get(key, ("Local review finding",))[0]
        if key in ("VS-13", "VS-14"):
            # Only predetermined labels and parsed counts can enter this report.
            details = (
                c.execute(
                    "SELECT a.description "
                    + where
                    + " AND a.rule_id=? ORDER BY a.id DESC LIMIT 1",
                    (*args, key),
                ).fetchone()[0]
                or ""
            )
            if key == "VS-13":
                hit = re.match(
                    r"Text overlap · ([0-9]{1,3}/[0-9]{1,3}) distinct 5-word groups \(([0-9]{1,3})%",
                    details,
                )
                if hit:
                    label += (
                        f"   /   {hit[1]} word groups ({hit[2]}% of smaller sample)"
                    )
            else:
                for category in (
                    "Password assignment",
                    "Token assignment",
                    "API key or client secret",
                    "Bearer header",
                    "Private key header",
                ):
                    if category in details:
                        label += "   /   " + category
                        break
        txt(94, y, label, 9.5, True)
        txt(488, y, str(stats[i]["points"]) + " points", 9, False, muted)
    txt(35, 514, "Finding timeline", 14, True)
    txt(422, 514, f"Latest {len(recent)} of {total}   /   UTC", 9, True, green)
    for x, h in (
        (36, "OBSERVED"),
        (182, "FINDING"),
        (263, "EVENT"),
        (379, "RULE"),
        (449, "STATUS"),
    ):
        txt(x, 492, h, 8, True, green)
    for i, r in enumerate(reversed(recent)):
        y = 469 - i * 22
        if not i % 2:
            box(31, y - 6, 532, 20, "0.954 0.974 0.978")
        for x, v in [
            (36, r["observed_at"][:19]),
            (182, "#" + str(r["id"])),
            (263, r["event_type"][:16]),
            (379, r["rule_id"] if r["rule_id"] in RULES else "Other"),
            (449, r["status"][:16]),
        ]:
            txt(x, y, v, 9)
    txt(35, 300, "Recommended review", 14, True)
    advice = [
        ADVICE[r]
        for r in dict.fromkeys(["VS-14", "VS-13"] + codes)
        if r in codes and r in ADVICE
    ][:3]
    advice.append(
        "Record your decision and assign follow-up actions in the case workspace."
    )
    for i, t in enumerate(advice):
        txt(36, 275 - i * 23, f"0{i + 1}", 9, True, green)
        txt(64, 275 - i * 23, t, 9.6)
    box(34, 86, 527, 78, pale)
    txt(
        47,
        143,
        "TRAINING DATA ONLY" if simulated else "LOCAL OBSERVATIONS ONLY",
        9,
        True,
        green,
    )
    txt(
        47,
        125,
        "This exercise uses synthetic files. No actual credential is required."
        if simulated
        else "These observations cannot establish who moved a file, why it moved or whether it left the host.",
        9,
    )
    txt(
        47,
        108,
        "This summary excludes paths, file text, hashes, usernames, account codes and reviewer notes.",
        9,
    )
    txt(35, 42, "VaultSense X   /   2.1     +     Local case summary", 9, True, green)
    txt(518, 42, "1 / 1", 9, True, muted)
    return report.encode(drawing)


def refresh(c, cid, ep=None, *, verify_cache=False):
    # Deterministic rebuild also detects stale data after an app rollback.
    raw = render(c, cid, ep)
    digest = sha256(raw).hexdigest()
    if verify_cache:
        old = c.execute(
            "SELECT digest,pdf FROM v15_evidence WHERE cid=?", (cid,)
        ).fetchone()
        if old and old[0] == digest and old[1] == raw:
            return raw
        if old:
            store.audit(c, "CASE_PDF_REFRESHED", f"#{cid}")
    c.execute(
        """INSERT INTO v15_evidence VALUES (?,?,?)
    ON CONFLICT(cid) DO UPDATE SET digest=excluded.digest,pdf=excluded.pdf""",
        (cid, digest, raw),
    )
    # Keep a bounded convenience cache. Findings are never removed here.
    c.execute(
        "DELETE FROM v15_evidence WHERE cid IN (SELECT cid FROM v15_evidence ORDER BY cid DESC LIMIT -1 OFFSET 200)"
    )
    return raw
