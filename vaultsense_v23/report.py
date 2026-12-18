"""Compact redacted single-page, rolling-window security reports in PDF."""

from datetime import UTC, datetime

from . import guard, secure, store
from .cases import JOIN


def make(c, ep, days, scope="SANDBOX"):
    if days not in (1, 7, 30) or scope not in ("SIMULATED", "SANDBOX"):
        raise ValueError("Unsupported report")
    args = (ep, scope, f"-{days} days")
    where = " WHERE f.endpoint_id=? AND e.data_source=? AND e.observed_at>=datetime('now',?) "
    counts = store.rows(
        c,
        "SELECT a.rule_id,a.title,count(*) n, SUM(a.status IN ('OPEN','INVESTIGATING')) live "
        + JOIN
        + where
        + " GROUP BY a.rule_id,a.title ORDER BY n DESC,a.rule_id",
        args,
    )
    stats = c.execute(
        """SELECT count(*),count(DISTINCT e.file_id) FROM file_events e
        JOIN protected_files f ON f.id=e.file_id """
        + where,
        args,
    ).fetchone()
    records = store.rows(
        c,
        "SELECT a.id,a.rule_id,a.severity,a.status,e.observed_at "
        + JOIN
        + where
        + " ORDER BY a.id DESC LIMIT 5",
        args,
    )
    drawing = []

    def box(x, y, w, h, color):
        drawing.append(f"{color} rg {x} {y} {w} {h} re f")

    black = "0.07 0.15 0.21"
    sea = "0.01 0.44 0.37"
    light = "0.84 0.98 0.93"

    def text(x, y, label, size=10, bold=False, color=black):
        val = (
            str(label)
            .replace("\\", "\\\\")
            .replace("(", "\\(")
            .replace(")", "\\)")
            .replace("\n", " ")
        )
        drawing.append(
            f"BT /{'B' if bold else 'R'} {size} Tf {color} rg {x} {y} Td ({val}) Tj ET"
        )

    box(0, 748, 595, 94, black)
    text(34, 810, "VAULTSENSE X   /   LOCAL SECURITY REPORT", 10, True, light)
    text(
        34,
        773,
        ("Lab examples" if scope == "SIMULATED" else "My sandbox")
        + f"   /   Last {days} day"
        + ("" if days == 1 else "s"),
        22,
        True,
        "1 1 1",
    )
    text(
        35,
        724,
        "Generated "
        + store.now()
        + " UTC    /    Current status of findings observed within this rolling period.",
        9,
    )
    for i, (name, v) in enumerate(
        zip(
            ["EVENTS", "FILE RECORDS", "FINDINGS", "STILL ACTIVE"],
            [
                stats[0],
                stats[1],
                sum(r["n"] for r in counts),
                sum(r["live"] for r in counts),
            ],
        )
    ):
        x = 35 + 132 * i
        box(x, 648, 125, 57, "0.92 0.96 0.96")
        text(x + 9, 685, name, 8, True, sea)
        text(x + 9, 659, v, 18, True)
    text(35, 615, "Findings by detection rule", 15, True)
    for x, t in [(35, "RULE"), (99, "DETECTION"), (428, "TOTAL"), (508, "ACTIVE")]:
        text(x, 590, t, 9, True, sea)
    if not counts:
        text(35, 561, "No findings for this period.")
    for i, r in enumerate(counts[:15]):
        y = 568 - 16 * i
        if i % 2 == 0:
            box(31, y - 5, 527, 16, "0.96 0.97 0.98")
        for x, t in [
            (35, r["rule_id"]),
            (99, r["title"][:55]),
            (430, r["n"]),
            (511, r["live"]),
        ]:
            text(x, y, t, 10)
    text(35, 302, "Latest findings", 15, True)
    for i, r in enumerate(records):
        y = 275 - i * 23
        for x, t in [
            (35, "#" + str(r["id"])),
            (97, r["observed_at"] + " UTC"),
            (260, r["rule_id"]),
            (335, r["severity"]),
            (427, r["status"]),
        ]:
            text(x, y, t, 10)
    if not records:
        text(35, 270, "No recent findings.")
    if scope == "SANDBOX":
        selected = guard.present(c, ep)
        current = sum(
            1
            for i in selected
            if i["status"] == "VERIFIED" and guard.age(i["checked"]) <= 1440
        )
        hashed = sum("hash only" in i["reasons"] for i in selected)
        active = c.execute(
            "SELECT COUNT(*) FROM v11_attention WHERE state IN ('OPEN','INVESTIGATING')"
        ).fetchone()[0]
        text(
            35,
            157,
            f"Current inventory    /    {current} of {len(selected)} protected versions verified in 24h    /    {hashed} hash only    /    {active} active review items",
            9,
            True,
            sea,
        )
    box(35, 78, 522, 65, light)
    text(47, 121, "Scope and privacy", 10, True, sea)
    text(
        47,
        103,
        "File findings cover two folders. Paths, text, fingerprints, accounts and notes are excluded.",
        9,
    )
    text(
        47,
        89,
        "A matching fingerprint alone cannot establish how a file moved or who was responsible.",
        9,
    )
    text(35, 40, "VaultSense X    /    2.1 Lab", 9, True, sea)
    text(507, 40, "1  /  1", 9)
    return encode(drawing)


def encode(drawing):
    data = ("\n".join(drawing) + "\n").encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /R 4 0 R /B 5 0 R >> >> /Contents 6 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
        b"<< /Length %d >>\nstream\n" % len(data) + data + b"endstream",
    ]
    result = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(result))
        result += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    pos = len(result)
    result += b"xref\n0 7\n0000000000 65535 f \n"
    for o in offsets:
        result += f"{o:010d} 00000 n \n".encode()
    return (
        result
        + f"trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n{pos}\n%%EOF\n".encode()
    )


def schedule(m, c, dt=None):
    d = dt or datetime.now(UTC)
    period = secure.config(c)["report"]
    if (
        not period
        or (period == 7 and d.weekday() != 0)
        or (period == 30 and d.day != 1)
    ):
        return
    day = d.strftime("%Y-%m-%d")
    if c.execute(
        "SELECT 1 FROM v10_reports WHERE stamp=? AND period=?", (day, period)
    ).fetchone():
        return
    c.execute(
        "INSERT INTO v10_reports(stamp,period,scope,pdf) VALUES(?,?,'SANDBOX',?)",
        (day, period, make(c, m.endpoint, period)),
    )
    store.audit(c, "SUMMARY_CREATED", f"{period} days", "SUCCESS", "system")
