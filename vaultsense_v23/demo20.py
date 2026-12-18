"""One-click training lab. Dedicated disposable database, files, keys and monitor."""

import tempfile
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import cases, center20, endpoint, guard, response20, signals, store
from .monitor import Monitor, finding, write_event

_LOCK = threading.Lock()


def historical(c, m, now):
    # Build a labelled training timeline exclusively in this temporary database.
    sample = c.execute(
        store.FILES_SQL + " AND f.file_path='external/draft.txt'", (m.endpoint,)
    ).fetchone()
    for back in range(1, 7):
        for hour, n in (
            (1 + back, back % 3),
            (9 + back, 1 + (back * 2) % 4),
            (16 + back, (7 - back) % 5),
        ):
            for j in range(n):
                moment = (
                    now + timedelta(minutes=m.policy["offset"]) - timedelta(days=back)
                ).replace(hour=hour, minute=10 + j)
                observed = (moment - timedelta(minutes=m.policy["offset"])).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                eid = write_event(
                    c,
                    sample["id"],
                    "external/draft.txt",
                    "SCANNED",
                    "SANDBOX",
                    sample["sha256"],
                    None,
                    sample["classification"],
                    sample["reasons"],
                    sample["mode"],
                    "Training timeline",
                )
                c.execute(
                    "UPDATE file_events SET observed_at=? WHERE id=?", (observed, eid)
                )
                finding(c, eid, "VS-01", "Synthetic training event")
    cases.group(c, False)


def model_rows(c, now):
    for person in ("demo-finance", "demo-review"):
        for i in range(31):
            count = 23 if i == 0 and person == "demo-finance" else 2 + i % 3
            moment = (now - timedelta(hours=i)).strftime("%Y-%m-%d %H:%M:%S")
            for j in range(count):
                kind = (
                    "Denied"
                    if i == 0 and person == "demo-finance" and j < 6
                    else "Read"
                )
                signals.add(
                    c,
                    [
                        "Endpoint audit",
                        "TRAIN-01",
                        moment,
                        person,
                        kind,
                        "LOW",
                        "",
                        "editor",
                        "",
                        f"doc{j}",
                    ],
                )


def simulated_inventory(m, c, root, raw):
    folder = root / "training-docs"
    folder.mkdir()
    for idx, name in enumerate(("TRAIN-01", "TRAIN-02", "TRAIN-03")):
        key = bytes.fromhex(signals.pair(m, c, name)["secret"])
        (folder / "summary.txt").write_text("Internally generated test summary")
        signals.ingest_snapshot(m, c, endpoint.snapshot(folder, name, key))
        if idx == 0:
            (folder / "summary.txt").write_bytes(raw)
        if idx == 1:
            (folder / "other.txt").write_text("Second file")
        signals.ingest_snapshot(m, c, endpoint.snapshot(folder, name, key))
        if idx == 2:
            c.execute(
                "UPDATE v11_receipts SET received=datetime('now','-2 hours') WHERE agent=?",
                (name,),
            )
            c.execute(
                "UPDATE v20_fleet SET received=datetime('now','-2 hours'),reported=datetime('now','-2 hours') WHERE name=?",
                (name,),
            )
            c.execute(
                "UPDATE v10_sessions SET stamp=datetime('now','-2 hours') WHERE name=?",
                (name,),
            )


def run(approve=False):
    if not _LOCK.acquire(False):
        raise ValueError("A training exercise is already running.")
    try:
        with tempfile.TemporaryDirectory(prefix="vsx-training-") as td:
            return simulate(Path(td).resolve(), approve)
    finally:
        _LOCK.release()


def prepare(root):
    from database.models import Base
    from sqlalchemy import create_engine
    from sqlalchemy.engine import URL

    for d in ("database", "sandbox/protected", "sandbox/external", "sandbox/backups"):
        (root / d).mkdir(parents=True, exist_ok=True)
    path = root / "database/scratch.db"
    engine = create_engine(URL.create("sqlite", database=str(path)))
    try:
        Base.metadata.create_all(engine)
        with engine.begin() as con:
            con.exec_driver_sql("PRAGMA user_version=1")
    finally:
        engine.dispose()
    store.provision(path, root / "sandbox/backups")
    m = Monitor(root, path, store.register(path))
    m.isolated20 = True
    return m


def simulate(root, approve):
    m = prepare(root)
    path = m.path
    pro = root / "sandbox/protected"
    ext = root / "sandbox/external"
    passage = "The district coordinator will prepare internal allocation tables and submit the updated planning brief for the annual operations review meeting next week"
    plan = (
        "Classification: Restricted\n" + ("preliminary text " * 900) + passage
    ).encode()
    (pro / "allocation.txt").write_bytes(plan)
    (pro / "roster.txt").write_text("Tax ID: DEMO-879212\nDOB: 1999-01-01")
    (pro / "billing.txt").write_text(
        "Bank account: DEMO-ACCOUNT-8397\ncontact: demo@example.invalid"
    )
    (pro / "visits.txt").write_text("Patient ID: TEST-0458")
    (pro / "brief.txt").write_text("Training folder")
    for i in range(5):
        (pro / f"record-{i}.txt").write_text("Example revision zero")
    m.scan()
    (ext / "draft.txt").write_text(
        "Working draft\n" + passage.upper() + "\napi_key = VSX_DEMO_ONLY_5208"
    )
    (ext / "sample.txt").write_bytes(plan)
    # Move two of our own temporary fixtures outside the monitored folder and update three.
    for i in range(5):
        f = pro / f"record-{i}.txt"
        if i < 2:
            f.rename(root / f.name)
        else:
            f.write_text("Example revision one")
    m.scan()
    now = datetime.now(UTC).replace(tzinfo=None)
    with store.db(path, True) as c:
        historical(c, m, now)
        model_rows(c, now)
        simulated_inventory(m, c, root, plan)
        guard.verify(m, c, True)
        proof = False
        if approve:
            proposal = c.execute(
                "SELECT id FROM v20_queue WHERE rule='VS-15'"
            ).fetchone()
            if not proposal:
                raise ValueError("Training warning did not fire")
            response20.decide(
                m, c, proposal[0], "approve", "Isolated training approval"
            )
            try:
                response20.enforce(c, m.endpoint, -1, "training")
            except ValueError:
                proof = True
            if not proof:
                raise ValueError("Training pause did not apply")
            response20.decide(m, c, proposal[0], "release", "End of isolated exercise")
            response20.enforce(c, m.endpoint, -1, "training")
        out = center20.snapshot(m, c, "ADMIN")
    out.update(scope="TRAINING", mode="Disposable lab", authorised=False, proof=proof)
    return out
