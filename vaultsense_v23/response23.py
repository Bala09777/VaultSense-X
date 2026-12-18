"""Administrator-approved VS-15 transfer guard and an isolated recovery exercise."""

import hmac
import tempfile
from pathlib import Path
from . import secure, store

TABLE = "v23_policy"
COLUMNS = ["endpoint", "enabled", "revision", "actor", "updated", "seal"]


def exists(c):
    names = {
        x[0]
        for x in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'v23_*'"
        )
    }
    row = c.execute("SELECT value FROM vsx_meta WHERE name='suite23'").fetchone()
    if not names and not row:
        return False
    if (
        names != {TABLE}
        or not row
        or row[0] != "2.3.0"
        or [x[1] for x in c.execute("PRAGMA table_info(v23_policy)")] != COLUMNS
    ):
        raise RuntimeError("Incomplete v2.3 policy schema. No changes applied.")
    return True


def install(c):
    if exists(c):
        return
    c.execute("""CREATE TABLE v23_policy(endpoint INTEGER PRIMARY KEY REFERENCES endpoints(id),
             enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),revision INTEGER NOT NULL,
             actor TEXT NOT NULL,updated TEXT NOT NULL,seal TEXT NOT NULL)""")
    c.execute("INSERT INTO vsx_meta VALUES('suite23','2.3.0')")
    exists(c)


def _sign(m, values):
    return hmac.digest(
        secure.key(m.path, "auto-pause23"), secure.encode(list(values)), "sha256"
    ).hex()


def policy(m, c):
    row = c.execute(
        "SELECT * FROM v23_policy WHERE endpoint=?", (m.endpoint,)
    ).fetchone()
    if row is None:
        return dict(enabled=False, revision=0, valid=True, updated=None)
    try:
        valid = hmac.compare_digest(_sign(m, row[:-1]), row[-1])
    except (OSError, ValueError, TypeError):
        valid = False
    return dict(
        enabled=bool(valid and row["enabled"] == 1),
        revision=row["revision"] if valid else 0,
        valid=valid,
        updated=row["updated"] if valid else None,
    )


def configure(m, c, enabled, revision, confirm):
    if type(enabled) is not bool or type(revision) is not int or confirm != "VS-15":
        raise ValueError("Review and confirm the VS-15 transfer setting.")
    actor = secure.operator.get()
    if not c.execute(
        "SELECT 1 FROM v10_users WHERE username=? AND enabled=1 AND role='ADMIN'",
        (actor,),
    ).fetchone():
        raise ValueError("An active administrator must choose the response policy.")
    state = policy(m, c)
    if not state["valid"]:
        raise ValueError(
            "Policy integrity check failed. Review the database and its matching backup."
        )
    if state["revision"] != revision or state["enabled"] == enabled:
        raise ValueError("The setting has changed. Refresh and review it again.")
    values = [m.endpoint, int(enabled), revision + 1, actor, store.now()]
    c.execute(
        """INSERT INTO v23_policy VALUES(?,?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET
      enabled=excluded.enabled,revision=excluded.revision,actor=excluded.actor,updated=excluded.updated,seal=excluded.seal""",
        (*values, _sign(m, values)),
    )
    store.audit(
        c,
        "AUTO_PAUSE_ON" if enabled else "AUTO_PAUSE_OFF",
        f"VS-15 / endpoint {m.endpoint} / revision {revision + 1}",
    )
    return {
        "result": "Automatic 15-minute pauses enabled for new VS-15 warnings"
        if enabled
        else "New warnings require approval. Any active pause keeps its end time."
    }


def on_warning(m, c, qid):
    """Only called for a newly inserted VS-15 proposal inside a complete scan."""
    from .response20 import expiry

    rule = policy(m, c)
    if not rule["enabled"]:
        if not rule["valid"]:
            store.audit(
                c,
                "AUTO_PAUSE_SKIPPED",
                f"#{qid} / invalid policy",
                "FAILED",
                actor="system",
            )
        return
    if c.execute(
        """SELECT 1 FROM v20_queue WHERE endpoint=? AND target='ALL'
              AND state='ACTIVE' AND until>CURRENT_TIMESTAMP""",
        (m.endpoint,),
    ).fetchone():
        return
    row = c.execute(
        """UPDATE v20_queue SET state='ACTIVE',until=?,actor='system',decided=CURRENT_TIMESTAMP,
                note='Automatic VS-15 pause under administrator policy'
                WHERE id=? AND endpoint=? AND rule='VS-15' AND target='ALL' AND state='PENDING'
                AND EXISTS(SELECT 1 FROM file_events e JOIN security_alerts a ON e.id=a.event_id
                WHERE e.id=v20_queue.event AND e.data_source='SANDBOX' AND a.rule_id='VS-15'
                AND a.status IN ('OPEN','INVESTIGATING'))""",
        (expiry(15), qid, m.endpoint),
    )
    if row.rowcount:
        store.audit(
            c,
            "TRANSFER_AUTO_PAUSED",
            f"#{qid} / VS-15 / 15 min / policy {rule['revision']}",
            actor="system",
        )


def drill():
    """Use known, inert data in a fresh private lab. Never accept a project path or payload."""
    from . import demo20, service, vault, response20

    if not demo20._LOCK.acquire(False):
        raise ValueError("Another isolated exercise is running.")
    try:
        with (
            tempfile.TemporaryDirectory(prefix="vsx-response-") as td,
            secure.actor("local-admin"),
        ):
            lab = demo20.prepare(Path(td).resolve())
            lab.probe21 = True

            def run(op, **kw):
                return service.work(lab, None, "", "ADMIN", dict(op=op, **kw))

            run("pause23", enabled=True, revision=0, confirm="VS-15")
            # A deliberately simple byte distribution followed by a fixed byte ramp.
            # This only creates and changes the disposable fixtures above.
            folder = lab.root / "sandbox" / "protected"
            sample = b"Public training record\n" * 150
            for i in range(3):
                (folder / f"example-{i}.bin").write_bytes(sample + bytes([65 + i]))
            (folder / "notice.txt").write_text(
                "Classification: Public\nTeam schedule", encoding="utf8"
            )
            lab.scan()
            with store.db(lab.path) as c:
                versions = store.rows(
                    c,
                    "SELECT id,path,digest FROM v10_vault WHERE path LIKE 'protected/example-%' ORDER BY id",
                )
                f = c.execute(
                    "SELECT id,sha256 FROM protected_files WHERE file_path='protected/notice.txt'"
                ).fetchone()
            if len(versions) != 3:
                raise ValueError("Temporary backup setup did not complete.")
            run("request", id=f[0], digest=f[1])
            for i in range(3):
                (folder / f"example-{i}.bin").write_bytes(
                    bytes(range(256)) * 16 + bytes([65 + i])
                )
            lab.scan(trigger="ACTION")
            with store.db(lab.path) as c:
                q = c.execute(
                    "SELECT * FROM v20_queue WHERE state='ACTIVE' AND rule='VS-15' AND actor='system'"
                ).fetchone()
                rid = c.execute(
                    "SELECT id FROM v10_transfers WHERE state='PENDING'"
                ).fetchone()[0]
            if q is None:
                raise ValueError(
                    "The synthetic change pattern did not trigger the expected pause."
                )
            blocked = 0
            for name, args in (
                ("request", dict(id=f[0], digest=f[1])),
                ("approve", dict(id=rid)),
            ):
                try:
                    run(name, **args)
                except ValueError as exc:
                    if not str(exc).startswith("Transfer paused by response"):
                        raise
                    blocked += 1
            if blocked != 2 or any((lab.root / "sandbox" / "external").iterdir()):
                raise ValueError("The transfer check needs review.")
            verified = 0
            for item in versions:
                receipt = run("restore", id=item["id"])["proof23"]
                if (
                    receipt["copy"] == "MATCH"
                    and receipt["source"] == "CHANGED"
                    and receipt["expected"] == item["digest"]
                    and receipt["actual"] == item["digest"]
                ):
                    verified += 1
            if verified != len(versions):
                raise ValueError(
                    "One or more temporary restores could not be verified."
                )
            run(
                "response20",
                id=q["id"],
                choice="release",
                note="Isolated drill verified earlier copies",
            )
            dest = run("approve", id=rid)["result"]
            vault.read(lab, dest, f[1])
            with store.db(lab.path) as c:
                if (
                    not secure.verify(c, lab.path)["ok"]
                    or response20.counts(c, lab.endpoint)["active"]
                ):
                    raise ValueError("The final audit or release check needs review.")
            # A strict allowlist keeps all machine, user, file, key and path data out of the export.
            return dict(
                scope="ISOLATED TRAINING",
                status="PASSED",
                rule="VS-15",
                at=store.now(),
                changed=3,
                paused_minutes=15,
                blocked_checks=blocked,
                restored=verified,
                released=True,
                transfer_after_release=True,
                audit="VERIFIED",
                comparison="SHA-256",
            )
    finally:
        demo20._LOCK.release()
