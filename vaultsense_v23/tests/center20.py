"""Disposable coverage of the detector, signatures, analytics, UI services and response controls."""

import asyncio
import hashlib
import hmac
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import httpx
from fastapi import HTTPException

from .. import (
    access,
    api,
    center20,
    demo20,
    discovery20,
    endpoint,
    learn20,
    response20,
    scanner,
    secure,
    service,
    signals,
    store,
    vault,
)
from ..monitor import Monitor
from .checks import Lab
from .upgrades import TEXT


class Center(unittest.TestCase):
    setUp = Lab.setUp
    view = Lab.view

    def dashboard(self, role="ADMIN"):
        with store.db(self.db) as c:
            return center20.snapshot(self.mon, c, role)

    def decision(self, qid, choice, role="ADMIN", note="Authorized training"):
        return service.work(
            self.mon,
            None,
            "",
            role,
            dict(op="response20", id=qid, choice=choice, note=note),
        )

    def warning(self):
        for i in range(5):
            (self.pro / f"doc{i}").write_text(f"first version {i}")
        self.mon.scan()
        for i in range(5):
            file = self.pro / f"doc{i}"
            if i < 2:
                file.rename(self.root / file.name)
            else:
                file.write_text("second version")
        self.mon.scan()
        return next(q for q in self.dashboard()["proposals"] if q["rule"] == "VS-15")

    def secret(self):
        f = self.pro / "private.txt"
        f.write_text("api_key=VSX_DEMO_481564")
        self.mon.scan()
        return self.dashboard()["proposals"][0]

    def test_new_fields(self):
        for text, tag in [
            ("Tax ID: DEMO-876543", "Identity"),
            ("DOB: 2000/01/02", "Identity"),
            ('"account_number": "TEST-842777"', "Financial"),
            ("Patient ID: DEMO-1212", "Health"),
            ("Phone: +00 123456789", "Contact"),
        ]:
            label, reasons = scanner.classify(text.encode())
            self.assertIn(tag, discovery20.categories(reasons))
            self.assertIn(label, scanner.SENSITIVE)
            self.assertNotIn(text.split()[-1], json.dumps(reasons))

    def test_ordinary_fields(self):
        self.assertEqual(
            scanner.classify(b"Our phone rang on the first day")[0], "UNCLASSIFIED"
        )
        self.assertFalse(discovery20.categories(["No rule matched"]))

    def test_private_inventory(self):
        (self.pro / "tax.txt").write_text("Tax ID: SCRATCH-080818")
        self.mon.scan()
        self.mon.exposure_drill()
        d = self.dashboard()["discovery"]
        self.assertEqual(d["total"], 1)
        self.assertNotIn("SCRATCH-080818", str(d))
        self.assertEqual(d["items"][0]["categories"], ["Identity"])

    def test_end_sample(self):
        (self.pro / "big").write_text(
            "Classification: Restricted\n" + "start " * 5000 + TEXT
        )
        (self.ext / "note").write_text("Copied note " + TEXT)
        self.mon.scan()
        self.assertIn("protected end", str(self.dashboard()["discovery"]))
        self.mon.scan()
        self.assertEqual(
            len([a for a in self.view()["alerts"] if a["rule_id"] == "VS-13"]), 1
        )

    def test_middle_sample(self):
        (self.pro / "plan").write_text(
            "Classification: Restricted\n"
            + "appendix " * 12000
            + TEXT
            + " appendix" * 12000
        )
        (self.ext / "draft").write_text(TEXT.upper())
        self.mon.scan()
        self.assertIn("protected middle", str(self.dashboard()["discovery"]))

    def test_external_end(self):
        (self.pro / "note").write_text("Payroll\n" + TEXT)
        (self.ext / "big").write_text("working " * 10000 + TEXT)
        self.mon.scan()
        self.assertIn("external end", str(self.dashboard()["discovery"]))

    def test_exact_first(self):
        raw = "Classification: Restricted\n" + "start " * 2000 + TEXT
        for directory in (self.ext, self.pro):
            (directory / "one").write_text(raw)
        self.mon.scan()
        self.assertEqual(
            {a["rule_id"] for a in self.view()["alerts"]}, {"VS-02", "VS-08"}
        )

    def test_model_warmup(self):
        baseline = [(2, 1, 0, 0, 1)] * 23
        result = learn20.estimate(baseline, (200, 20, 40, 10, 1))
        self.assertEqual(result["state"], "LEARNING")
        self.assertIsNone(result["ratio"])

    def test_multivariate_outlier(self):
        normal = (14, 1, 0, 0, 1)
        prior = [normal] * 28
        self.assertEqual(learn20.estimate(prior, normal)["state"], "TYPICAL")
        unusual = learn20.estimate(prior, (14, 14, 12, 9, 6))
        self.assertEqual(unusual["state"], "UNUSUAL")
        self.assertIn("Objects", str(unusual["reasons"]))
        self.assertGreater(unusual["distance"], unusual["expected"])

    def test_no_identity_inference(self):
        self.secret()
        self.assertFalse(self.dashboard()["model"]["profiles"])

    def test_actor_isolation(self):
        now = datetime.now(UTC).replace(tzinfo=None)
        with store.db(self.db, True) as c:
            for name in ("alpha", "beta"):
                for j in range(28):
                    when = (now - timedelta(hours=j)).strftime("%Y-%m-%d %H:%M:%S")
                    for i in range(14 if j == 0 and name == "alpha" else 1):
                        signals.add(
                            c,
                            [
                                "Endpoint audit",
                                "local",
                                when,
                                name,
                                "Read",
                                "LOW",
                                "",
                                "test",
                                "",
                                str(i),
                            ],
                        )
            learn20.review(self.mon, c)
            learn20.review(self.mon, c)
            self.assertEqual(
                c.execute(
                    "SELECT count(*) FROM v11_attention WHERE channel='Account model'"
                ).fetchone()[0],
                1,
            )
        p = self.dashboard()["model"]["profiles"]
        self.assertEqual(
            [(x["actor"], x["state"]) for x in p],
            [("alpha", "UNUSUAL"), ("beta", "TYPICAL")],
        )

    def test_warning_and_cooldown(self):
        self.warning()
        (self.pro / "doc3").write_text("one more")
        self.mon.scan()
        self.assertEqual(len(self.dashboard()["warnings"]), 1)
        self.assertIn("5 changed", self.dashboard()["warnings"][0]["description"])

    def test_normal_batch(self):
        for j in range(7):
            (self.pro / str(j)).write_text("sample")
        self.mon.scan()
        for j in range(7):
            (self.pro / str(j)).write_text("updated")
        self.mon.scan()
        self.assertFalse(self.dashboard()["warnings"])

    def test_entropy(self):
        self.assertIsNone(discovery20.entropy(b"small"))
        self.assertEqual(discovery20.entropy(bytes(range(256)) * 16), 8.0)
        for j in range(3):
            (self.pro / str(j)).write_bytes(b"0" * 4096)
        self.mon.scan()
        for j in range(3):
            (self.pro / str(j)).write_bytes(bytes(range(256)) * 16)
        self.mon.scan()
        self.assertIn("3 sharp entropy", self.dashboard()["warnings"][0]["description"])

    def test_no_replay_at_startup(self):
        self.warning()
        self.mon = Monitor(self.root, self.db, self.ep)
        self.mon.scan()
        self.assertEqual(len(self.dashboard()["warnings"]), 1)

    def test_incomplete_scan(self):
        for j in range(6):
            (self.pro / str(j)).write_text("memo")
        self.mon.scan()
        (self.pro / "skip").symlink_to(self.pro / "1")
        for j in range(6):
            (self.pro / str(j)).rename(self.root / str(j))
        self.mon.scan()
        self.assertTrue(self.dashboard()["uncertain"])
        self.assertFalse(self.dashboard()["warnings"])

    def test_no_pending_effect(self):
        q = self.warning()
        self.assertEqual(q["status"], "PENDING")
        with store.db(self.db) as c:
            response20.enforce(c, self.ep, 0, "new")

    def test_approval_enforces_request_and_existing_transfer(self):
        f = self.pro / "public.txt"
        f.write_text("approved material")
        self.mon.scan()
        row = self.view()["files"][0]
        with store.db(self.db, True) as c:
            self.assertEqual(
                vault.request(self.mon, c, row["id"], row["sha256"])["result"],
                "PENDING",
            )
            rid = c.execute("SELECT id FROM v10_transfers").fetchone()[0]
        q = self.warning()
        self.decision(q["id"], "approve")
        for op in ("request", "approve"):
            with (
                self.assertRaisesRegex(ValueError, "paused"),
                store.db(self.db, True) as c,
            ):
                if op == "request":
                    vault.request(self.mon, c, row["id"], row["sha256"])
                else:
                    vault.decide(self.mon, c, rid, True)
        self.assertEqual(list(self.ext.iterdir()), [])
        self.decision(q["id"], "release")
        with store.db(self.db, True) as c:
            vault.decide(self.mon, c, rid, True)
        self.assertEqual(len(list(self.ext.iterdir())), 1)
        self.assertEqual(f.read_text(), "approved material")

    def test_file_specific_hold(self):
        q = self.secret()
        self.assertEqual(q["target"], "FILE")
        self.decision(q["id"], "approve")
        with store.db(self.db) as c:
            row = c.execute("SELECT fid,digest FROM v20_queue").fetchone()
            with self.assertRaises(ValueError):
                response20.enforce(c, self.ep, *row)
            response20.enforce(c, self.ep, row[0], "other")
            response20.enforce(c, self.ep, row[0] + 1, row[1])

    def test_stale_source(self):
        q = self.secret()
        (self.pro / "private.txt").write_text("Revised")
        with self.assertRaises(ValueError):
            self.decision(q["id"], "approve")
        self.assertEqual(self.dashboard()["proposals"][0]["status"], "STALE")

    def test_admin_note_and_decline(self):
        q = self.warning()
        for role in ("ANALYST", "VIEWER"):
            with self.assertRaises(HTTPException):
                self.decision(q["id"], "approve", role)
        with self.assertRaises(ValueError):
            self.decision(q["id"], "approve", note="")
        self.decision(q["id"], "decline")
        with self.assertRaises(ValueError):
            self.decision(q["id"], "approve")
        self.assertNotIn("note", self.dashboard("ANALYST")["proposals"][0])

    def test_expiry(self):
        q = self.warning()
        self.decision(q["id"], "approve")
        with store.db(self.db, True) as c:
            c.execute("UPDATE v20_queue SET until=datetime('now','-1 minute')")
            response20.enforce(c, self.ep, 0, "any")
        self.assertEqual(self.dashboard()["proposals"][0]["status"], "EXPIRED")

    def test_one_decision_only(self):
        q = self.warning()

        def attempt(choice):
            try:
                self.decision(q["id"], choice)
                return 1
            except ValueError:
                return 0

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt, ["approve", "decline"])), 1)

    def test_lab_isolation(self):
        self.mon.exposure_drill()
        d = self.dashboard()
        self.assertEqual(d["map"]["total"], 0)
        self.assertFalse(d["proposals"])
        self.assertFalse(d["warnings"])

    def test_one_heat_count_per_event_and_local_day(self):
        (self.ext / "record.txt").write_text(
            "Classification: Restricted\napi_key=VSX_DEMO_9915"
        )
        self.mon.scan()
        self.assertEqual(self.dashboard()["map"]["total"], 1)
        with store.db(self.db, True) as c:
            c.execute("UPDATE file_events SET observed_at='2026-11-02 20:00:00'")
            current = datetime(2026, 11, 3, 5)
            m = center20.heat(c, self.ep, 330, current)
            self.assertEqual(m["days"][-1], "2026-11-03")
            last = m["cells"][6][0]
            self.assertEqual((last["count"], last["peak"]), (1, 88))
            self.assertEqual(
                set(last["latest"][0]["rules"].split(",")), {"VS-01", "VS-14"}
            )
            self.assertEqual(
                center20.heat(c, self.ep, 0, current)["cells"][5][6]["count"], 1
            )
            self.assertEqual(
                center20.heat(c, self.ep, 330, current + timedelta(days=7))["total"], 0
            )

    def paired(self):
        folder = self.root / "sample"
        folder.mkdir()
        with store.db(self.db, True) as c:
            key = bytes.fromhex(signals.pair(self.mon, c, "desk1")["secret"])
        return folder, key

    def report(self, doc):
        with store.db(self.db, True) as c:
            signals.ingest_snapshot(self.mon, c, doc)
        return self.dashboard()["fleet"][0]

    def test_signed_snapshot_deltas(self):
        folder, key = self.paired()
        self.assertEqual(self.dashboard()["fleet"][0]["health"], "WAITING")
        for name in ["old", "modified", "matched"]:
            (folder / name).write_text("Copy of document")
        (self.pro / "classified.txt").write_text("Classification: Restricted\n")
        (folder / "matched").write_bytes((self.pro / "classified.txt").read_bytes())
        self.mon.scan()
        first = self.report(endpoint.snapshot(folder, "desk1", key))["current"]
        self.assertIsNone(first["changed"])
        (folder / "old").rename(folder / "new")
        (folder / "modified").write_text("Revised")
        s = self.report(endpoint.snapshot(folder, "desk1", key))
        last = s["current"]
        self.assertEqual(len(s["history"]), 2)
        self.assertEqual(
            [last[k] for k in ("matches", "changed", "added", "absent")], [1, 1, 1, 1]
        )
        self.assertNotIn("classified.txt", str(s))
        self.assertEqual(
            self.report(endpoint.snapshot(folder, "desk1", key, True))["current"][
                "added"
            ],
            None,
        )

    def test_partial_does_not_reset_reference(self):
        folder, key = self.paired()
        (folder / "a").write_text("First")
        self.report(endpoint.snapshot(folder, "desk1", key))
        (folder / "a").write_text("Second")
        (folder / "subfolder").mkdir()
        partial = self.report(endpoint.snapshot(folder, "desk1", key))
        self.assertEqual(partial["health"], "PARTIAL")
        self.assertIsNone(partial["current"]["changed"])
        (folder / "subfolder").rename(self.root / "moved")
        self.assertEqual(
            self.report(endpoint.snapshot(folder, "desk1", key))["current"]["changed"],
            1,
        )

    def test_duplicate_report_and_invalid_mac(self):
        folder, key = self.paired()
        doc = endpoint.snapshot(folder, "desk1", key)
        self.report(doc)
        with self.assertRaises(ValueError):
            self.report(doc)
        other = endpoint.snapshot(folder, "desk1", key)
        other["snapshot"]["os"] = "Other"
        with self.assertRaises(ValueError):
            self.report(other)
        self.assertEqual(len(self.dashboard()["fleet"][0]["history"]), 1)

    def test_partial_writes_rejected(self):
        folder, key = self.paired()
        (self.pro / "a").write_text("Classification: Restricted\n")
        self.mon.scan()
        (folder / "a").write_bytes((self.pro / "a").read_bytes())
        doc = endpoint.snapshot(folder, "desk1", key)
        doc["snapshot"]["items"] *= 2
        doc["mac"] = hmac.new(
            key, secure.encode(doc["snapshot"]), hashlib.sha256
        ).hexdigest()
        feeds = self.root / "sandbox/feeds"
        feeds.mkdir(exist_ok=True)
        (feeds / "desk1.vsx.json").write_text(json.dumps(doc))
        with store.db(self.db, True) as c:
            signals.readfeeds(self.mon, c)
            self.assertEqual(
                c.execute(
                    "SELECT COUNT(*) FROM v10_signals WHERE source='Signed inventory'"
                ).fetchone()[0],
                0,
            )
            self.assertIsNone(c.execute("SELECT id FROM v20_fleet").fetchone())

    def test_auto_feed_and_revocation(self):
        folder, key = self.paired()
        feeds = self.root / "sandbox/feeds"
        feeds.mkdir(exist_ok=True)
        (feeds / "desk1.vsx.json").write_text(
            json.dumps(endpoint.snapshot(folder, "desk1", key))
        )
        with store.db(self.db, True) as c:
            signals.readfeeds(self.mon, c)
            signals.readfeeds(self.mon, c)
            self.assertEqual(len(center20.fleet(c)[0]["history"]), 1)
            c.execute("UPDATE v10_agents SET enabled=0")
            self.assertEqual(center20.fleet(c), [])
        with self.assertRaises(ValueError):
            self.report(endpoint.snapshot(folder, "desk1", key))

    def test_history_cap(self):
        folder, key = self.paired()
        with store.db(self.db, True) as c:
            for j in range(27):
                signals.ingest_snapshot(
                    self.mon, c, endpoint.snapshot(folder, "desk1", key)
                )
            self.assertEqual(
                c.execute("SELECT count(*) FROM v20_fleet").fetchone()[0], 24
            )
            self.assertEqual(len(center20.fleet(c)[0]["history"]), 12)

    def test_isolated_demo(self):
        example = demo20.run(True)
        self.assertTrue(example["proof"])
        self.assertEqual(example["scope"], "TRAINING")
        self.assertEqual(len(example["fleet"]), 3)
        self.assertIn("STALE", [x["health"] for x in example["fleet"]])
        self.assertIn("UNUSUAL", [x["state"] for x in example["model"]["profiles"]])
        self.assertEqual(len(example["warnings"]), 1)
        self.assertIn(
            ("VS-15", "RELEASED"),
            [(q["rule"], q["status"]) for q in example["proposals"]],
        )
        d = self.dashboard()
        self.assertFalse(
            d["warnings"] or d["proposals"] or d["fleet"] or d["model"]["profiles"]
        )
        self.assertEqual(self.view()["counts"]["events"], 0)
        self.assertEqual(list(self.pro.iterdir()), [])

    def test_role_and_response_api(self):
        q = self.warning()
        with store.db(self.db, True) as c:
            reader = access.create(c, {"name": "observer", "role": "VIEWER"})["secret"]
            review = access.create(c, {"name": "reviewer", "role": "ANALYST"})["secret"]

        async def check_roles():
            app = api.make_app(self.mon, 8001, "once", lambda: {})
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8001"
            ) as client:
                url = "/api/risk-center"
                self.assertEqual((await client.get(url)).status_code, 401)
                for name, code in [
                    ("observer", reader),
                    ("reviewer", review),
                    ("local-admin", "once"),
                ]:
                    res = await client.post(
                        "/api/login", headers={"x-account": name, "x-local-code": code}
                    )
                    auth = {"authorization": "Bearer " + res.json()["token"]}
                    read = await client.get(url, headers=auth)
                    admin = name == "local-admin"
                    self.assertEqual(
                        read.status_code, 403 if name == "observer" else 200
                    )
                    if read.status_code == 200:
                        self.assertEqual(read.json()["authorised"], admin)
                        self.assertEqual(read.headers["cache-control"], "no-store")
                    if not admin:
                        self.assertEqual(
                            (
                                await client.post("/api/risk-demo", headers=auth)
                            ).status_code,
                            403,
                        )
                    post = await client.post(
                        "/api/work",
                        json=dict(
                            op="response20",
                            id=q["id"],
                            choice="approve",
                            note="Reviewed the event",
                        ),
                        headers=auth,
                    )
                    self.assertEqual(post.status_code, 200 if admin else 403)

        asyncio.run(check_roles())
        self.assertEqual(self.dashboard()["proposals"][0]["status"], "ACTIVE")

    def test_guard_partial_schema(self):
        with store.db(self.db, True) as c:
            c.execute("DROP TABLE v20_inventory")
        with self.assertRaises(RuntimeError):
            store.provision(self.db, self.bak)

    def test_relabel_after_rollback(self):
        (self.pro / "tax.txt").write_text("Tax ID: SCRATCH-080818")
        self.mon.scan()
        with store.db(self.db, True) as c:
            c.execute("UPDATE protected_files SET classification='UNCLASSIFIED'")
        self.mon = Monitor(self.root, self.db, self.ep)
        self.mon.scan()
        self.assertEqual([r["rule_id"] for r in self.view()["alerts"]], ["VS-02"])
