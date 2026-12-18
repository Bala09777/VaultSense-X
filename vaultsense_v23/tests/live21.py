"""Release 2.1 tests. No external delivery, desktop interaction or required OCR binaries."""

import asyncio
import hashlib
import json
import unittest
from unittest.mock import patch
import httpx
from fastapi import HTTPException
from .. import access, api, delivery, guard, live21, ocr21, service, store
from ..monitor import Monitor
from .checks import Lab


class Live(unittest.TestCase):
    setUp = Lab.setUp

    def runop(self, op, role="ADMIN", **args):
        return service.work(self.mon, None, "", role, dict(op=op, **args))

    def snap(self, admin=True):
        with store.db(self.db) as c:
            return live21.snapshot(c, self.mon, admin)

    def record(self, mode="WATCH"):
        (self.ext / "vsx_demo.txt").write_text(
            "Classification: Restricted\napi_key=VSX_DEMO_9915\n"
        )
        self.mon.scan(trigger=mode)
        return self.snap()["events"][0]

    def test_watch_then_manual(self):
        ev = self.record()
        self.assertEqual({a["rule"] for a in ev["rules"]}, {"VS-01", "VS-14"})
        self.assertEqual(self.mon.scan(manual=True), 0)
        x = self.snap()
        self.assertEqual(x["auto"], 1)
        self.assertEqual(x["runs"][0]["changes"], 0)
        self.assertEqual(x["runs"][1]["alerts"], 2)
        self.assertEqual(x["events"][0]["trigger"], "WATCH")

    def test_manual_not_auto(self):
        self.record("MANUAL")
        self.assertEqual(self.snap()["auto"], 0)

    def test_poll_counts(self):
        self.record("POLL")
        self.assertEqual(self.snap()["auto"], 1)

    def test_quiet_poll_does_not_fill_history(self):
        n = len(self.snap()["runs"])
        self.mon.scan(trigger="POLL")
        self.assertEqual(len(self.snap()["runs"]), n)

    def test_legacy_unknown(self):
        self.record()
        with store.db(self.db, True) as c:
            c.execute("DELETE FROM v21_events")
        self.assertEqual(self.snap()["events"][0]["trigger"], "UNKNOWN")
        self.assertEqual(self.snap()["auto"], 0)

    def test_journey(self):
        a = self.record()
        f = self.ext / "vsx_demo.txt"
        (self.pro / "same.txt").write_bytes(f.read_bytes())
        self.mon.scan()
        f.write_text("revision")
        self.mon.scan()
        f.unlink()
        self.mon.scan()
        with store.db(self.db) as c:
            j = live21.journey(c, self.mon, a["fid"])
        self.assertEqual(j["events"][0]["kind"], "DELETED")
        self.assertIn("MODIFIED", [x["kind"] for x in j["events"]])
        self.assertTrue(any(x["path"] == "protected/same.txt" for x in j["matches"]))
        self.assertFalse(j["events"][0]["observations"])

    def audit(self, a, **kw):
        record = dict(
            hostname=a["host"],
            timestamp=a["stamp"],
            username="demo",
            event_type="write",
            process="editor",
            relative_path=a["path"],
        )
        record.update(kw)
        self.runop("import", source="Endpoint audit", data=json.dumps(record))
        with store.db(self.db) as c:
            return live21.correlate(c, a)

    def test_attribution(self):
        a = self.record()
        a["host"] = "kali-test"
        self.assertEqual(self.audit(a, sha256=a["digest"])[0]["process"], "editor")
        with store.db(self.db) as c:
            saved = c.execute("SELECT path_id FROM v10_signals").fetchone()[0]
        self.assertEqual(saved, hashlib.sha256(a["path"].encode()).hexdigest())

    def test_multiple_candidates(self):
        a = self.record()
        a["host"] = "desk"
        self.audit(a)
        self.assertEqual(len(self.audit(a, username="reviewer")), 2)

    def test_ignore_weak_matches(self):
        a = self.record()
        a["host"] = "desk"
        for fields in [
            dict(relative_path="external/different.txt", sha256=a["digest"]),
            dict(sha256="a" * 64),
            dict(timestamp="2021-05-13 16:30:00"),
            dict(hostname="other"),
        ]:
            self.assertFalse(self.audit(a, **fields))

    def test_invalid_relative_path(self):
        a = self.record()
        with self.assertRaises(ValueError):
            self.audit(a, relative_path="../secrets")

    def test_false_positive_is_scoped(self):
        ev = self.record()
        a = ev["rules"][0]["id"]
        self.runop("feedback21", "ANALYST", id=a, choice="FALSE_POSITIVE")
        r = self.snap()["events"][0]["rules"]
        self.assertEqual(r[0]["choice"], "FALSE_POSITIVE")
        self.assertEqual(r[0]["status"], "OPEN")
        self.assertIsNone(r[1]["choice"])
        (self.ext / "vsx_demo.txt").write_text(
            "Classification: Restricted\napi_key=VSX_DEMO_NEW01"
        )
        self.mon.scan()
        self.assertTrue(
            all(x["choice"] is None for x in self.snap()["events"][0]["rules"])
        )
        self.runop("feedback21", id=a, choice="RESET")
        self.assertFalse(self.snap()["feedback"])

    def test_feedback_invalid(self):
        with self.assertRaises(ValueError):
            self.runop("feedback21", id=7, choice="DELETE")

    def test_lab_events_excluded(self):
        self.mon.exposure_drill()
        self.assertFalse(self.snap()["events"])
        with store.db(self.db) as c:
            self.assertEqual(live21.pulse(c, self.mon, 0)["high"], 0)
        with self.assertRaises(ValueError):
            self.runop("feedback21", id=1, choice="CONFIRMED")

    def test_pulse(self):
        self.record()
        with store.db(self.db) as c:
            v = live21.pulse(c, self.mon, 0)
            self.assertEqual(v["high"], 1)
            self.assertEqual(live21.pulse(c, self.mon, v["cursor"])["high"], 0)
            self.assertEqual(set(v), {"cursor", "high", "critical"})

    def test_retry(self):
        with (
            patch.object(delivery, "channels", return_value={"Email": True}),
            patch.object(
                delivery, "send", side_effect=[OSError("secret"), None]
            ) as mock,
        ):
            self.record()
            delivery.drain(self.mon)
            d = self.snap()["outbox"]
            j = d["jobs"][0]
            self.assertEqual(j["status"], "FAILED")
            self.assertNotIn("secret", json.dumps(d))
            args = {"kind": j["kind"], "id": j["job"], "channel": "Email"}
            self.runop("retry21", **args)
            with self.assertRaises(ValueError):
                self.runop("retry21", **args)
            delivery.drain(self.mon)
            self.assertEqual(mock.call_count, 2)
            self.assertEqual(self.snap()["outbox"]["jobs"][0]["status"], "SUBMITTED")
            with self.assertRaises(ValueError):
                self.runop("retry21", **args)

    def test_review_retry(self):
        with (
            patch.object(delivery, "channels", return_value={"Telegram": True}),
            patch.object(delivery, "send", side_effect=OSError()),
        ):
            with store.db(self.db, True) as c:
                guard.configure(c, dict(guard.prefs(c), notify=True))
                guard.warn(c, "Training", "test", "Check", "Local", "Review")
            delivery.drain(self.mon)
            j = self.snap()["outbox"]["jobs"][0]
            self.assertEqual(j["kind"], "review")
            self.runop("retry21", kind="review", id=j["job"], channel="Telegram")
            self.assertEqual(self.snap()["outbox"]["jobs"][0]["status"], "QUEUED")

    def test_retries_bounded(self):
        with (
            patch.object(delivery, "channels", return_value={"Email": True}),
            patch.object(delivery, "send", side_effect=OSError()),
        ):
            self.record()
            for attempt in range(3):
                delivery.drain(self.mon)
                j = self.snap()["outbox"]["jobs"][0]
                if attempt < 2:
                    self.runop("retry21", kind="case", id=j["job"], channel="Email")
            with self.assertRaises(ValueError):
                self.runop("retry21", kind="case", id=j["job"], channel="Email")

    def image(self):
        (self.ext / "page.png").write_bytes(b"\x89PNG\r\n\x1a\n\0demo")
        self.mon.scan()
        x = self.snap()["events"][0]
        return dict(id=x["fid"], digest=x["digest"])

    def test_ocr_no_raw_and_persistent(self):
        x = self.image()
        with patch.object(ocr21, "recognize", return_value=b"api_key=FAKE_A_44197"):
            self.assertEqual(self.runop("ocr21", **x)["label"], "RESTRICTED")
        self.assertNotIn(b"FAKE_A_44197", self.db.read_bytes())
        self.assertEqual(self.snap()["events"][0]["trigger"], "OCR")
        self.mon = Monitor(self.root, self.db, self.ep)
        self.assertEqual(self.mon.scan(), 0)
        self.assertEqual(
            self.mon.cache["external/page.png"].classification, "RESTRICTED"
        )

    def test_ocr_changed_invalidates(self):
        x = self.image()
        with patch.object(
            ocr21, "recognize", return_value=b"Classification: Restricted"
        ):
            self.runop("ocr21", **x)
        (self.ext / "page.png").write_bytes(b"\x00other bytes")
        self.mon.scan()
        self.assertFalse(self.snap()["ocr"]["runs"][0]["current"])
        self.assertEqual(
            self.mon.cache["external/page.png"].classification, "UNCLASSIFIED"
        )

    def test_ocr_race(self):
        x = self.image()

        def replace(*a):
            (self.ext / "page.png").write_bytes(b"changed")
            return b"Classification: Restricted"

        with patch.object(ocr21, "recognize", side_effect=replace):
            with self.assertRaises(ValueError):
                self.runop("ocr21", **x)
        self.assertFalse(self.snap()["ocr"]["runs"])

    def test_ocr_limits(self):
        x = self.image()
        for k in (0, -1, 31, True):
            with self.assertRaises(ValueError):
                self.runop("ocr21", page=k, **x)
        with self.assertRaises(ValueError):
            ocr21.recognize(b"Hello", ".png", 1)

    def test_ocr_missing(self):
        x = self.image()
        with patch.object(ocr21, "available", return_value=False):
            with self.assertRaises(ValueError):
                self.runop("ocr21", **x)

    def test_ocr_busy(self):
        self.mon.ocr_gate.acquire()
        with self.assertRaises(ValueError):
            self.runop("ocr21", **self.image())

    def assert_drill_record(self, state, result, origin="MANUAL"):
        # Check the storage contract even with a less restrictive test schema.
        with store.db(self.db) as c:
            drill = c.execute(
                "SELECT state,origin,detail FROM v21_drills WHERE endpoint=? ORDER BY id DESC LIMIT 1",
                (self.ep,),
            ).fetchone()
            audit = c.execute(
                "SELECT result,actor,target FROM audit_logs WHERE action=? ORDER BY id DESC LIMIT 1",
                ("RESTORE_TEST_" + origin,),
            ).fetchone()
        self.assertIsNotNone(drill)
        self.assertIsNotNone(audit)
        self.assertEqual((drill["state"], drill["origin"]), (state, origin))
        self.assertEqual(audit["result"], result)
        self.assertEqual(audit["target"], f"{state} · {drill['detail']}")
        self.assertEqual(audit["actor"], "system" if origin == "SCHEDULED" else "local-admin")

    def test_drill(self):
        (self.pro / "sample.txt").write_text("test")
        self.mon.scan()
        res = live21.due(self.mon)
        self.assertEqual((res["state"], res["files"]), ("PASSED", 1))
        self.assert_drill_record("PASSED", "SUCCESS", "SCHEDULED")
        self.assertFalse((self.root / "sandbox/restored").exists())
        self.mon.next_check21 = 0
        self.assertIsNone(live21.due(self.mon))

    def test_drill_no_false_pass(self):
        self.assertEqual(self.runop("drill21")["state"], "EMPTY")
        self.assert_drill_record("EMPTY", "FAILED")
        self.mon.status["issues"] = {"limit": 1}
        self.runop("schedule21", days=0)
        self.assertIsNone(live21.due(self.mon))

    def test_drill_corrupt(self):
        (self.pro / "a.txt").write_text("sample")
        self.mon.scan()
        with store.db(self.db, True) as c:
            c.execute("UPDATE v10_vault SET data=zeroblob(400)")
        self.assertEqual(self.runop("drill21")["state"], "FAILED")
        self.assert_drill_record("FAILED", "FAILED")
        self.assertEqual((self.pro / "a.txt").read_text(), "sample")

    def test_drill_schedule(self):
        for days in (1, 7, 0):
            self.runop("schedule21", days=days)
            self.assertEqual(self.snap()["days"], days)
        with self.assertRaises(ValueError):
            self.runop("schedule21", days=-1)

    def test_role_boundaries(self):
        for op in ["schedule21", "ocr21", "drill21", "probe21", "retry21"]:
            with self.assertRaises(HTTPException):
                self.runop(op, "ANALYST")
        with self.assertRaises(HTTPException):
            self.runop("feedback21", "VIEWER")
        x = self.snap(False)
        self.assertFalse({"ocr", "outbox", "due"} & set(x))

    def test_http(self):
        a = self.record()
        with store.db(self.db, True) as c:
            key = access.create(c, {"name": "reader", "role": "VIEWER"})["secret"]

        async def run():
            app = api.make_app(self.mon, 8001, "once", lambda: {})
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8001"
            ) as cli:
                urls = ["/api/live", "/api/journey/" + str(a["fid"]), "/api/pulse"]
                for u in urls:
                    self.assertEqual((await cli.get(u)).status_code, 401)
                for name, code, status in [
                    ("reader", key, 403),
                    ("local-admin", "once", 200),
                ]:
                    t = (
                        await cli.post(
                            "/api/login",
                            headers={"x-account": name, "x-local-code": code},
                        )
                    ).json()["token"]
                    for u in urls:
                        r = await cli.get(u, headers={"Authorization": "Bearer " + t})
                        self.assertEqual(r.status_code, status)
                        self.assertEqual(r.headers.get("cache-control"), "no-store")
                        self.assertNotIn("VSX_DEMO_9915", r.text)

        asyncio.run(run())

    def test_broken_schema(self):
        with store.db(self.db, True) as c:
            c.execute("DROP TABLE v21_drills")
        with self.assertRaises(RuntimeError):
            store.provision(self.db, self.bak)

    def test_invalid_hash_cannot_weaken_path_match(self):
        a = self.record()
        with self.assertRaises(ValueError):
            self.audit(a, sha256="not-a-fingerprint")
        with self.assertRaises(ValueError):
            self.audit(a, path_id="a" * 64)

    def test_transfer_receipt(self):
        (self.pro / "handout.txt").write_text("Classification: Public\nSchedule")
        self.mon.scan()
        a = self.snap()["events"][0]
        self.runop("request", id=a["fid"], digest=a["digest"])
        with store.db(self.db) as c:
            j = live21.journey(c, self.mon, a["fid"])
        self.assertEqual(j["transfers"][0]["requester"], "local-admin")
        self.assertFalse(j["events"][0]["observations"])

    def test_recovery_partial(self):
        (self.pro / "target").write_text("demo")
        (self.ext / "link").symlink_to(self.pro / "target")
        self.mon.scan()
        self.assertEqual(self.runop("drill21")["state"], "INCOMPLETE")
        self.assert_drill_record("INCOMPLETE", "FAILED")

    def test_ocr_policy_update(self):
        x = self.image()
        with patch.object(
            ocr21, "recognize", return_value=b"Classification: Restricted"
        ):
            self.runop("ocr21", **x)
        self.runop("policy", policy=dict(self.mon.policy, keywords=["demo-tag"]))
        self.assertEqual(
            self.mon.cache["external/page.png"].classification, "UNCLASSIFIED"
        )
        self.assertFalse(self.snap()["ocr"]["runs"][0]["current"])

    def test_migration_upgrade(self):
        p = self.pro / "before.txt"
        p.write_text("Classification: Restricted")
        self.mon.scan()
        with store.db(self.db, True) as c:
            for t in live21.TABLES:
                c.execute(f"DROP TABLE {t}")
            for k in ("v21_sha", "v21_file", "v21_time"):
                c.execute("DROP INDEX " + k)
            c.execute("DELETE FROM vsx_meta WHERE name IN ('suite21','drill_days21')")
            before = bytes(c.execute("SELECT data FROM v10_vault").fetchone()[0])
        dest = store.provision(self.db, self.bak)
        with store.db(dest) as c:
            self.assertFalse(live21.exists(c))
        with store.db(self.db) as c:
            self.assertTrue(live21.exists(c))
            self.assertEqual(
                before, bytes(c.execute("SELECT data FROM v10_vault").fetchone()[0])
            )
        self.assertIsNone(store.provision(self.db, self.bak))
