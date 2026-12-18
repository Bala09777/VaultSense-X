"""End-to-end release checks. All files and keys are disposable. No live messages."""

import asyncio
import base64
import hashlib
import io
import json
import os
import time
import unittest
import zipfile
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import httpx

from .. import (
    access,
    api,
    cases,
    delivery,
    documents,
    endpoint,
    report,
    secure,
    service,
    signals,
    store,
    vault,
)
from .checks import Lab


class Suite(unittest.TestCase):
    setUp = Lab.setUp
    view = Lab.view

    def op(self, op, **kw):
        return service.work(self.mon, None, "", "ADMIN", dict(op=op, **kw))

    def pay(
        self,
        content="Classification: Restricted\nEmployee ID: DEMO-001\nSalary: 75000\n",
    ):
        p = self.pro / "employee_salary.txt"
        p.write_text(content)
        self.mon.scan()
        return p

    def row(self):
        r = self.view()["files"][0]
        return {"id": r["id"], "digest": r["sha256"]}

    def alerts(self):
        return {v["rule_id"] for v in self.view()["alerts"]}

    def test_payroll_case(self):
        p = self.pay()
        self.assertEqual(self.alerts(), {"VS-02"})
        self.mon.baseline()
        p.write_text(p.read_text().replace("75000", "76000"))
        self.mon.scan()
        (self.ext / "other.txt").write_bytes(p.read_bytes())
        self.mon.scan()
        self.assertEqual(self.alerts(), {"VS-02", "VS-03", "VS-08"})
        with store.db(self.db) as c:
            k = cases.overview(c, self.ep, "SANDBOX")
            self.assertEqual(len(k), 1)
            self.assertEqual(k[0]["total"], 4)
            self.assertEqual(len(cases.detail(c, self.ep, k[0]["id"])["events"]), 3)
        self.assertEqual(self.view()["recovery"]["state"], "REVIEW")

    def test_case_review(self):
        self.pay()
        with self.assertRaises(ValueError):
            self.op("case", id=1, action="DISMISSED")
        self.op(
            "case", id=1, action="RESOLVED", note="Approved", assignee="local-admin"
        )
        self.assertEqual(self.view()["counts"]["active"], 0)
        self.pay("Classification: Restricted\nUpdated")
        with store.db(self.db) as c:
            self.assertEqual(len(cases.overview(c, self.ep, "SANDBOX")), 2)
            self.assertEqual(
                cases.detail(c, self.ep, 1)["notes"][0]["body"], "Approved"
            )

    def test_separate_lab_versions(self):
        self.mon.run_example()
        with store.db(self.db) as c:
            self.assertEqual(vault.summary(c)["count"], 0)
            self.assertFalse(cases.overview(c, self.ep, "SANDBOX"))
            self.assertFalse(c.execute("SELECT 1 FROM v10_notify").fetchone())

    def test_encrypted_version_restore(self):
        p = self.pay()
        original = p.read_bytes()
        self.pay("Nothing to see")
        with store.db(self.db) as c:
            self.assertEqual(vault.summary(c)["count"], 2)
            self.assertNotIn(
                b"DEMO-001",
                c.execute("SELECT data FROM v10_vault WHERE id=1").fetchone()[0],
            )
        self.assertEqual(self.op("verify", id=1)["result"], "verified")
        dest = self.op("restore", id=1)["result"]
        self.assertEqual((self.root / "sandbox" / dest).read_bytes(), original)
        self.assertNotEqual(self.op("restore", id=1)["result"], dest)
        self.assertEqual(p.read_text(), "Nothing to see")
        self.assertEqual(
            (secure.private(self.db) / "master.key").stat().st_mode & 0o777, 0o600
        )

    def test_corrupt_version(self):
        self.pay()
        with store.db(self.db, True) as c:
            c.execute("UPDATE v10_vault SET data=zeroblob(40)")
        with self.assertRaises(ValueError):
            self.op("restore", id=1)
        self.assertFalse((self.root / "sandbox" / "restored").exists())

    def test_reject_link_restore(self):
        self.pay()
        (self.root / "sandbox" / "restored").symlink_to(self.ext)
        with self.assertRaises(OSError):
            self.op("restore", id=1)
        self.assertFalse(list(self.ext.iterdir()))

    def test_change_key_stops_migration(self):
        self.pay()
        (secure.private(self.db) / "master.key").write_bytes(os.urandom(32))
        with self.assertRaises(RuntimeError):
            store.provision(self.db, self.bak)
        with self.assertRaises(ValueError):
            self.op("verify", id=1)

    def test_blocked_transfer(self):
        self.pay()
        self.assertEqual(self.op("request", **self.row())["result"], "BLOCKED")
        self.assertFalse(list(self.ext.iterdir()))

    def test_approval_bound_to_digest(self):
        p = self.pay("Classification: Confidential\n")
        self.op("request", **self.row())
        p.write_text("different")
        with self.assertRaises(ValueError):
            self.op("approve", id=1)
        self.op("deny", id=1)
        self.assertFalse(list(self.ext.iterdir()))

    def test_approve_copy(self):
        p = self.pay("Classification: Confidential\n")
        self.op("request", **self.row())
        f = self.op("approve", id=1)["result"]
        self.assertEqual((self.root / "sandbox" / f).read_bytes(), p.read_bytes())
        self.assertIn("VS-08", self.alerts())
        with self.assertRaises(ValueError):
            self.op("approve", id=1)

    def test_reviewed_hold(self):
        p = self.pay()
        raw = p.read_bytes()
        self.op("hold", **self.row())
        self.assertFalse(p.exists())
        f = self.op("release", id=1)["result"]
        self.assertEqual((self.root / "sandbox" / f).read_bytes(), raw)

    def test_audit_edit(self):
        self.pay()
        with store.db(self.db, True) as c:
            self.assertTrue(secure.verify(c, self.db)["ok"])
            c.execute("UPDATE audit_logs SET target='changed' WHERE id=1")
            self.assertFalse(secure.verify(c, self.db)["ok"])

    def test_new_rules(self):
        f = self.op("decoy")["result"]
        (self.root / "sandbox" / f).write_text("changed")
        self.mon.scan()
        p = self.pay()
        p.rename(self.pro / "next.locked")
        self.mon.scan()
        self.assertTrue({"VS-09", "VS-10", "VS-12"} <= self.alerts())

    def test_custom_rules(self):
        self.pay("Orchid")
        hour = datetime.now(UTC).hour
        start = 3 if hour == 0 else 0
        self.op(
            "policy",
            policy={
                **secure.DEFAULTS,
                "after": True,
                "keywords": ["Orchid"],
                "offset": 0,
                "start": start,
                "end": start + 1,
            },
        )
        self.assertIn("VS-02", self.alerts())
        self.pay("Orchid 2")
        self.assertIn("VS-11", self.alerts())
        with self.assertRaises(ValueError):
            self.op("policy", policy={**secure.DEFAULTS, "burst": -1})

    def test_ooxml(self):
        for name, entry in [
            ("a.docx", "word/document.xml"),
            ("a.xlsx", "xl/worksheets/sheet1.xml"),
        ]:
            with zipfile.ZipFile(self.pro / name, "w") as z:
                z.writestr(entry, "<root><p>Salary test</p></root>")
        self.mon.scan()
        self.assertEqual(
            [r["classification"] for r in self.view()["files"]], ["CONFIDENTIAL"] * 2
        )

    def test_malformed_document(self):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as z:
            z.writestr("word/document.xml", "<!DOCTYPE root><root>salary</root>")
        self.assertIsNone(documents.extract(raw.getvalue(), "a.docx")[0])
        self.assertIsNone(documents.extract(b"PK", "a.xlsx")[0])

    def test_reports_and_schedule(self):
        self.pay()
        self.op("policy", policy={**secure.DEFAULTS, "report": 1})
        with store.db(self.db, True) as c:
            report.schedule(self.mon, c)
            report.schedule(self.mon, c)
            self.assertEqual(
                c.execute("SELECT count(*) FROM v10_reports").fetchone()[0], 1
            )
            pdf = report.make(c, self.ep, 1)
            self.assertNotIn(b"employee_salary", pdf)
            self.assertIn(b"VS-02", pdf)
            self.assertTrue(pdf.startswith(b"%PDF-"))

    def test_feed_dedup_and_context(self):
        ev = {
            "timestamp": store.now(),
            "event_type": "Login denied",
            "src_ip": "192.0.2.3",
            "user": "Reader",
            "hostname": "lab-device",
            "password": "excluded-test",
        }
        body = json.dumps(ev)
        self.op("import", source="TraceForge", data=body)
        self.op("import", source="TraceForge", data=body)
        self.op("import", source="Cyber Sentinel X", data=body)
        with store.db(self.db) as c:
            items = signals.context(self.mon, c)["events"]
            self.assertEqual(len(items), 2)
            self.assertIn("TraceForge", items[0]["links"][0])
            self.assertNotIn("excluded-test", str(items))

    def test_feed_watcher(self):
        d = self.root / "sandbox/feeds"
        d.mkdir()
        (d / "cloud.jsonl").write_text(
            '{"timestamp":"2026-12-01T11:00:00+05:30","kind":"Upload","user":"demo"}\n'
        )
        with store.db(self.db, True) as c:
            signals.readfeeds(self.mon, c)
            signals.readfeeds(self.mon, c)
            self.assertEqual(
                c.execute("SELECT stamp FROM v10_signals").fetchone()[0],
                "2026-12-01 05:30:00",
            )

    def test_signed_inventory(self):
        self.pay()
        secret = bytes.fromhex(self.op("pair", name="agent1")["secret"])
        doc = endpoint.snapshot(self.pro, "agent1", secret, True)
        self.assertNotIn("employee_salary", str(doc))
        bad = {**doc, "mac": "0" * 64}
        with self.assertRaises(ValueError):
            self.op("import", data=json.dumps(bad))
        self.op("import", data=json.dumps(doc))
        with self.assertRaises(ValueError):
            self.op("import", data=json.dumps(doc))
        with store.db(self.db) as c:
            self.assertTrue(signals.context(self.mon, c)["events"][0]["links"])
        self.op("unpair", name="agent1")
        with self.assertRaises(ValueError):
            self.op(
                "import", data=json.dumps(endpoint.snapshot(self.pro, "agent1", secret))
            )

    def test_media_observation(self):
        with (
            patch.object(
                signals, "devices", side_effect=[{}, {"disk": ("Demo", 1)}, {}]
            ),
            store.db(self.db, True) as c,
        ):
            for _ in range(3):
                signals.sample_devices(self.mon, c)
            self.assertEqual(
                [r[0] for r in c.execute("SELECT action FROM v10_devices ORDER BY id")],
                ["Connected", "Disconnected"],
            )

    def test_scores(self):
        t = datetime.now(UTC)
        events = [
            dict(
                actor="demo",
                host="demo",
                kind="Access denied",
                severity="HIGH",
                path_id=str(i),
                digest="",
                stamp=(t - timedelta(hours=h)).strftime("%Y-%m-%d %H:%M:%S"),
            )
            for h in range(28)
            for i in range(21 if h == 0 else 1 + h % 4)
        ]
        a = signals.behaviour(events, secure.DEFAULTS)[0]
        self.assertIsNotNone(a["model"])
        self.assertGreaterEqual(a["score"], 90)
        self.assertIsNone(signals.behaviour(events[:21], secure.DEFAULTS)[0]["model"])

    def test_notification_limits(self):
        with (
            patch.object(
                delivery, "channels", return_value={"Voice": True, "Email": True}
            ),
            patch.object(delivery, "send") as send,
        ):
            self.pay()
            self.pay("Classification: Restricted\nChanged")
            delivery.drain(self.mon)
            delivery.drain(self.mon)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(send.call_args.args, ("Email", 1, "HIGH"))

    def test_totp_vector(self):
        self.assertEqual(access.hotp(b"12345678901234567890", 1), "287082")

    def test_role_boundary_and_mfa(self):
        async def check():
            app = api.make_app(self.mon, 8001, "test-code", lambda: {})
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8001"
            ) as client:

                async def login(code, name="local-admin", otp=""):
                    return await client.post(
                        "/api/login",
                        headers={
                            "X-Local-Code": code,
                            "X-Account": name,
                            "X-Totp": otp,
                        },
                    )

                async def op(token, action, **kw):
                    return await client.post(
                        "/api/work",
                        headers={"Authorization": "Bearer " + token},
                        json={"op": action, **kw},
                    )

                token = (await login("test-code")).json()["token"]
                resp = await op(token, "account", role="VIEWER", name="demo")
                viewer = resp.json()["secret"]
                t = (await login(viewer, "demo")).json()["token"]
                self.assertEqual(
                    (await op(t, "policy", policy=secure.DEFAULTS)).status_code, 403
                )
                self.assertEqual((await op(t, "hold", id=1)).status_code, 403)
                h = {"Authorization": "Bearer " + t}
                self.assertEqual(
                    (await client.post("/api/scan", headers=h)).status_code, 403
                )
                self.assertEqual(
                    (await client.get("/api/report-pdf/1", headers=h)).status_code, 403
                )
                self.assertNotIn(
                    "users", (await client.get("/api/state", headers=h)).json()["suite"]
                )
                secret = (await op(t, "mfa-start")).json()["secret"]
                tick = int(time.time() // 30)
                code = access.hotp(base64.b32decode(secret), tick - 1)
                self.assertEqual(
                    (await op(t, "mfa-confirm", otp=code)).status_code, 200
                )
                self.assertEqual((await login(viewer, "demo", code)).status_code, 401)
                otp = access.hotp(base64.b32decode(secret), tick)
                self.assertEqual((await login(viewer, "demo", otp)).status_code, 200)
                await op(token, "disable", name="demo")
                self.assertEqual(
                    (await client.get("/api/state", headers=h)).status_code, 401
                )
                admin = {"Authorization": "Bearer " + token}
                self.assertEqual(
                    (await client.get("/api/report-pdf/7", headers=admin)).status_code,
                    200,
                )

        with patch.object(access.time, "time", return_value=1800000000):
            asyncio.run(check())

    def test_project_bridge(self):
        import sqlite3

        from .. import bridge

        with (
            patch.dict(os.environ, {"VSX_TRACE_PATH": "", "VSX_SENTINEL_DB": ""}),
            patch.object(bridge, "options") as opts,
        ):
            trace = self.root / "alerts.jsonl"
            db = self.root / "csx.db"
            with __import__("contextlib").closing(sqlite3.connect(db)) as conn:
                conn.execute(
                    "CREATE TABLE alerts(id INTEGER PRIMARY KEY,alert_id TEXT,timestamp TEXT,severity TEXT,title TEXT,source_ip TEXT)"
                )
                conn.execute(
                    "INSERT INTO alerts VALUES(1,'CSX-1',?,'HIGH','Suspicious traffic','192.0.2.9')",
                    (store.now(),),
                )
                conn.commit()
            obj = {
                "first_seen_utc": store.now(),
                "incident_type": "Repeated SSH failures",
                "rhost": "192.0.2.9",
            }
            trace.write_text(
                json.dumps(obj)
                + "\n"
                + json.dumps({**obj, "simulated": True, "incident_type": "Test record"})
            )
            start = hashlib.sha256(db.read_bytes() + trace.read_bytes()).hexdigest()
            opts.return_value = (trace, db)
            with store.db(self.db, True) as c:
                bridge.pull(self.mon, c)
                opts.assert_not_called()
                self.mon.policy = {**self.mon.policy, "bridge": True}
                bridge.pull(self.mon, c)
                events = signals.context(self.mon, c)["events"]
                self.assertEqual(len(events), 2)
                self.assertTrue(events[0]["links"])
                self.assertIn("1 excluded", self.mon.feeds["TraceForge"])
            self.assertEqual(
                start, hashlib.sha256(db.read_bytes() + trace.read_bytes()).hexdigest()
            )

    def test_no_network_transport(self):
        with patch.dict(
            os.environ,
            {
                "VSX_VOICE": "ON",
                "VSX_TWILIO_SID": "AC" + "0" * 32,
                "VSX_TWILIO_TOKEN": "test",
                "VSX_CALL_FROM": "test",
                "VSX_CALL_TO": "test",
                "VSX_TELEGRAM": "ON",
                "VSX_BOT_TOKEN": "test",
                "VSX_CHAT_ID": "test",
                "VSX_EMAIL": "ON",
                "VSX_SMTP_HOST": "test",
                "VSX_SMTP_USER": "a@example.invalid",
                "VSX_SMTP_PASSWORD": "demo",
                "VSX_EMAIL_TO": "b@example.invalid",
                "VSX_SMTP_FROM": "a@example.invalid",
                "VSX_SMTP_PORT": "465",
            },
        ):
            with (
                patch.object(delivery, "post") as sender,
                patch.object(delivery.smtplib, "SMTP_SSL") as smtp,
            ):
                delivery.send("Email", 4, "HIGH")
                smtp.return_value.__enter__.return_value.send_message.assert_called_once()
                delivery.send("Voice", 3, "CRITICAL")
                delivery.send("Telegram", 4, "HIGH")
                self.assertEqual(sender.call_count, 2)
                with self.assertRaises(ValueError):
                    delivery.send("Voice", 3, "HIGH")

    def test_watched_agent(self):
        self.pay()
        secret = bytes.fromhex(self.op("pair", name="lab01")["secret"])
        d = self.root / "sandbox/feeds"
        d.mkdir()
        path = d / "lab01.vsx.json"
        for i in range(2):
            path.write_bytes(
                endpoint.packed(endpoint.snapshot(self.pro, "lab01", secret))
            )
            with store.db(self.db, True) as c:
                signals.readfeeds(self.mon, c)
                self.assertEqual(
                    c.execute("SELECT count(*) FROM v10_signals").fetchone()[0], 1
                )
                self.assertIn("lab01.vsx.json", self.mon.feeds)

    def test_case_signal_join(self):
        self.pay()
        ev = dict(timestamp=store.now(), source_ip="192.0.2.10", event_type="Warning")
        self.op(
            "import",
            data=json.dumps({**ev, "sha256": self.row()["digest"]}),
            source="TraceForge",
        )
        self.op("import", data=json.dumps(ev), source="Cyber Sentinel X")
        with store.db(self.db) as c:
            names = {r["source"] for r in cases.related(c, self.ep, 1)}
            self.assertEqual(names, {"TraceForge", "Cyber Sentinel X"})

    def test_viewers_cannot_export(self):
        from fastapi import HTTPException

        for op in [
            "policy",
            "account",
            "approve",
            "hold",
            "restore",
            "decoy",
            "import",
            "pair",
        ]:
            with self.assertRaises(HTTPException):
                service.require("ANALYST", op)
            with self.assertRaises(HTTPException):
                service.require("VIEWER", op)

    def test_one_click_payroll(self):
        original = self.pay()
        raw = original.read_bytes()
        demo = self.mon.payroll_drill()
        self.assertEqual(original.read_bytes(), raw)
        self.assertEqual(self.view()["counts"]["alerts"], 1)
        self.assertEqual(self.view("SIMULATED")["counts"]["alerts"], 4)
        with store.db(self.db) as c:
            view = cases.detail(c, self.ep, demo["id"])
            self.assertEqual(len(view["events"]), 3)
            self.assertEqual(vault.summary(c)["count"], 1)
            self.assertEqual(view["case"]["scope"], "SIMULATED")
