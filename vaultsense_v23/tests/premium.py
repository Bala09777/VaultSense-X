"""Upgrade tests against disposable storage. Never contact a real provider."""

import io
import json
import os
import unittest
from email.message import EmailMessage
from unittest.mock import patch

from fastapi import HTTPException

from .. import (
    delivery,
    documents,
    endpoint,
    guard,
    mail11,
    media11,
    report,
    rescue,
    secure,
    service,
    store,
)
from .suite import Suite


class Premium(unittest.TestCase):
    setUp = Suite.setUp
    view = Suite.view
    row = Suite.row
    op = Suite.op
    pay = Suite.pay

    def info(self, role="ADMIN"):
        with store.db(self.db) as c:
            return guard.metrics(self.mon, c, role)

    def options(self, **options):
        return self.op("settings11", settings={**guard.PREFS, **options})

    def test_rehash_reuses_only_unchanged_classification(self):
        from .. import scanner

        f = self.pay("sample alpha")
        with patch.object(scanner, "extract", wraps=scanner.extract) as read:
            self.mon.scan()
            read.assert_not_called()
            self.op("policy", policy={**self.mon.policy, "keywords": ["alpha"]})
            self.assertEqual(self.view()["files"][0]["classification"], "RESTRICTED")
            f.write_text("sample bravo")
            self.mon.scan()
            self.assertEqual(self.view()["files"][0]["classification"], "UNCLASSIFIED")
            self.assertGreaterEqual(read.call_count, 2)

    def test_cloud_and_behaviour(self):
        self.pay()
        events = [
            {
                "timestamp": store.now(),
                "user": "lab",
                "hostname": "laptop",
                "severity": "HIGH",
                "event_type": "Access denied " + str(i),
                "sha256": self.row()["digest"],
            }
            for i in range(3)
        ]
        self.op("import", source="Cloud audit", data=json.dumps(events))
        with store.db(self.db, True) as c:
            guard.activity_alerts(self.mon, c)
            guard.activity_alerts(self.mon, c)
        self.assertEqual(self.info()["open"], 4)
        self.assertEqual(
            {x["channel"] for x in self.info()["reviews"]}, {"Cloud audit", "Behaviour"}
        )

    def test_private_report_scopes(self):
        self.pay()
        self.op("versions-check")
        with store.db(self.db) as c:
            pdf = report.make(c, self.ep, 7)
            other = report.make(c, self.ep, 7, "SIMULATED")
        self.assertIn(b"1 of 1 protected versions verified", pdf)
        self.assertNotIn(b"employee_salary", pdf)
        self.assertNotIn(b"protected versions verified", other)

    def test_version_checks(self):
        self.assertIsNone(self.info()["percent"])
        self.pay()
        self.assertEqual(self.info()["saved"], 1)
        self.assertEqual(self.info()["checked"], 0)
        self.op("versions-check")
        self.assertEqual(self.info()["percent"], 100)
        with store.db(self.db, True) as c:
            c.execute("UPDATE v11_checkpoints SET checked=datetime('now','-25 hours')")
        self.assertEqual(self.info()["problems"][0]["status"], "DUE")
        with store.db(self.db, True) as c:
            guard.check_update(self.mon, c)
        self.assertEqual(self.info()["checked"], 1)

    def test_corrupt_bulk_fails_closed(self):
        self.pay()
        with store.db(self.db, True) as c:
            c.execute("UPDATE v10_vault SET data=zeroblob(length(data))")
        self.op("versions-check")
        self.op("versions-check")
        self.assertEqual(self.info()["checked"], 0)
        self.assertEqual(self.info()["open"], 1)
        self.assertEqual(self.info()["reviews"][0]["level"], "CRITICAL")
        with self.assertRaises(ValueError):
            self.op("bulk")
        self.assertFalse((self.root / "sandbox/restored").exists())

    def test_verified_restore_prior_baseline(self):
        x = self.pay()
        y = self.pro / "second.txt"
        y.write_text("safe")
        before = x.read_bytes()
        bid = self.mon.baseline()
        x.write_text("changed")
        y.unlink()
        self.assertIn("2 versions", self.op("drill", id=bid)["result"])
        self.assertFalse((self.root / "sandbox/restored").exists())
        target = self.root / self.op("bulk", id=bid)["result"]
        self.assertTrue((target / "inventory.json").exists())
        self.assertEqual(
            {before, b"safe"}, {i.read_bytes() for i in target.glob("*.txt")}
        )
        self.assertEqual(x.read_text(), "changed")
        self.assertFalse(y.exists())
        self.assertEqual(self.info()["drills"][0]["files"], 2)

    def test_portable_bundle(self):
        x = self.pay()
        with self.assertRaises(ValueError):
            self.op("bundle", secret="short")
        secret = "only a test fixture 123"
        saved = self.root / self.op("bundle", secret=secret)["result"]
        raw = saved.read_bytes()
        for needle in (x.read_bytes(), x.name.encode(), secret.encode()):
            self.assertNotIn(needle, raw)
        for content, key in (
            (raw, "wrong passphrase 123"),
            (raw[:-1], secret),
            (raw + b"!", secret),
        ):
            with self.assertRaises(ValueError):
                rescue.read_archive(io.BytesIO(content), key)
        items = rescue.read_archive(io.BytesIO(raw), secret)
        out = rescue.output(
            self.bak, items, lambda f: rescue.read_archive(io.BytesIO(raw), secret, f)
        )
        self.assertEqual(next(out.glob("*.txt")).read_bytes(), x.read_bytes())
        self.assertNotIn(secret.encode(), self.db.read_bytes())

    def test_no_versions_or_skip(self):
        self.op("policy", policy={**self.mon.policy, "versions": False})
        self.pay()
        self.assertEqual(self.info()["problems"][0]["status"], "MISSING")
        with self.assertRaises(ValueError):
            self.op("drill")

    def test_offline_pdf_and_mark(self):
        with store.db(self.db) as c:
            raw = report.make(c, self.ep, 1)
        with patch.object(documents, "poppler", side_effect=FileNotFoundError):
            text = documents.pdf(raw)
            self.assertIn(b"VAULTSENSE", text.upper())
            p = self.pro / "sample.pdf"
            p.write_bytes(raw)
            self.mon.scan()
            self.assertEqual(self.info()["hashed"], 0)
            rec = self.op("stamp", **self.row())
            marked = self.root / rec["result"].split(" · ")[-1]
            self.assertEqual(p.read_bytes(), raw)
            self.assertIn(marked.stem.encode(), documents.bundled(marked.read_bytes()))
            self.assertIn("sample.pdf", self.op("lookup", code=marked.stem)["result"])
            (self.ext / "renamed.pdf").write_bytes(marked.read_bytes())
            self.mon.scan()
            self.assertEqual(self.info()["reviews"][0]["channel"], "Watermark")

    def test_hash_only_and_mark_refusal(self):
        p = self.pro / "broken.pdf"
        p.write_bytes(b"%PDF-1.7\nbroken")
        self.mon.scan()
        self.assertEqual(self.info()["hashed"], 1)
        with self.assertRaises(ValueError):
            self.op("stamp", **self.row())
        self.assertFalse((self.root / "sandbox/marked").exists())

    def test_media_read_only_authorized_folder(self):
        p = self.pay()
        mount = self.root / "unit"
        target = mount / "VaultSense-Review"
        target.mkdir(parents=True)
        (mount / "ignored.txt").write_text("sensitive")
        (target / "private.txt").write_bytes(p.read_bytes())
        (target / "link").symlink_to(p)
        dev = mount.stat().st_dev
        key = "a" * 64
        unit = dict(
            key=key,
            name="device",
            model="Example",
            mounts=[(str(mount), f"{os.major(dev)}:{os.minor(dev)}")],
        )
        with (
            patch.object(media11, "volumes", return_value=[unit]),
            patch.object(media11, "eligible_mount", return_value=True),
        ):
            with store.db(self.db, True) as c:
                media11.check(self.mon, c)
            self.assertEqual(self.info()["usb"][0]["results"], ["Folder review off"])
            self.options(usb=True)
            self.op("usb-state", key=key, state="APPROVED")
            media = self.info()["usb"][0]
            self.assertIn("1 checked · 1 matched · 1 skipped", media["results"][0])
            self.assertEqual(media["state"], "APPROVED")
            self.op("usb-state", key=key, state="REVOKED")
            self.assertEqual(self.info()["usb"][0]["state"], "REVOKED")
            self.assertEqual((target / "private.txt").read_bytes(), p.read_bytes())
            self.assertEqual(len(list(target.iterdir())), 2)
            self.assertEqual(
                sum(x["channel"] == "USB match" for x in self.info()["reviews"]), 1
            )

    def test_device_identity(self):
        from types import SimpleNamespace

        fake = {
            "blockdevices": [
                dict(
                    name="sda",
                    model="Demo",
                    serial="secret-demo",
                    type="disk",
                    tran="usb",
                ),
                dict(name="sdb", type="disk", rm=False),
            ]
        }
        with patch.object(
            media11.subprocess,
            "run",
            return_value=SimpleNamespace(stdout=json.dumps(fake).encode()),
        ):
            devices = media11.volumes(self.mon)
        self.assertEqual(len(devices), 1)
        self.assertNotIn("secret-demo", str(devices))
        self.assertEqual(len(devices[0]["key"]), 64)
        self.assertFalse(media11.eligible_mount(self.pro, "8:0"))

    def test_supplied_mail_samples(self):
        p = self.pay()
        inbox = self.root / "sandbox/feeds/mail"
        inbox.mkdir(parents=True, mode=0o700)
        msg = EmailMessage()
        msg["Subject"] = "private subject omitted"
        msg.set_content("private body omitted")
        msg.add_attachment(
            p.read_bytes(), maintype="text", subtype="plain", filename="file.txt"
        )
        target = inbox / "sample.eml"
        target.write_bytes(msg.as_bytes())
        (inbox / "link.eml").symlink_to(target)
        with store.db(self.db, True) as c:
            mail11.run(self.mon, c)
        self.assertEqual(self.info()["open"], 0)
        self.options(mail=True)
        for _ in range(2):
            with store.db(self.db, True) as c:
                mail11.run(self.mon, c)
        self.assertEqual(self.info()["mail"]["flagged"], 1)
        self.assertEqual(self.info()["mail"]["problems"], 1)
        self.assertEqual(self.info()["open"], 1)
        self.assertNotIn("private subject omitted", str(self.info()["reviews"]))
        self.assertNotIn(b"private body omitted", self.db.read_bytes())

    def test_separate_approver(self):
        self.pay("Classification: Confidential\n")
        self.options(strict_review=True)
        self.op("request", **self.row())
        with self.assertRaisesRegex(ValueError, "Independent"):
            self.op("approve", id=1)
        self.assertFalse(list(self.ext.iterdir()))
        actor = secure.operator.set("second-operator")
        try:
            self.op("approve", id=1)
        finally:
            secure.operator.reset(actor)
        self.assertTrue(list(self.ext.iterdir()))

    def test_freshness_and_sensitive_inventory(self):
        self.pay()
        key = bytes.fromhex(self.op("pair", name="demo1")["secret"])
        self.assertEqual(self.info()["fleet"][0]["health"], "WAITING")
        self.op(
            "import", data=json.dumps(endpoint.snapshot(self.pro, "demo1", key, True))
        )
        self.assertEqual(self.info()["fleet"][0]["health"], "RECENT")
        with store.db(self.db, True) as c:
            c.execute("UPDATE v11_receipts SET received=datetime('now','-2 hours')")
            guard.endpoints(c, True)
            guard.activity_alerts(self.mon, c)
        self.assertEqual(self.info()["fleet"][0]["health"], "STALE")
        self.assertEqual(
            {r["channel"] for r in self.info()["reviews"]},
            {"Agent", "Signed inventory"},
        )

    def test_review_scope_and_notes(self):
        with store.db(self.db, True) as c:
            guard.warn(c, "Test", "key", "test", "demo", "ask")
        self.assertNotIn("reviews", self.info("VIEWER"))
        with self.assertRaises(HTTPException):
            service.require("VIEWER", "review")
        for op in (
            "settings11",
            "bulk",
            "drill",
            "bundle",
            "stamp",
            "versions-check",
            "usb-state",
            "lookup",
        ):
            with self.assertRaises(HTTPException):
                service.require("ANALYST", op)
        with self.assertRaises(ValueError):
            self.op("review", id=1, state="RESOLVED", note="")
        service.work(
            self.mon,
            None,
            "",
            "ANALYST",
            dict(op="review", id=1, state="RESOLVED", note="Test analyst"),
        )
        self.assertEqual(self.info()["open"], 0)
        self.assertEqual(self.info()["reviews"][0]["note"], "Test analyst")
        with self.assertRaises(ValueError):
            self.options(stale=1)

    def test_delivery_mock_and_opt_in(self):
        with (
            patch.object(delivery, "channels", return_value={"Email": True}),
            patch.object(delivery, "send") as send,
        ):
            with store.db(self.db, True) as c:
                guard.warn(c, "A", "test", "title", "secret", "do")
            delivery.drain(self.mon)
            send.assert_not_called()
            self.options(notify=True)
            with store.db(self.db, True) as c:
                for _ in range(2):
                    guard.warn(c, "B", "test", "title", "secret", "do")
            delivery.drain(self.mon)
            send.assert_called_once_with("Email", -2, "HIGH")
            self.assertEqual(self.info()["notices"][0]["state"], "SUBMITTED")

    def test_optional_source_failure_is_visible(self):
        self.pay()
        with patch.object(media11, "volumes", side_effect=OSError):
            service.extras_cycle(self.mon)
        self.assertEqual(self.info()["checked"], 1)
        self.assertEqual(self.info()["errors"], ["Removable inventory unavailable"])
