"""Isolated policy, release, recovery and upgrade checks for v2.3."""

import hashlib
import json
import unittest
from fastapi import HTTPException
from .checks import Lab
from .center20 import Center
from .. import response20, response23, restore23, secure, service, store


class ResponseLab(unittest.TestCase):
    setUp = Lab.setUp
    dashboard = Center.dashboard
    warning = Center.warning
    secret = Center.secret

    def call(self, op, role="ADMIN", **data):
        return service.work(self.mon, None, "", role, dict(op=op, **data))

    def switch(self, enabled=True, revision=0, confirm="VS-15"):
        return self.call("pause23", enabled=enabled, revision=revision, confirm=confirm)

    def setting(self):
        return self.dashboard()["automation23"]

    def restored(self):
        text = b"A public record for an isolated verification"
        path = self.pro / "memo 1.txt"
        path.write_bytes(text)
        self.mon.scan()
        proof = self.call("restore", id=1)
        copy = self.root / "sandbox" / proof["result"]
        return path, copy, proof["proof23"]

    def test_manual_at_first_launch(self):
        self.assertEqual(
            self.setting(), dict(enabled=False, revision=0, valid=True, updated=None)
        )
        self.assertEqual(self.warning()["status"], "PENDING")

    def test_limits(self):
        for role in ("VIEWER", "ANALYST"):
            for op in ("pause23", "copies23", "exercise23"):
                with (
                    self.subTest(role=role, op=op),
                    self.assertRaises(HTTPException) as exc,
                ):
                    self.call(op, role)
                self.assertEqual(exc.exception.status_code, 403)

    def test_explicit_approval_only(self):
        for args in [
            (1, 0, "VS-15"),
            (True, False, "VS-15"),
            (True, 0, "VS-14"),
            (False, 0, "VS-15"),
            (True, 1, "VS-15"),
        ]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.switch(*args)
        self.assertEqual(self.setting()["revision"], 0)

    def test_active_admin(self):
        with secure.actor("absent-account"), self.assertRaises(ValueError):
            self.switch()
        self.assertFalse(self.setting()["enabled"])

    def test_stale_dashboard(self):
        self.switch()
        with self.assertRaises(ValueError):
            self.switch(False, 0)
        self.assertTrue(self.setting()["enabled"])
        self.switch(False, 1)
        self.assertFalse(self.setting()["enabled"])
        self.assertEqual(self.setting()["revision"], 2)
        with store.db(self.db) as c:
            self.assertTrue(secure.verify(c, self.db)["ok"])

    def test_no_retroactive_pause(self):
        q = self.warning()
        self.switch()
        self.mon.scan()
        after = next(v for v in self.dashboard()["proposals"] if v["id"] == q["id"])
        self.assertEqual(after["status"], "PENDING")

    def test_other_rules_still_manual(self):
        self.switch()
        q = self.secret()
        self.assertEqual((q["rule"], q["status"]), ("VS-14", "PENDING"))

    def test_timed_pause_scope(self):
        self.switch()
        q = self.warning()
        self.assertEqual(
            (q["actor"], q["target"], q["status"]), ("system", "ALL", "ACTIVE")
        )
        with store.db(self.db) as c:
            seconds = c.execute(
                "SELECT unixepoch(until)-unixepoch(decided) FROM v20_queue WHERE id=?",
                (q["id"],),
            ).fetchone()[0]
            self.assertTrue(899 <= seconds <= 901)
            self.assertEqual(response20.counts(c, self.ep)["active"], 1)
            response20.enforce(c, self.ep + 1, 99, "")
            with self.assertRaisesRegex(ValueError, "Transfer paused"):
                response20.enforce(c, self.ep, 99, "")

    def test_expiry_releases(self):
        self.switch()
        self.warning()
        with store.db(self.db, True) as c:
            c.execute(
                "UPDATE v20_queue SET until=CURRENT_TIMESTAMP WHERE state='ACTIVE'"
            )
            response20.enforce(c, self.ep, 99, "")
            response20.sync(c)
            self.assertEqual(response20.counts(c, self.ep)["active"], 0)

    def test_disable_does_not_release(self):
        self.switch()
        q = self.warning()
        self.switch(False, 1)
        with store.db(self.db) as c:
            self.assertEqual(response20.counts(c, self.ep)["active"], 1)
        self.call(
            "response20", id=q["id"], choice="release", note="Isolated lab reviewed"
        )
        with store.db(self.db) as c:
            self.assertEqual(response20.counts(c, self.ep)["active"], 0)
            self.assertTrue(secure.verify(c, self.db)["ok"])

    def test_no_duplicate_extension(self):
        self.switch()
        q = self.warning()
        with store.db(self.db, True) as c:
            c.execute(
                "UPDATE v20_queue SET until=? WHERE id=?",
                (response20.expiry(3), q["id"]),
            )
            end = c.execute(
                "SELECT until FROM v20_queue WHERE id=?", (q["id"],)
            ).fetchone()[0]
            response23.on_warning(self.mon, c, q["id"])
            self.assertEqual(
                c.execute(
                    "SELECT until FROM v20_queue WHERE id=?", (q["id"],)
                ).fetchone()[0],
                end,
            )
            self.assertEqual(
                c.execute(
                    "SELECT COUNT(*) FROM audit_logs WHERE action='TRANSFER_AUTO_PAUSED'"
                ).fetchone()[0],
                1,
            )

    def test_invalid_policy_needs_review(self):
        self.switch()
        with store.db(self.db, True) as c:
            c.execute("UPDATE v23_policy SET seal='bad'")
        self.assertFalse(self.setting()["valid"])
        self.assertEqual(self.warning()["status"], "PENDING")
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.switch(False, 1)
        with store.db(self.db) as c:
            self.assertEqual(
                c.execute(
                    "SELECT result FROM audit_logs WHERE action='AUTO_PAUSE_SKIPPED'"
                ).fetchone()[0],
                "FAILED",
            )

    def test_v22_upgrade_creates_backup(self):
        with store.db(self.db, True) as c:
            c.execute("DROP TABLE v23_policy")
            c.execute("DELETE FROM vsx_meta WHERE name='suite23'")
        backup = store.provision(self.db, self.bak)
        with store.db(backup) as c:
            self.assertFalse(response23.exists(c))
        self.switch()
        self.assertIsNone(store.provision(self.db, self.bak))
        self.assertTrue(self.setting()["enabled"])

    def test_partial_upgrade_stops(self):
        with store.db(self.db, True) as c:
            c.execute("DROP TABLE v23_policy")
        with self.assertRaisesRegex(RuntimeError, "Incomplete"):
            store.provision(self.db, self.bak)

    def test_no_restore_is_not_a_pass(self):
        r = self.call("copies23")
        self.assertEqual((r["state"], r["checks"], r["matched"]), ("EMPTY", [], 0))

    def test_receipt_and_copy(self):
        p, copy, receipt = self.restored()
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        self.assertNotEqual(p, copy)
        self.assertEqual((receipt["expected"], receipt["actual"]), (digest, digest))
        self.assertEqual((receipt["source"], receipt["copy"]), ("MATCH", "MATCH"))
        self.assertFalse(copy.stat().st_mode & 0o077)
        r = self.call("copies23")
        self.assertEqual((r["state"], r["matched"]), ("PASSED", 1))
        self.assertNotIn("public record", json.dumps(r))

    def test_newer_source_separate(self):
        p, copy, _ = self.restored()
        p.write_text("This file is newer")
        self.mon.scan()
        r = self.call("copies23")
        self.assertEqual((r["state"], r["checks"][0]["source"]), ("PASSED", "CHANGED"))
        p.unlink()
        r = self.call("copies23")
        self.assertEqual((r["state"], r["checks"][0]["source"]), ("PASSED", "MISSING"))

    def test_changed_copy(self):
        src, copy, _ = self.restored()
        original = src.read_bytes()
        copy.write_bytes(b"modified")
        r = self.call("copies23")
        self.assertEqual((r["state"], r["checks"][0]["copy"]), ("REVIEW", "CHANGED"))
        self.assertEqual(src.read_bytes(), original)
        self.assertEqual(copy.read_bytes(), b"modified")

    def test_missing_copy(self):
        _, copy, _ = self.restored()
        copy.unlink()
        r = self.call("copies23")
        self.assertEqual((r["matched"], r["checks"][0]["copy"]), (0, "MISSING"))
        self.assertFalse(copy.exists())

    def test_linked_copy(self):
        src, copy, _ = self.restored()
        copy.unlink()
        copy.symlink_to(src)
        self.assertEqual(self.call("copies23")["checks"][0]["copy"], "UNAVAILABLE")
        copy.unlink()
        copy.hardlink_to(src)
        self.assertEqual(self.call("copies23")["checks"][0]["copy"], "UNAVAILABLE")

    def test_bad_backup(self):
        self.restored()
        with store.db(self.db, True) as c:
            c.execute("UPDATE v10_vault SET data=zeroblob(length(data))")
        r = self.call("copies23")
        self.assertEqual(
            (r["state"], r["checks"][0]["copy"]), ("REVIEW", "VERSION_ERROR")
        )

    def test_tampered_audit(self):
        self.restored()
        with store.db(self.db, True) as c:
            c.execute(
                "UPDATE audit_logs SET target='wrong' WHERE action='VERSION_RESTORED'"
            )
        with self.assertRaisesRegex(ValueError, "Audit integrity"):
            self.call("copies23")

    def test_reject_path_mismatch(self):
        _, _, v = self.restored()
        with store.db(self.db) as c:
            for path in (
                "restored/../protected/memo 1.txt",
                v["target"] + "x",
                "protected/memo 1.txt",
            ):
                res = restore23.compare(self.mon, c, 1, path, store.now())
                self.assertEqual((res["copy"], res["actual"]), ("UNAVAILABLE", None))

    def test_recent_limit(self):
        _, first, _ = self.restored()
        first.unlink()
        for i in range(8):
            last = self.call("restore", id=1)["result"]
        r = self.call("copies23")
        self.assertEqual(
            (r["matched"], r["more"], r["checks"][0]["target"]), (8, True, last)
        )

    def test_drill_isolated(self):
        def before():
            with store.db(self.db) as c:
                return (tuple(c.iterdump()), tuple(sorted(self.root.rglob("*"))))

        snapshot = before()
        r = self.call("exercise23")
        self.assertEqual(before(), snapshot)
        self.assertEqual(
            (r["scope"], r["status"], r["blocked_checks"], r["restored"]),
            ("ISOLATED TRAINING", "PASSED", 2, 3),
        )
        self.assertTrue(r["transfer_after_release"])
        self.assertEqual(r["audit"], "VERIFIED")
        for x in ("admin", "example-", "sandbox", "/", "key", "pid", "host", "user"):
            self.assertNotIn(x, json.dumps(r).lower())
