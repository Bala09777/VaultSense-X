"""Attribution regressions. No OS changes, persistent watches, real sends or production data."""

import json
import os
import struct
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from .. import live21, monitor, scanner, secure, sensor22, service, store, trace22
from .checks import Lab


class Trace(unittest.TestCase):
    setUp = Lab.setUp

    def op(self, op, role="ADMIN", **kwargs):
        return service.work(self.mon, None, "", role, dict(op=op, **kwargs))

    def events(self):
        with store.db(self.db) as c:
            events = live21.activity(c, self.ep)
            trace22.attach(c, self.mon, events)
        return events

    def observe(self, fn, method="WRITE", pid=455, stamp=None):
        self.mon.trace22.note(
            method,
            str(fn.relative_to(self.root / "sandbox")),
            scanner.stamp(fn.stat()) if stamp is None else stamp,
            uid=1999,
            pid=pid,
            account="lab-user",
            app="example-editor",
        )

    def sample(self, method="WRITE"):
        p = self.pro / "plan.txt"
        p.write_text("Classification: Public\n123")
        if method:
            self.observe(p, method)
        self.mon.scan(trigger="WATCH")
        return self.events()[0]

    def test_no_owner_guess(self):
        a = self.sample(None)
        self.assertEqual(
            a["trace"],
            dict(
                console=None, linux=[], movement=None, integrity="UNKNOWN", excess=False
            ),
        )
        self.assertFalse(a["observations"])

    def test_console_decoy(self):
        with secure.actor("test-account"):
            self.op("decoy")
        a = self.events()[0]["trace"]
        self.assertEqual(a["console"]["account"], "test-account")
        self.assertEqual(a["console"]["action"], "DECOY")
        self.assertEqual(a["integrity"], "VERIFIED")
        self.assertFalse(a["linux"])

    def test_receipt_after_restart(self):
        a = self.sample(None)
        with store.db(self.db, True) as c:
            c.execute(
                "INSERT INTO v10_users(username,role,dept,enabled) VALUES('review','ANALYST','Lab',1),('decision','ADMIN','Lab',1)"
            )
        with secure.actor("review"):
            self.op("request", role="ANALYST", id=a["fid"], digest=a["digest"])
        with secure.actor("decision"):
            self.op("approve", id=1)
        self.mon = monitor.Monitor(self.root, self.db, self.ep)
        self.mon.scan()
        b = self.events()
        self.assertEqual(len(b), 2)
        receipt = b[0]["trace"]["console"]
        self.assertEqual(
            (receipt["source"], receipt["destination"]), (a["path"], b[0]["path"])
        )
        self.assertEqual(
            (receipt["account"], receipt["requester"]), ("decision", "review")
        )
        self.assertEqual(receipt["ref"], 1)
        self.assertFalse(b[1]["trace"]["console"])
        with store.db(self.db) as c:
            self.assertTrue(secure.verify(c, self.db)["ok"])
            self.assertEqual(
                live21.journey(c, self.mon, b[0]["fid"])["events"][0]["trace"],
                b[0]["trace"],
            )

    def test_deny_no_phantom(self):
        a = self.sample(None)
        self.op("request", id=a["fid"], digest=a["digest"])
        self.op("deny", id=1)
        self.mon.scan()
        self.assertFalse(list(self.ext.iterdir()))
        self.assertFalse(self.events()[0]["trace"]["console"])

    def test_restricted_block_remains(self):
        (self.pro / "r.txt").write_text("Classification: Restricted")
        self.mon.scan()
        a = self.events()[0]
        self.assertEqual(
            self.op("request", id=a["fid"], digest=a["digest"])["result"], "BLOCKED"
        )
        self.assertFalse(list(self.ext.iterdir()))

    def test_isolate_receipt(self):
        a = self.sample()
        self.op("hold", id=a["fid"], digest=a["digest"])
        d = self.events()[0]
        self.assertEqual(d["kind"], "DELETED")
        self.assertEqual(d["trace"]["console"]["action"], "ISOLATE")
        self.assertEqual(d["trace"]["console"]["destination"], "holds/")
        self.assertFalse(d["trace"]["linux"])

    def test_unverified_receipt_rejected(self):
        p = self.pro / "draft.txt"
        p.write_text("free")
        import hashlib

        self.mon.trace22.note(
            "APP",
            "protected/draft.txt",
            scanner.stamp(p.stat()),
            action="DECOY",
            digest=hashlib.sha256(p.read_bytes()).hexdigest(),
        )
        self.mon.scan()
        self.assertIsNone(self.events()[0]["trace"]["console"])

    def test_exact_match_and_dedup(self):
        p = self.pro / "x"
        p.write_text("hello")
        for kind in ("WRITE", "CLOSE", "WRITE"):
            self.observe(p, kind)
        self.mon.scan()
        self.assertEqual(self.mon.scan(manual=True), 0)
        events = self.events()
        self.assertEqual(len(events), 1)
        a = events[0]["trace"]
        self.assertEqual(a["integrity"], "VERIFIED")
        self.assertEqual(len(a["linux"]), 1)
        self.assertEqual(a["linux"][0]["method"], "WRITE")
        self.assertEqual(a["linux"][0]["account"], "lab-user")

    def test_writable_close_not_a_write(self):
        a = self.sample("CLOSE")
        self.assertEqual(a["trace"]["linux"][0]["method"], "CLOSE")

    def test_handle_remains_a_lead(self):
        a = self.sample("HANDLE")
        self.assertEqual(a["trace"]["linux"][0]["method"], "HANDLE")
        self.assertFalse(a["trace"]["console"])

    def test_many_candidates(self):
        p = self.pro / "plan"
        p.write_text("team")
        for i in range(8):
            self.observe(p, pid=i + 1000)
        self.mon.scan()
        a = self.events()[0]["trace"]
        self.assertTrue(a["excess"])
        self.assertEqual(len(a["linux"]), 5)

    def test_missing_then_recreated(self):
        self.sample()
        p = self.pro / "plan.txt"
        original = p.read_bytes()
        p.unlink()
        self.mon.scan()
        p.write_bytes(original + b" new")
        self.mon.scan()
        a, b, c = self.events()
        self.assertTrue(c["trace"]["linux"])
        self.assertFalse(a["trace"]["linux"] or b["trace"]["linux"])

    def test_changed_before_inventory(self):
        p = self.pro / "example"
        p.write_text("one")
        self.observe(p)
        p.write_text("version two")
        self.mon.scan()
        self.assertFalse(self.events()[0]["trace"]["linux"])

    def test_ttl(self):
        p = self.pro / "example"
        p.write_text("jan")
        with patch.object(sensor22.time, "monotonic", return_value=-100):
            self.observe(p)
        self.mon.scan()
        self.assertFalse(self.events()[0]["trace"]["linux"])

    def test_startup_has_no_writer(self):
        p = self.pro / "before"
        p.write_text("first")
        self.observe(p)
        self.mon.scan(trigger="STARTUP")
        self.assertFalse(self.events()[0]["trace"]["linux"])

    def test_no_capture_from_metadata(self):
        self.sample(None)
        p = self.pro / "plan.txt"
        p.chmod(0o400)
        self.observe(p)
        self.mon.scan()
        self.assertEqual(self.events()[0]["kind"], "MODIFIED")
        self.assertFalse(self.events()[0]["trace"]["linux"])

    def test_tampered_proof_hidden(self):
        self.sample()
        with store.db(self.db, True) as c:
            c.execute("UPDATE v22_trace SET proof='forged user'")
        a = self.events()[0]
        self.assertEqual(a["trace"]["integrity"], "MISMATCH")
        self.assertFalse(a["trace"]["linux"])
        self.assertNotIn("forged", json.dumps(a))

    def test_replay_on_other_device_rejected(self):
        self.sample()
        with store.db(self.db, True) as c:
            c.execute("UPDATE v21_events SET host='other-test'")
        self.assertEqual(self.events()[0]["trace"]["integrity"], "MISMATCH")

    def test_import_stays_separate(self):
        a = self.sample()
        self.op(
            "import",
            source="Endpoint audit",
            data=json.dumps(
                dict(
                    hostname=a["host"],
                    timestamp=a["stamp"],
                    username="other",
                    event_type="write",
                    relative_path=a["path"],
                    process="test-tool",
                )
            ),
        )
        ev = self.events()[0]
        self.assertEqual(ev["observations"][0]["actor"], "other")
        self.assertEqual(ev["trace"]["linux"][0]["account"], "lab-user")
        self.assertFalse(ev["trace"]["console"])

    def test_unrelated_identical_bytes(self):
        (self.pro / "source").write_text("test")
        self.mon.scan()
        (self.ext / "copy").write_text("test")
        self.mon.scan()
        self.assertFalse(self.events()[0]["trace"]["movement"])

    def pair(self, new_cookie, copy=False):
        self.sample(None)
        src, dest = self.pro / "plan.txt", self.ext / "after.txt"
        if copy:
            dest.write_bytes(src.read_bytes())
            src.unlink()
        else:
            src.rename(dest)
        dirs = {}
        scanner.collect(self.root, directories=dirs)

        def item(wd, mask, cookie, file):
            name = os.fsencode(file.name) + b"\0"
            return sensor22.MOVE.pack(wd, mask, cookie, len(name)) + name

        buf = item(2, sensor22.IN_MOVED_FROM, 788, src) + item(
            5, sensor22.IN_MOVED_TO, new_cookie, dest
        )
        self.mon.trace22._local(
            buf, dirs, {2: "protected", 5: "external"}, set(), {}, {}
        )
        self.mon.scan()
        return self.events()

    def test_paired_move(self):
        a, b, _ = self.pair(788)
        for ev in (a, b):
            mv = ev["trace"]["movement"]
            self.assertEqual(
                (mv["source"], mv["destination"]),
                ("protected/plan.txt", "external/after.txt"),
            )
            self.assertFalse(ev["trace"]["linux"])

    def test_unpaired_cookies(self):
        self.assertFalse(self.pair(789)[0]["trace"]["movement"])

    def test_wrong_inode(self):
        self.assertFalse(self.pair(788, True)[0]["trace"]["movement"])

    def test_kernel_frame_cleanup(self):
        # Simulate the kernel envelope on verified descriptors without needing elevated rights.
        p = self.ext / "frame.txt"
        p.write_text("notes")
        dirs = {}
        scanner.collect(self.root, directories=dirs)
        who = dict(account="linux", uid=1101, pid=285, app="editor")
        fd = os.open(p, os.O_RDONLY)
        ref = os.dup(fd)
        info = sensor22.INFO.pack(4, 0, 8) + struct.pack("=i", ref)
        pack = sensor22.META.pack(
            24 + len(info), 3, 0, 24, sensor22.FAN_MODIFY, fd, os.getpid() + 1
        )
        with patch.object(sensor22, "identity", return_value=who):
            self.mon.trace22._native(pack + info, dirs)
        for d in (fd, ref):
            with self.assertRaises(OSError):
                os.fstat(d)
        self.mon.scan()
        self.assertEqual(self.events()[0]["trace"]["linux"][0]["app"], "editor")

    def test_dead_process_unknown(self):
        self.assertIsNone(sensor22.identity(os.getpid() + 1, -1))

    def test_outside_scope(self):
        out = self.root / "unwatched"
        out.write_text("ignore")
        fd = os.open(out, os.O_RDONLY)
        buf = sensor22.META.pack(24, 3, 0, 24, sensor22.FAN_MODIFY, fd, os.getpid() + 1)
        with patch.object(sensor22, "identity") as mock:
            self.mon.trace22._native(buf, {})
            mock.assert_not_called()
        self.assertFalse(self.mon.trace22.recent())

    def test_pending_limit(self):
        for i in range(sensor22.MAX_PENDING + 2):
            self.mon.trace22.note("MOVE", "external/file", (1, i))
        self.assertEqual(len(self.mon.trace22.recent()), sensor22.MAX_PENDING)
        self.assertEqual(self.mon.trace22.dropped, 2)

    def test_limited_launch(self):
        self.mon.trace22.enabled = False
        self.mon.trace22.configure({"protected": (0, 0)})
        self.assertIsNone(self.mon.trace22.thread)
        self.op("decoy")
        self.assertTrue(self.events()[0]["trace"]["console"])

    def test_role_gate(self):
        for role in ("ANALYST", "VIEWER"):
            with self.assertRaises(HTTPException) as ex:
                self.op("probe22", role=role)
            self.assertEqual(ex.exception.status_code, 403)

    def test_additive_upgrade(self):
        a = self.sample(None)
        with store.db(self.db, True) as c:
            cipher = bytes(c.execute("SELECT data FROM v10_vault").fetchone()[0])
            c.execute("DROP TABLE v22_trace")
            c.execute("DELETE FROM vsx_meta WHERE name='suite22'")
        dest = store.provision(self.db, self.bak)
        with store.db(dest) as c:
            self.assertFalse(trace22.exists(c))
        with store.db(self.db) as c:
            self.assertTrue(trace22.exists(c))
            self.assertEqual(
                bytes(c.execute("SELECT data FROM v10_vault").fetchone()[0]), cipher
            )
            self.assertFalse(c.execute("PRAGMA foreign_key_check").fetchall())
        self.assertEqual(self.events()[0], a)
        self.assertIsNone(store.provision(self.db, self.bak))

    def test_incomplete_upgrade_stops(self):
        with store.db(self.db, True) as c:
            c.execute("DROP TABLE v22_trace")
        with self.assertRaises(RuntimeError):
            store.provision(self.db, self.bak)
