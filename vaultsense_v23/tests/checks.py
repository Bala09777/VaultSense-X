"""These tests use temporary lab files and disposable, independently created databases."""

import asyncio
import hashlib
import io
import os
import tempfile
import unittest
from pathlib import Path

import httpx
from database.models import Base
from sqlalchemy import create_engine
from sqlalchemy.engine import URL

from .. import scanner, store
from ..api import csv_body, make_app, state
from ..monitor import Monitor


class Rules(unittest.TestCase):
    def test_labels(self):
        self.assertEqual(scanner.classify(b"Classification: internal")[0], "INTERNAL")
        self.assertEqual(
            scanner.classify(b"Classification: public\nPayroll")[0], "CONFIDENTIAL"
        )
        self.assertEqual(scanner.classify(b"ordinary note")[0], "UNCLASSIFIED")

    def test_card(self):
        self.assertEqual(scanner.classify(b"4111 1111 1111 1111")[0], "RESTRICTED")
        self.assertEqual(scanner.classify(b"4111 1111 1111 1112")[0], "UNCLASSIFIED")

    def test_no_raw_contents(self):
        label, signals = scanner.classify(b"alice@example.invalid")
        self.assertEqual(label, "CONFIDENTIAL")
        self.assertNotIn("alice", "".join(signals))

    def test_binary(self):
        self.assertEqual(scanner.classify(b"\x00payroll")[0], "UNCLASSIFIED")

    def test_header(self):
        self.assertEqual(
            scanner.classify(b"-----BEGIN PRIVATE KEY-----")[0], "RESTRICTED"
        )


class Lab(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="vsx-check-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.pro = self.root / "sandbox/protected"
        self.ext = self.root / "sandbox/external"
        self.bak = self.root / "sandbox/backups"
        for p in (self.pro, self.ext, self.bak):
            p.mkdir(parents=True)
        (self.root / "database").mkdir()
        self.db = self.root / "database" / "scratch.db"
        engine = create_engine(URL.create("sqlite", database=str(self.db)))
        Base.metadata.create_all(engine)
        with engine.begin() as con:
            con.exec_driver_sql("PRAGMA user_version=1")
        engine.dispose()
        self.backup = store.provision(self.db, self.bak)
        self.ep = store.register(self.db)
        self.mon = Monitor(self.root, self.db, self.ep)
        self.mon.scan()

    def view(self, scope="SANDBOX"):
        return state(self.mon, scope)

    def test_backup_and_restart(self):
        self.assertTrue(self.backup.is_file())
        with store.db(self.backup) as c:
            self.assertFalse(store.check(c))
        self.assertIsNone(store.provision(self.db, self.bak))
        self.assertEqual(store.register(self.db), self.ep)
        self.assertEqual(self.view()["counts"]["events"], 0)

    def test_schema_guard(self):
        with store.db(self.db, True) as c:
            c.execute("PRAGMA user_version=99")
        with self.assertRaises(RuntimeError):
            store.provision(self.db, self.bak)

    def test_repeated_scan(self):
        (self.pro / "a.txt").write_text("one")
        self.mon.scan()
        self.mon.scan()
        data = self.view()
        self.assertEqual(len(data["events"]), 1)
        self.assertEqual(data["files"][0]["sha256"], hashlib.sha256(b"one").hexdigest())

    def test_change_and_delete(self):
        p = self.pro / "a"
        p.write_text("payroll")
        self.mon.scan()
        p.write_text("updated")
        self.mon.scan()
        p.unlink()
        self.mon.scan()
        data = self.view()
        self.assertEqual(
            [e["event_type"] for e in data["events"]],
            ["DELETED", "MODIFIED", "CREATED"],
        )
        self.assertIn("VS-03", [a["rule_id"] for a in data["alerts"]])
        self.assertFalse(data["files"])

    def test_return(self):
        p = self.pro / "before"
        p.write_text("payroll")
        self.mon.scan()
        p.unlink()
        self.mon.scan()
        (self.pro / "after").write_text("payroll")
        self.mon.scan()
        self.assertIn("VS-05", [a["rule_id"] for a in self.view()["alerts"]])

    def test_matching_both_orders(self):
        (self.ext / "a").write_text("salary")
        self.mon.scan()
        (self.pro / "b").write_text("salary")
        self.mon.scan()
        self.mon.scan()
        self.assertEqual(
            [a["rule_id"] for a in self.view()["alerts"]].count("VS-08"), 1
        )

    def test_deferred_deletion(self):
        p = self.pro / "a"
        p.write_text("safe")
        self.mon.scan()
        p.unlink()
        (self.ext / "x").symlink_to(self.db)
        self.mon.scan()
        self.assertTrue(self.mon.status["issues"])
        self.assertEqual(len(self.view()["files"]), 1)
        self.assertNotIn("DELETED", [e["event_type"] for e in self.view()["events"]])
        with self.assertRaises(ValueError):
            self.mon.baseline()

    def test_symlink_and_hardlink(self):
        (self.pro / "ln").symlink_to(self.db)
        os.link(self.db, self.ext / "hl")
        self.mon.scan()
        self.assertFalse(self.view()["files"])
        self.assertEqual(sum(self.mon.status["issues"].values()), 2)

    def test_size_limit(self):
        with (self.pro / "large").open("wb") as f:
            f.truncate(scanner.MAX_FILE + 1)
        self.mon.scan()
        self.assertTrue(self.mon.status["issues"])
        self.assertFalse(self.view()["files"])

    def test_baseline(self):
        x = self.pro / "a"
        x.write_text("alpha")
        x.chmod(0o600)
        first = self.mon.baseline()
        self.assertEqual(self.view()["recovery"]["state"], "NO DRIFT")
        x.chmod(0o640)
        x.write_text("beta")
        self.mon.scan()
        change = self.view()["recovery"]["changes"][0]
        self.assertIn("Mode bits added", change["reasons"])
        self.assertIn("Content changed", change["reasons"])
        self.mon.baseline()
        self.assertEqual(
            state(self.mon, "SANDBOX", first)["recovery"]["state"], "REVIEW"
        )

    def test_burst(self):
        for i in range(5):
            (self.pro / str(i)).write_text("alpha")
        self.mon.scan()
        for i in range(5):
            (self.pro / str(i)).write_text("beta")
        self.mon.scan()
        self.assertIn("VS-06", [s["rule_id"] for s in self.view()["alerts"]])

    def test_example_separated(self):
        self.mon.run_example()
        self.assertFalse(self.view()["files"])
        self.assertFalse(self.view()["alerts"])
        self.assertEqual(self.view("SIMULATED")["alerts"][0]["rule_id"], "VS-08")
        with self.assertRaises(ValueError):
            self.mon.baseline()

    def test_no_secret_value_in_database(self):
        (self.pro / "note").write_text("averyprivatetestaddress@example.invalid")
        self.mon.scan()
        self.assertNotIn(b"averyprivatetestaddress", self.db.read_bytes())

    def test_renamed_example(self):
        name = self.mon.run_example()
        (self.ext / name).rename(self.ext / "renamed-example.txt")
        self.mon.scan()
        self.assertFalse(self.view()["events"])
        self.assertEqual(len(self.view("SIMULATED")["files"]), 2)

    def test_reports_do_not_contain_source_text(self):
        (self.ext / "records.txt").write_text("private_customer_551@example.invalid")
        self.mon.scan()
        data = self.view()
        self.assertIn("VS-01", csv_body(data))
        self.assertNotIn("private_customer_551", str(data))
        self.assertNotIn("private_customer_551", csv_body(data))

    def test_backup_permissions(self):
        self.assertEqual(self.backup.stat().st_mode & 0o777, 0o600)

    def test_nested_change(self):
        (self.pro / "nested").mkdir()
        f = self.pro / "nested/a"
        f.write_text("one")
        self.mon.scan(force=False)
        f.write_text("two")
        self.mon.scan(force=False)
        self.assertEqual(self.view()["events"][0]["event_type"], "MODIFIED")

    def test_local_api(self):
        async def check():
            app = make_app(self.mon, 8001, "sample-only", lambda: {"version": "0.1.0"})
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8001"
            ) as c:
                self.assertEqual((await c.get("/api/state")).status_code, 401)
                self.assertEqual(
                    (
                        await c.get("/api/state", headers={"Host": "example.invalid"})
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    (
                        await c.post(
                            "/api/login", headers={"Origin": "http://example.invalid"}
                        )
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    (
                        await c.post(
                            "/api/login", headers={"X-Local-Code": "incorrect"}
                        )
                    ).status_code,
                    401,
                )
                token = (
                    await c.post("/api/login", headers={"X-Local-Code": "sample-only"})
                ).json()["token"]
                c.headers["Authorization"] = "Bearer " + token
                self.assertEqual((await c.post("/api/example")).status_code, 200)
                view = (await c.get("/api/state?scope=SIMULATED")).json()
                aid = view["alerts"][0]["id"]
                digest = view["alerts"][0]["sha256"]
                matches = (
                    await c.get("/api/history/" + digest + "?scope=SIMULATED")
                ).json()
                self.assertEqual(len(matches["paths"]), 2)
                self.assertEqual(
                    (await c.get("/api/history/" + digest)).json()["events"], []
                )
                self.assertEqual((await c.get("/api/history/invalid")).status_code, 400)
                self.assertEqual(
                    (await c.post(f"/api/alerts/{aid}/RESOLVED")).status_code, 200
                )
                self.assertEqual(
                    (await c.get("/api/state?scope=SIMULATED")).json()["counts"][
                        "active"
                    ],
                    0,
                )
                self.assertIn(
                    "VS-08", (await c.get("/api/report/csv?scope=SIMULATED")).text
                )
                self.assertNotIn(
                    "learner@example.invalid",
                    (await c.get("/api/report/json?scope=SIMULATED")).text,
                )
                self.assertEqual((await c.post("/api/logout")).status_code, 200)
                self.assertEqual((await c.get("/api/state")).status_code, 401)

        asyncio.run(check())

    def test_cinematic_local_assets(self):
        import pkgutil
        import re

        from .. import api

        load = lambda k: pkgutil.get_data(api.__package__, "web/" + k)
        source = (
            load("index.html").decode()
            + "\n"
            + load("cinema.css").decode()
            + "\n"
            + load("cinema.js").decode()
            + load("field.js").decode()
            + load("phosphor.css").decode()
            + load("motion.css").decode()
        )
        self.assertNotIn("https://", source)
        for key in set(re.findall(r"/assets/([a-z0-9.-]+)", source)):
            self.assertTrue(load(key))
        self.assertEqual(load("entry.webm")[:4], bytes.fromhex("1a45dfa3"))
        for asset in ("emblem", "deck", "sky", "sweep", "scope", "visor"):
            self.assertEqual(load(asset + ".webp")[8:12], b"WEBP")

    def test_assets_stay_separate_from_private_files(self):
        async def check():
            app = make_app(self.mon, 8001, "local-test", lambda: {"version": "0.1.0"})
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8001"
            ) as c:
                for file in (
                    "master.key",
                    "vaultsense.db",
                    "rescue.py",
                    "manifest.json",
                    "secrets.js",
                ):
                    res = await c.get("/assets/" + file)
                    self.assertEqual(res.status_code, 404)
                    self.assertEqual(res.headers.get("Cache-Control"), "no-store")
                    self.assertIn(
                        "default-src 'self'", res.headers["Content-Security-Policy"]
                    )

        asyncio.run(check())

    def test_no_empty_baseline(self):
        with self.assertRaises(ValueError):
            self.mon.baseline()


def selftest():
    from .center20 import Center
    from .live21 import Live
    from .trace22 import Trace
    from .response23 import ResponseLab
    from .premium import Premium
    from .suite import Suite
    from .upgrades import Upgrade

    cases = unittest.TestSuite(
        unittest.defaultTestLoader.loadTestsFromTestCase(t)
        for t in (Rules, Lab, Suite, Premium, Upgrade, Center, Live, Trace, ResponseLab)
    )
    out = io.StringIO()
    result = unittest.TextTestRunner(stream=out).run(cases)
    if not result.wasSuccessful():
        print(out.getvalue())
        raise RuntimeError("Isolated tests failed. Project database migration skipped.")
    print(f"[OK] {result.testsRun}/{result.testsRun} isolated checks passed")


if __name__ == "__main__":
    selftest()
