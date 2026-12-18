"""Regression checks with synthetic files and disposable keys."""

import asyncio
import hashlib
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import httpx
from fastapi import HTTPException

from .. import (
    access,
    api,
    cases,
    detection15,
    evidence15,
    guard,
    health15,
    scanner,
    secure,
    store,
)
from ..monitor import Monitor
from .checks import Lab

TEXT = "The coastal office reviews thirty invoices before the first monthly transport meeting with finance and regional operations staff"
SOURCE = (
    "Classification: Restricted\nPlanning memo\n"
    + TEXT
    + "\nWritten approval required."
)
DRAFT = "Draft document\n" + TEXT.upper().replace(" ", " | ") + "\nFinal note"
FAKE = "VSX_SAMPLE_45e12d"


class Upgrade(unittest.TestCase):
    setUp = Lab.setUp
    view = Lab.view

    def rules(self, scope="SANDBOX"):
        return [a["rule_id"] for a in self.view(scope)["alerts"]]

    def pair(self, original=SOURCE, copy=DRAFT):
        (self.pro / "one").write_text(original)
        (self.ext / "two").write_text(copy)
        self.mon.scan()

    def health(self):
        with store.db(self.db) as c:
            return health15.snapshot(
                self.mon, c, guard.metrics(self.mon, c, "ADMIN"), False
            )

    def test_excerpt(self):
        self.pair()
        records = [r for r in self.view()["alerts"] if r["rule_id"] == "VS-13"]
        self.assertEqual(len(records), 1)
        self.assertIn("5-word groups", records[0]["description"])
        self.assertNotIn(TEXT, json.dumps(self.view()))
        self.assertEqual(self.health()["partial"], 1)

    def test_exact_priority(self):
        self.pair(SOURCE, SOURCE)
        self.assertIn("VS-08", self.rules())
        self.assertNotIn("VS-13", self.rules())

    def test_external_first(self):
        (self.ext / "two").write_text(DRAFT)
        self.mon.scan()
        self.assertNotIn("VS-13", self.rules())
        self.pair()
        self.assertEqual(self.rules().count("VS-13"), 1)

    def test_no_duplicate_on_restart(self):
        self.pair()
        self.mon.scan()
        self.mon = Monitor(self.root, self.db, self.ep)
        self.mon.scan()
        self.assertEqual(self.rules().count("VS-13"), 1)

    def test_changed_draft(self):
        self.pair()
        self.pair(SOURCE, DRAFT + " changed")
        self.assertEqual(self.rules().count("VS-13"), 2)

    def test_short_and_repeated(self):
        self.pair(
            SOURCE + " text " * 200,
            "the coastal office reviews thirty invoices before" + " text " * 240,
        )
        self.assertNotIn("VS-13", self.rules())

    def test_ordinary_source(self):
        self.pair(TEXT)
        self.assertNotIn("VS-13", self.rules())

    def test_scope_isolation(self):
        with store.db(self.db, True) as c:
            c.execute(
                "INSERT INTO vsx_examples VALUES(?,?)",
                ("protected/one", hashlib.sha256(SOURCE.encode()).hexdigest()),
            )
        self.pair()
        self.assertNotIn("VS-13", self.rules() + self.rules("SIMULATED"))

    def test_bounds(self):
        features, limited = detection15.fingerprints(
            " ".join(map(str, range(2200))).encode()
        )
        self.assertLessEqual(len(features), detection15.WORDS)
        self.assertTrue(limited)
        self.assertFalse(detection15.fingerprints(b"\x00binary")[0])

    def test_masked_categories(self):
        for key in (
            "API_KEY=",
            '"client_secret": "',
            "access-token = ",
            "password: ",
            "Authorization: Bearer ",
        ):
            label, reasons = scanner.classify((key + FAKE).encode())
            self.assertEqual(label, "RESTRICTED")
            self.assertTrue(detection15.indications(reasons))
            self.assertNotIn(FAKE, str(reasons))

    def test_skip_placeholders(self):
        for val in [
            "$" + "{DEMO_TOKEN}",
            "changeme",
            "REDACTED",
            "<placeholder>",
            "********",
            "os.environ.get('DEMO')",
            "abc",
        ]:
            self.assertFalse(
                detection15.indications(
                    scanner.classify(("api_key = " + val).encode())[1]
                )
            )

    def test_secret_storage(self):
        (self.pro / "config.env").write_text(
            "Classification: Restricted\nclient_secret=" + FAKE
        )
        self.mon.scan()
        self.mon.scan()
        self.assertEqual(self.rules().count("VS-14"), 1)
        self.assertEqual(self.health()["secrets"], 1)
        self.assertNotIn(FAKE, api.csv_body(self.view()))
        self.assertNotIn(FAKE, json.dumps(self.view()))
        self.assertNotIn(FAKE.encode(), self.db.read_bytes())

    def test_valid_only_once(self):
        session = access.Sessions(self.mon, "once")
        with self.assertRaises(HTTPException):
            session.create("invalid", "local-admin", "")
        self.assertTrue(session.create("once", "local-admin", ""))
        with self.assertRaises(HTTPException):
            session.create("once", "local-admin", "")
        self.assertIsNone(session.code)

    def test_timeout(self):
        s = access.Sessions(self.mon, "expired")
        with patch.object(access.time, "monotonic", return_value=s.expires):
            with self.assertRaises(HTTPException):
                s.create("expired", "local-admin", "")

    def test_local_reissue(self):
        s = access.Sessions(self.mon, "initial")
        new = s.reissue()
        with self.assertRaises(HTTPException):
            s.create("initial", "local-admin", "")
        self.assertTrue(s.create(new, "local-admin", ""))

    def test_simultaneous(self):
        s = access.Sessions(self.mon, "single")

        def login(_):
            try:
                s.create("single", "local-admin", "")
                return 200
            except HTTPException as ex:
                return ex.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(login, range(2))), [200, 401])

    def test_second_factor(self):
        s = access.Sessions(self.mon, "single")
        raw = b"disposable-check-123"
        with store.db(self.db, True) as c:
            c.execute(
                "UPDATE v10_users SET totp=? WHERE username='local-admin'",
                (secure.encrypt(self.db, "totp", "local-admin", raw),),
            )
        with self.assertRaises(HTTPException):
            s.create("single", "local-admin", "invalid")
        self.assertTrue(
            s.create(
                "single", "local-admin", access.hotp(raw, int(access.time.time() // 30))
            )
        )

    def test_lab_drill(self):
        cid = self.mon.exposure_drill()["id"]
        self.assertEqual(self.view()["counts"]["alerts"], 0)
        self.assertEqual(self.health()["secrets"], 0)
        self.assertEqual(self.health()["partial"], 0)
        with store.db(self.db) as c:
            case = cases.detail(c, self.ep, cid)
            self.assertTrue(
                {"VS-13", "VS-14"} <= {a["rule_id"] for a in case["alerts"]}
            )
            self.assertEqual(
                c.execute("SELECT count(*) FROM v10_notify").fetchone()[0], 0
            )

    def test_auto_pdf(self):
        cid = self.mon.exposure_drill()["id"]
        with store.db(self.db) as c:
            digest, raw = c.execute(
                "SELECT digest,pdf FROM v15_evidence WHERE cid=?", (cid,)
            ).fetchone()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            for expected in (
                b"%PDF",
                b"VS-13",
                b"VS-14",
                b"LAB EXAMPLE",
                b"Finding timeline",
                b"Recommended review",
            ):
                self.assertIn(expected, raw)
            for excluded in (
                b"external/",
                b"protected/",
                b"VSX_DEMO_",
                b"local-admin",
                b"excerpt-",
                b"planning meeting",
            ):
                self.assertNotIn(excluded, raw)
            with self.assertRaises(ValueError):
                evidence15.render(c, cid, self.ep + 1)

    def test_pdf_refresh(self):
        cid = self.mon.exposure_drill()["id"]
        with store.db(self.db, True) as c:
            cases.update(
                c, self.ep, cid, {"action": "RESOLVED", "note": "private review text"}
            )
            pdf = c.execute(
                "SELECT pdf FROM v15_evidence WHERE cid=?", (cid,)
            ).fetchone()[0]
            self.assertIn(b"RESOLVED", pdf)
            self.assertNotIn(b"private review text", pdf)
            c.execute("UPDATE v15_evidence SET pdf=? WHERE cid=?", (b"invalid", cid))
            self.assertEqual(
                evidence15.refresh(c, cid, self.ep, verify_cache=True), pdf
            )

    def test_health_gaps(self):
        (self.pro / "x").write_bytes(b"\x00binary")
        self.mon.scan()
        self.mon.status["issues"] = {"Unavailable": 1}
        self.mon.audit_check = {"ok": False, "n": 0}
        h = self.health()
        states = {item["title"]: item["state"] for item in h["checks"]}
        self.assertEqual(states["Audit integrity"], "urgent")
        self.assertEqual(states["File monitor"], "urgent")
        self.assertEqual(states["Text coverage"], "review")
        self.assertEqual(sum(h["counts"].values()), 10)

    def test_migration(self):
        with store.db(self.db, True) as c:
            c.execute("DROP TABLE v15_evidence")
        new = store.provision(self.db, self.bak)
        self.assertIsNotNone(new)
        with store.db(new) as c:
            self.assertFalse(
                c.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='v15_evidence'"
                ).fetchone()
            )
            self.assertTrue(secure.check(c, self.db))
        self.assertIsNone(store.provision(self.db, self.bak))

    def test_pdf_roles_and_replay(self):
        cid = self.mon.exposure_drill()["id"]
        with store.db(self.db, True) as c:
            viewer = access.create(c, {"name": "reader", "role": "VIEWER"})["secret"]

        async def check():
            app = api.make_app(self.mon, 8001, "private", lambda: {})
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8001"
            ) as client:
                path = f"/api/case-pdf/{cid}"
                self.assertEqual((await client.get(path)).status_code, 401)
                for name, code in [("reader", viewer), ("local-admin", "private")]:
                    headers = {"x-account": name, "x-local-code": code}
                    res = await client.post("/api/login", headers=headers)
                    auth = {"authorization": "Bearer " + res.json()["token"]}
                    info = (await client.get("/api/state", headers=auth)).json()[
                        "suite"
                    ]
                    self.assertEqual("health15" in info, name == "local-admin")
                    result = await client.get(path, headers=auth)
                    if name == "reader":
                        self.assertEqual(result.status_code, 403)
                        self.assertEqual(
                            (
                                await client.post("/api/exposure-drill", headers=auth)
                            ).status_code,
                            403,
                        )
                        self.assertEqual(
                            (
                                await client.post("/api/login", headers=headers)
                            ).status_code,
                            200,
                        )
                    else:
                        self.assertTrue(result.content.startswith(b"%PDF"))
                        self.assertEqual(result.headers["cache-control"], "no-store")
                        self.assertEqual(
                            (
                                await client.post("/api/login", headers=headers)
                            ).status_code,
                            401,
                        )
                        self.assertEqual(
                            (
                                await client.get("/api/case-pdf/99999", headers=auth)
                            ).status_code,
                            404,
                        )

        asyncio.run(check())

    def test_unmodified_after_legacy_reclassification(self):
        self.mon.exposure_drill()
        before = sorted(self.rules("SIMULATED"))
        with store.db(self.db, True) as c:
            c.execute(
                """UPDATE protected_files SET classification='UNCLASSIFIED' WHERE file_path LIKE 'external/%'"""
            )
            c.execute(
                """UPDATE vsx_files SET reasons=? WHERE file_id IN (SELECT id FROM protected_files WHERE file_path LIKE 'external/%')""",
                (json.dumps(["No rule matched"]),),
            )
        self.mon = Monitor(self.root, self.db, self.ep)
        self.mon.scan()
        self.assertEqual(sorted(self.rules("SIMULATED")), before)
        self.assertIn("Text overlap", json.dumps(self.view("SIMULATED")["files"]))

    def test_legacy_private_header_first_upgrade(self):
        (self.pro / "lab").write_text(
            "-----BEGIN PRIVATE KEY-----\nsynthetic header only\n"
        )
        with patch.object(detection15, "indications", return_value=()):
            self.mon.scan()
        self.assertNotIn("VS-14", self.rules())
        for _ in range(2):
            self.mon = Monitor(self.root, self.db, self.ep)
            self.mon.scan()
        self.assertEqual(self.rules().count("VS-14"), 1)
