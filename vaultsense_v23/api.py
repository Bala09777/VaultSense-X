"""Local-only authenticated JSON service. Uses the existing base readiness check."""

import csv
import io
import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import anyio
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response

from . import VERSION, access, cases, guard, report, secure, service, store, live21

WEB = Path(__file__).parent / "web"
SCOPES = ("SANDBOX", "SIMULATED")
FIELDS = """e.id AS file_event_id, e.file_id, e.source_path, e.event_type, e.observed_at,
 e.data_source,v.sha256,v.prior_sha256,v.classification,v.reasons,v.mode,v.detail"""
FROM = """ FROM file_events e JOIN protected_files f ON f.id=e.file_id
 JOIN vsx_evidence v ON v.event_id=e.id """
WHERE = " WHERE f.endpoint_id=? AND e.data_source=? "
ALERTS = " JOIN security_alerts a ON e.id=a.event_id "
ACTIVE = " AND a.status IN ('OPEN','INVESTIGATING') "


def state(m, scope="SANDBOX", base_id=None):
    if scope not in SCOPES:
        raise ValueError("Unknown data scope")
    with m.lock, store.db(m.path) as c:
        endpoint = m.endpoint
        inventory = store.files(c, endpoint)
        args = (endpoint, scope)
        device = dict(
            c.execute(
                "SELECT id,hostname,operating_system,last_seen,status FROM endpoints WHERE id=?",
                (endpoint,),
            ).fetchone()
        )
        events = store.rows(
            c, "SELECT " + FIELDS + FROM + WHERE + "ORDER BY e.id DESC LIMIT 200", args
        )
        alerts = store.rows(
            c,
            "SELECT a.*,"
            + FIELDS
            + FROM
            + ALERTS
            + WHERE
            + "ORDER BY (a.status IN ('OPEN','INVESTIGATING')) DESC, a.id DESC LIMIT 200",
            args,
        )
        for row in events + alerts:
            row["reasons"] = json.loads(row["reasons"])
        counts = [
            c.execute("SELECT COUNT(*)" + FROM + suffix, args).fetchone()[0]
            for suffix in (
                WHERE,
                ALERTS + WHERE,
                ALERTS + WHERE + ACTIVE,
                WHERE + "AND e.observed_at >= datetime('now','-24 hours')",
            )
        ]
        start = datetime.now(UTC).replace(
            minute=0, second=0, microsecond=0
        ) - timedelta(hours=11)
        series = {
            (start + timedelta(hours=i)).strftime("%Y-%m-%d %H"): {
                "events": 0,
                "alerts": 0,
            }
            for i in range(12)
        }
        for item in c.execute(
            """SELECT substr(e.observed_at,1,13) hour,count(distinct e.id) n,count(a.id) k"""
            + FROM
            + " LEFT "
            + ALERTS
            + WHERE
            + " AND e.observed_at>=? GROUP BY hour",
            (*args, start.strftime("%Y-%m-%d %H:%M:%S")),
        ):
            if item["hour"] in series:
                series[item["hour"]].update(events=item["n"], alerts=item["k"])
        audit = store.rows(
            c,
            "SELECT id,created_at,actor,action,target,result FROM audit_logs ORDER BY id DESC LIMIT 100",
        )
        recovery = store.recovery(
            c, endpoint, inventory, m.status["issues"] or m.status["error"], base_id
        )
        return {
            "version": VERSION,
            "device": device,
            "monitor": dict(m.status),
            "scope": scope,
            "utc": store.now(),
            "files": [r for r in inventory if r["origin"] == scope],
            "events": events,
            "alerts": alerts,
            "counts": {
                "events": counts[0],
                "alerts": counts[1],
                "active": counts[2],
                "day": counts[3],
            },
            "chart": [dict(hour=t, **s) for t, s in series.items()],
            "audit": audit,
            "recovery": recovery,
        }


def csv_body(data):
    def clean(value):
        text = str(value or "")
        if text.lstrip().startswith(("=", "-", "+", "@")) or text.startswith(
            ("\r", "\n", "\t")
        ):
            return "'" + text
        return text

    buf = io.StringIO(newline="")
    writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
    writer.writerow(
        [
            "Scope",
            "UTC",
            "ID",
            "Rule",
            "Title",
            "Severity",
            "Status",
            "Relative path",
            "SHA256",
            "Reason",
        ]
    )
    for a in data["alerts"]:
        writer.writerow(
            [
                clean(x)
                for x in (
                    a["data_source"],
                    a["created_at"],
                    a["id"],
                    a["rule_id"],
                    a["title"],
                    a["severity"],
                    a["status"],
                    a["source_path"],
                    a["sha256"],
                    a["description"],
                )
            ]
        )
    return buf.getvalue()


def make_app(m, port, code, foundation):
    app = FastAPI(
        title="VaultSense X",
        version=VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    keys = access.Sessions(m, code)
    app.state.local_sessions = keys
    host = f"127.0.0.1:{port}"
    auth = [Depends(keys.require)]

    @app.middleware("http")
    async def local_only(req: Request, call_next):
        if (
            req.headers.get("host") != host
            or req.headers.get("origin", "http://" + host) != "http://" + host
        ):
            return JSONResponse(
                {"detail": "Use the local address printed in the terminal."},
                status_code=403,
            )
        if req.headers.get("sec-fetch-site") == "cross-site":
            return Response(status_code=403)
        resp = await call_next(req)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'"
        )
        return resp

    @app.exception_handler(ValueError)
    async def invalid(_request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(sqlite3.Error)
    @app.exception_handler(OSError)
    async def io_error(_request, _exc):
        return JSONResponse(
            {"detail": "Storage unavailable. Check database and folder access."},
            status_code=503,
        )

    @app.get("/")
    def page():
        return FileResponse(WEB / "index.html")

    @app.get("/assets/{item}")
    def assets(item: str):
        if item not in (
            "main.js",
            "style.css",
            "logo.svg",
            "suite.js",
            "suite.css",
            "premium.js",
            "premium.css",
            "cinema.css",
            "cinema.js",
            "field.js",
            "phosphor.css",
            "emblem.webp",
            "deck.webp",
            "sky.webp",
            "sweep.webp",
            "scope.webp",
            "visor.webp",
            "motion.css",
            "health15.js",
            "health15.css",
            "center20.css",
            "center20.js",
            "live21.css",
            "live21.js",
            "trace22.js",
            "response23.js",
            "response23.css",
            "trace22.css",
            "orbit.svg",
            "base.svg",
            "sky.svg",
            "tide.svg",
            "entry.webm",
            "display.woff",
            "body.woff",
            "strong.woff",
            "console.woff",
        ):
            raise HTTPException(404)
        return FileResponse(WEB / item)

    @app.get("/api/health")
    def health():
        info = foundation()
        if not isinstance(info, dict):
            return info
        extra_ready = True
        with store.db(m.path) as c:
            tables = {
                r[0]
                for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            extra_ready = (
                store.EXTRA <= tables
                and secure.SCHEMA.keys() <= tables
                and guard.TABLES.keys() <= tables
                and live21.TABLES.keys() <= tables
                and "v22_trace" in tables
                and "v23_policy" in tables
                and {"v15_evidence", "v20_queue", "v20_fleet", "v20_inventory"}
                <= tables
            )
        running = m.worker is not None and m.worker.is_alive()
        ready = bool(
            extra_ready and running and m.status["last_scan"] and not m.status["error"]
        )
        return JSONResponse(
            {
                **info,
                "foundation_version": info.get("version"),
                "version": VERSION,
                "status": "HEALTHY" if ready else "NOT_READY",
                "monitor_running": running,
                "background_running": bool(m.background and m.background.is_alive()),
                "optional_checks_unavailable": len(m.guard_errors),
                "extension_ready": extra_ready,
                "coverage": "PARTIAL" if m.status["issues"] else "SCOPED",
            },
            status_code=200 if ready else 503,
        )

    @app.post("/api/login")
    def login(req: Request):
        try:
            name = req.headers.get("x-account", "local-admin") or "local-admin"
            token = keys.create(
                req.headers.get("x-local-code", ""), name, req.headers.get("x-totp", "")
            )
        except HTTPException as exc:
            if exc.status_code == 401:
                with store.db(m.path, True) as c:
                    store.audit(c, "SIGN_IN", "console", "DENIED", "unknown")
            raise
        with store.db(m.path, True) as c:
            store.audit(c, "SIGN_IN", "console", actor=name)
        return {"token": token}

    @app.post("/api/logout")
    def logout(token: str = Depends(keys.require)):
        with keys.lock:
            keys.sessions.pop(token, None)
        with store.db(m.path, True) as c:
            store.audit(c, "SIGN_OUT", "console")
        return {"ok": True}

    @app.get("/api/state", dependencies=auth)
    def view(req: Request, scope: str = "SANDBOX", baseline: int | None = None):
        result = state(m, scope, baseline)
        with store.db(m.path) as c:
            result["suite"] = service.extra(
                m, c, scope, req.state.role, req.state.username
            )
        if req.state.role == "VIEWER":
            result["audit"] = []
        return result

    @app.get("/api/live", dependencies=auth)
    def live(req: Request):
        if req.state.role == "VIEWER":
            raise HTTPException(403, "Review role required.")
        with store.db(m.path) as c:
            return live21.snapshot(c, m, req.state.role == "ADMIN")

    @app.get("/api/journey/{fid}", dependencies=auth)
    def journey(fid: int, req: Request):
        if req.state.role == "VIEWER":
            raise HTTPException(403, "Review role required.")
        if not 0 < fid < 2**63:
            raise HTTPException(404)
        with store.db(m.path) as c:
            return live21.journey(c, m, fid)

    @app.get("/api/pulse", dependencies=auth)
    def pulse(req: Request, after: int = 0):
        if req.state.role == "VIEWER":
            raise HTTPException(403, "Review role required.")
        if not 0 <= after < 2**63:
            raise HTTPException(400)
        with store.db(m.path) as c:
            return live21.pulse(c, m, after)

    @app.get("/api/risk-center", dependencies=auth)
    def center(req: Request):
        if req.state.role == "VIEWER":
            raise HTTPException(403, "Reviewer access required.")
        from . import center20

        with m.lock, store.db(m.path) as c:
            return center20.snapshot(m, c, req.state.role)

    @app.post("/api/risk-demo", dependencies=auth)
    def drill20(approve: bool = False):
        from . import demo20

        return demo20.run(approve)

    @app.get("/api/case/{cid}", dependencies=auth)
    def investigation(req: Request, cid: int):
        with store.db(m.path) as c:
            out = cases.detail(c, m.endpoint, cid)
        if req.state.role == "VIEWER":
            out["notes"] = []
        if req.state.role == "VIEWER" or out["case"]["scope"] != "SANDBOX":
            out["related"] = []
        else:
            with store.db(m.path) as c:
                out["related"] = cases.related(c, m.endpoint, cid)
        return out

    @app.post("/api/work")
    async def work(req: Request, token: str = Depends(keys.require)):
        if not req.headers.get("content-type", "").startswith("application/json"):
            raise HTTPException(415, "Expected JSON data")
        buf = bytearray()
        async for part in req.stream():
            if len(buf) + len(part) > 600000:
                raise HTTPException(413, "Use a smaller request")
            buf.extend(part)
        try:
            job = json.loads(buf)
            return await anyio.to_thread.run_sync(
                service.work, m, keys, token, req.state.role, job
            )
        except (
            RecursionError,
            KeyError,
            AttributeError,
            OverflowError,
            UnicodeError,
            TypeError,
            json.JSONDecodeError,
        ):
            raise HTTPException(400, "Check the request format") from None

    @app.get("/api/exporter", dependencies=auth)
    def agent(req: Request):
        if req.state.role != "ADMIN":
            raise HTTPException(403)
        return FileResponse(
            WEB.parent / "endpoint.py",
            filename="VaultSense_Endpoint.py",
            media_type="application/octet-stream",
        )

    @app.get("/api/case-pdf/{cid}", dependencies=auth)
    def case_pdf(req: Request, cid: int):
        from . import evidence15

        if req.state.role == "VIEWER":
            raise HTTPException(403, "Review role required.")
        if not 0 < cid < 2**63:
            raise HTTPException(404)
        with store.db(m.path, True) as c:
            if not c.execute(
                "SELECT 1 FROM v10_cases WHERE id=? AND endpoint=?", (cid, m.endpoint)
            ).fetchone():
                raise HTTPException(404)
            raw = evidence15.refresh(c, cid, m.endpoint, verify_cache=True)
            store.audit(c, "EXPORTED", f"Evidence PDF / #{cid}")
        return Response(
            raw,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename=VaultSense-Case-{cid}.pdf"
            },
        )

    @app.get("/api/report-pdf/{days}", dependencies=auth)
    def pdf(req: Request, days: int, scope: str = "SANDBOX", saved: int = 0):
        if req.state.role == "VIEWER":
            raise HTTPException(403)
        with store.db(m.path, True) as c:
            if saved:
                row = c.execute(
                    "SELECT pdf FROM v10_reports WHERE id=? AND scope=?", (saved, scope)
                ).fetchone()
                if not row:
                    raise HTTPException(404)
                raw = row[0]
            else:
                raw = report.make(c, m.endpoint, days, scope)
            store.audit(c, "EXPORTED", f"PDF {days}d / {scope}")
        return Response(
            raw,
            media_type="application/pdf",
            headers={
                "Content-Disposition": "attachment; filename=vaultsense-summary.pdf"
            },
        )

    @app.get("/api/history/{digest}", dependencies=auth)
    def lineage(digest: str, scope: str = "SANDBOX"):
        if not re.fullmatch("[a-f0-9]{64}", digest) or scope not in SCOPES:
            raise HTTPException(400, "Invalid fingerprint or scope")
        with store.db(m.path) as c:
            current = [
                r[0]
                for r in c.execute(
                    """SELECT f.file_path FROM protected_files f
                       JOIN vsx_files x ON x.file_id=f.id WHERE f.endpoint_id=? AND x.origin=?
                       AND f.sha256=? AND x.present=1 ORDER BY f.file_path""",
                    (m.endpoint, scope, digest),
                )
            ]
            history = store.rows(
                c,
                "SELECT e.id,e.event_type,e.source_path,e.observed_at,v.detail"
                + FROM
                + WHERE
                + " AND v.sha256=? ORDER BY e.id DESC LIMIT 50",
                (m.endpoint, scope, digest),
            )
        return {"paths": current, "events": history}

    @app.post("/api/scan", dependencies=auth)
    def scan():
        with m.lock:
            added = m.scan(manual=True)
            with store.db(m.path) as c:
                return {
                    "recorded": added,
                    "issues": m.status["issues"],
                    "seen": m.status["seen"],
                    "recent_auto": live21.recent_auto(c, m),
                }

    @app.post("/api/exposure-drill", dependencies=auth)
    def exposure_drill():
        return m.exposure_drill()

    @app.post("/api/payroll-drill", dependencies=auth)
    def payroll_drill():
        return m.payroll_drill()

    @app.post("/api/example", dependencies=auth)
    def example():
        return {"created": m.run_example()}

    @app.post("/api/baselines", dependencies=auth)
    def save():
        return {"id": m.baseline()}

    @app.post("/api/alerts/{aid}/{status}", dependencies=auth)
    def triage(aid: int, status: str):
        if status not in ("OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED"):
            raise HTTPException(400, "Unknown status")
        with store.db(m.path, True) as c:
            row = c.execute(
                "SELECT a.status "
                + FROM
                + ALERTS
                + " WHERE a.id=? AND f.endpoint_id=?",
                (aid, m.endpoint),
            ).fetchone()
            if row is None:
                raise HTTPException(404, "Finding not found")
            if row["status"] != status:
                c.execute(
                    "UPDATE security_alerts SET status=? WHERE id=?", (status, aid)
                )
                link = c.execute(
                    "SELECT cid FROM v10_links WHERE aid=?", (aid,)
                ).fetchone()
                if link:
                    cases.sync_case(c, link[0])
                store.audit(
                    c, "ALERT_" + status, "#" + str(aid) + " from " + row["status"]
                )
        return {"id": aid, "status": status}

    @app.get("/api/report/{kind}", dependencies=auth)
    def export_data(kind: str, scope: str = "SANDBOX", baseline: int | None = None):
        if kind not in ("csv", "json"):
            raise HTTPException(404)
        data = state(m, scope, baseline)
        if kind == "json":
            data.pop("audit")
            if scope == "SIMULATED":
                data.pop("recovery")
            data["limits"] = (
                "Current inventory. Most recent 200 events. Up to 200 findings, active first. UTC."
            )
            body = json.dumps(data, indent=2)
        else:
            body = csv_body(data)
        with store.db(m.path, True) as c:
            store.audit(c, "EXPORTED", kind + " / " + scope)
        return Response(
            body,
            media_type="text/csv" if kind == "csv" else "application/json",
            headers={
                "Content-Disposition": 'attachment; filename="vaultsense-'
                + scope.lower()
                + "."
                + kind
                + '"'
            },
        )

    return app
