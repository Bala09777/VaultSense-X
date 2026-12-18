"""Explicit, bounded, one-page local OCR. Captured text is never returned or stored."""

import hashlib, json, os, subprocess, sys
from pathlib import Path
from dataclasses import replace
from . import scanner, store, secure, vault

TESS = "/usr/bin/tesseract"
RASTER = "/usr/bin/pdftoppm"
# A separate isolated launcher avoids preexec_fn in the threaded monitor.
LAUNCHER = """
import os,sys,resource
for k,n in ((resource.RLIMIT_AS,384*1024*1024),(resource.RLIMIT_CORE,0),(resource.RLIMIT_FSIZE,int(sys.argv[1])),(resource.RLIMIT_CPU,12),(resource.RLIMIT_NOFILE,64)):
    resource.setrlimit(k,(n,n))
os.nice(8)
os.execv(sys.argv[2],sys.argv[2:])
"""


def available(path):
    return os.path.isfile(path) and os.access(path, os.X_OK)


def invoke(cmd, raw, cap):
    if not available(cmd[0]):
        raise ValueError("Install the optional OCR tools first.")
    opts = dict(user=65534, group=65534, extra_groups=[]) if os.geteuid() == 0 else {}
    try:
        with os.fdopen(os.memfd_create("vsx-ocr", os.MFD_CLOEXEC), "w+b") as out:
            r = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-c", LAUNCHER, str(cap), *cmd],
                input=raw,
                stdout=out,
                stderr=subprocess.DEVNULL,
                cwd="/",
                timeout=16,
                env={
                    "PATH": "/usr/bin:/bin",
                    "HOME": "/nonexistent",
                    "LANG": "C.UTF-8",
                    "OMP_THREAD_LIMIT": "1",
                    "OMP_NUM_THREADS": "1",
                },
                **opts,
            )
            out.seek(0)
            result = out.read(cap + 1)
            if r.returncode or not 0 < len(result) < cap or not result.strip():
                raise ValueError(
                    "No readable text or page. Check the page, language data and file type."
                )
            return result
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("Local OCR unavailable or time limit reached.") from exc


def recognize(raw, suffix, page):
    if suffix == ".pdf" and raw.startswith(b"%PDF-"):
        raw = invoke(
            [
                RASTER,
                "-f",
                str(page),
                "-l",
                str(page),
                "-singlefile",
                "-scale-to",
                "1800",
                "-png",
                "-",
            ],
            raw,
            12 * 1024**2,
        )
    elif not (
        page == 1
        and (
            suffix == ".png"
            and raw.startswith(b"\x89PNG\r\n\x1a\n")
            or suffix in (".jpg", ".jpeg")
            and raw.startswith(b"\xff\xd8\xff")
        )
    ):
        raise ValueError("Choose a PNG, JPEG or a valid PDF page.")
    return invoke([TESS, "stdin", "stdout", "-l", "eng", "--psm", "6"], raw, 256 * 1024)


def policy(m):
    return hashlib.sha256(secure.encode(m.policy["keywords"])).hexdigest()


def index(m):
    out = {}
    with store.db(m.path) as c:
        rows = c.execute(
            """SELECT f.file_path,o.* FROM v21_ocr o JOIN protected_files f ON f.id=o.fid
           WHERE f.endpoint_id=? AND f.sha256=o.digest AND o.policy=? ORDER BY page""",
            (m.endpoint, policy(m)),
        )
        for r in rows:
            out.setdefault((r["file_path"], r["digest"], r["policy"]), []).append(
                (r["page"], r["label"], json.loads(r["reasons"]))
            )
    return out


def enrich(m, found):
    sig = policy(m)
    for path, item in found.items():
        pages = m.ocr_index.get((path, item.digest, sig))
        if not pages:
            continue
        reasons = [
            x
            for x in item.reasons
            if "hash only" not in x
            and x != "No rule matched"
            and not x.startswith("Local OCR ·")
        ]
        label = item.classification
        for num, level, hits in pages:
            label = max((label, level), key=scanner.CLASSES.index)
            reasons.extend(h for h in hits if h != "No rule matched")
        reasons.append("Local OCR · pages " + ", ".join(str(n) for n, _, _ in pages))
        found[path] = replace(
            item, classification=label, reasons=list(dict.fromkeys(reasons))
        )


def status(c, m):
    return {
        "engine": available(TESS),
        "pdf": available(RASTER),
        "runs": store.rows(
            c,
            """SELECT f.file_path AS path,o.stamp,o.page,o.label,o.fid,
     (o.digest=f.sha256 AND o.policy=? AND x.present=1 AND x.origin='SANDBOX') AS current
     FROM v21_ocr o JOIN protected_files f ON f.id=o.fid JOIN vsx_files x ON x.file_id=f.id
     WHERE f.endpoint_id=? ORDER BY o.stamp DESC,o.rowid DESC LIMIT 16""",
            (policy(m), m.endpoint),
        ),
    }


def checked(m, fid, digest):
    with store.db(m.path) as c:
        x = c.execute(
            store.FILES_SQL + " AND f.id=? AND x.origin='SANDBOX' AND x.present=1",
            (m.endpoint, fid),
        ).fetchone()
    if not x or x["sha256"] != digest:
        raise ValueError("File changed or outside My sandbox. Refresh first.")
    return x["file_path"], vault.read(m, x["file_path"], digest)


def analyse(m, fid, digest, page):
    if type(page) is not int or not 1 <= page <= 30:
        raise ValueError("Select one page from 1 to 30")
    if not m.ocr_gate.acquire(blocking=False):
        raise ValueError("Another OCR check is running.")
    try:
        name, raw = checked(m, fid, digest)
        text = recognize(raw, Path(name).suffix.lower(), page)
        with m.lock:
            if checked(m, fid, digest)[0] != name:
                raise ValueError("File changed. Refresh first.")
            label, hits = scanner.classify(text, m.policy["keywords"])
            del text
            with store.db(m.path, True) as c:
                c.execute(
                    "INSERT OR REPLACE INTO v21_ocr VALUES(?,?,?,?,CURRENT_TIMESTAMP,?,?)",
                    (fid, digest, page, policy(m), label, json.dumps(hits)),
                )
                store.audit(c, "OCR_REVIEW", f"File #{fid} page {page} · {label}")
            m.ocr_index = index(m)
            # Re-read the original binary and merge this revision's OCR categories.
            m.cache.pop(name, None)
            m.scan(trigger="OCR")
            if name not in m.cache or m.cache[name].digest != digest:
                raise ValueError("Inventory changed. Review this file again.")
            return {
                "result": "OCR finished",
                "page": page,
                "label": label,
                "hits": hits,
                "fid": fid,
            }
    finally:
        m.ocr_gate.release()
