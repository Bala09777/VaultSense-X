"""Verified group recovery, offline bundle export and recovery tests."""

import json
import secrets
import shutil

from . import guard, rescue, secure, store


def selection(m, c, baseline):
    if m.status["error"] or m.status["issues"]:
        raise ValueError("Resolve incomplete coverage before continuing")
    if baseline:
        r = c.execute(
            "SELECT snapshot FROM vsx_baselines WHERE id=? AND endpoint_id=?",
            (baseline, m.endpoint),
        ).fetchone()
        if not r:
            raise ValueError("Baseline unavailable")
        files = json.loads(r[0])
    else:
        files = store.baseline_items(store.files(c, m.endpoint))
    if not files:
        raise ValueError("Add a file under protected first. Lab examples are excluded.")
    items = []
    for name, meta in files.items():
        version = c.execute(
            "SELECT id,path,digest,size FROM v10_vault WHERE path=? AND digest=?",
            (name, meta["sha256"]),
        ).fetchone()
        if not version:
            raise ValueError(
                "One or more versions are unavailable. No recovery set created."
            )
        items.append(dict(version))
    if len(items) > 300 or sum(x["size"] for x in items) > rescue.TOTAL:
        raise ValueError("Recovery set exceeds size limits")
    return items


def run(m, c, action, baseline, secret=None):
    rows = selection(m, c, baseline)
    sandbox = m.root / "sandbox"
    if sandbox.is_symlink():
        raise ValueError("Invalid sandbox")

    def get(row):
        return guard.verified_bytes(m, c, row["id"])

    for row in rows:
        get(row)
    if action == "drill":
        result = f"{len(rows)} versions decrypted and matched. No output files written."
    else:
        if (
            shutil.disk_usage(sandbox).free
            < sum(r["size"] for r in rows) + 32 * 1024 * 1024
        ):
            raise ValueError("Insufficient disk space")
        if action == "bulk":
            parent = secure.clean_dir(sandbox / "restored")

            def recover(save):
                for i, row in enumerate(rows, 1):
                    save(i, row, get(row))

            out = rescue.output(parent, rows, recover)
            result = "sandbox/restored/" + out.name
        elif action == "bundle":
            out = secure.clean_dir(sandbox / "offline") / (
                "vault-" + secrets.token_hex(8) + ".vsxb"
            )
            try:
                with out.open("x+b") as f:
                    rescue.emit(f, rows, get, secret)
                    f.seek(0)
                    if rescue.read_archive(f, secret) != rows:
                        raise ValueError("Bundle verification failed")
            except FileExistsError:
                raise
            except Exception:
                out.unlink(missing_ok=True)
                raise
            result = "sandbox/offline/" + out.name
        else:
            raise ValueError("Unknown recovery operation")
    c.execute(
        "INSERT INTO v11_runs(stamp,kind,files,detail) VALUES(?,?,?,?)",
        (store.now(), action, len(rows), result),
    )
    store.audit(
        c,
        "RECOVERY_" + action.upper(),
        f"{len(rows)} files · saved baseline {baseline or 'current'}",
    )
    return {"result": result}
