"""Recheck actual single-file restores. No path is accepted from an HTTP client."""

import hashlib
import os
import re
import stat
from . import guard, scanner, secure, store, vault

LIMIT = 8


def _digest(m, path, expected):
    if not isinstance(path, str) or not path.isprintable() or len(path) > 512:
        return "UNAVAILABLE", None
    try:
        parent, name = path.rsplit("/", 1)
        if name in ("", ".", "..") or not path.startswith(("protected/", "restored/")):
            return "UNAVAILABLE", None
        with vault.folder(m.root, parent) as folder:
            info = os.stat(name, dir_fd=folder, follow_symlinks=False)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_dev != os.fstat(folder).st_dev
                or info.st_size > scanner.MAX_FILE
            ):
                return "UNAVAILABLE", None
            result = hashlib.sha256(scanner.read_bytes(folder, name, info)).hexdigest()
        return ("MATCH" if result == expected else "CHANGED"), result
    except FileNotFoundError:
        return "MISSING", None
    except (ValueError, OSError):
        return "UNAVAILABLE", None


def compare(m, c, vid, target, stamp):
    result = dict(
        version=vid,
        restored=stamp,
        checked=store.now(),
        copy="UNAVAILABLE",
        source="UNCHECKED",
        expected=None,
        actual=None,
        path=None,
        target=None,
    )
    row = c.execute(
        "SELECT id,path,digest,size FROM v10_vault WHERE id=?", (vid,)
    ).fetchone()
    if (
        not row
        or not row["path"].startswith("protected/")
        or not 0 <= row["size"] <= scanner.MAX_FILE
    ):
        return result
    name = row["path"].rsplit("/", 1)[-1][-48:]
    if not re.fullmatch(
        r"restored/version-" + str(vid) + r"-[a-f0-9]{12}-" + re.escape(name), target
    ):
        return result
    try:
        guard.verified_bytes(m, c, vid)
    except (OSError, ValueError, RuntimeError):
        result["copy"] = "VERSION_ERROR"
        return result
    # An intact historical restore can differ from today's live file.
    state, actual = _digest(m, target, row["digest"])
    result.update(
        path=row["path"],
        target=target,
        copy=state,
        actual=actual,
        expected=row["digest"],
        source=_digest(m, row["path"], row["digest"])[0],
    )
    return result


def check_recent(m, c):
    if not secure.verify(c, m.path)["ok"]:
        raise ValueError(
            "Audit integrity check failed. Restore records cannot be trusted."
        )
    items = store.rows(
        c,
        """SELECT created_at,target FROM audit_logs
            WHERE action='VERSION_RESTORED' AND result='SUCCESS' ORDER BY id DESC LIMIT ?""",
        (LIMIT + 1,),
    )
    checks = []
    for row in items[:LIMIT]:
        match = re.fullmatch(
            r"#([1-9][0-9]{0,17}) · (restored/[^/]+)", row["target"] or ""
        )
        if not match:
            raise ValueError(
                "A restore record needs review. No complete result is available."
            )
        checks.append(compare(m, c, int(match[1]), match[2], row["created_at"]))
    n = sum(x["copy"] == "MATCH" for x in checks)
    state = "EMPTY" if not checks else ("PASSED" if n == len(checks) else "REVIEW")
    store.audit(
        c,
        "RESTORE_COMPARE",
        f"{state} / {n} of {len(checks)} recent copies",
        "SUCCESS" if state == "PASSED" else "FAILED",
    )
    return dict(
        checks=checks, state=state, matched=n, more=len(items) > LIMIT, limit=LIMIT
    )
