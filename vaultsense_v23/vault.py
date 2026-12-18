"""Versioned AES-GCM snapshots, non-overwriting recovery and supervised lab transfers."""

import hashlib
import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

from . import scanner, secure, store

CAP = 128 * 1024 * 1024


@contextmanager
def folder(root, rel):
    parts = rel.split("/")
    if (
        not parts
        or parts[0] not in ("external", "protected", "restored", "holds", "marked")
        or any(not x or x in (".", "..") or "/" in x or "\x00" in x for x in parts)
    ):
        raise ValueError("Invalid folder")
    fd = os.open(root / "sandbox", scanner.DIR)
    try:
        dev = os.fstat(fd).st_dev
        for part in parts:
            new = os.open(part, scanner.DIR, dir_fd=fd)
            os.close(fd)
            fd = new
            if os.fstat(fd).st_dev != dev:
                raise OSError("Unexpected mount")
        yield fd
    finally:
        os.close(fd)


def read(m, rel, digest):
    parent, name = rel.rsplit("/", 1)
    if name in (".", "..", ""):
        raise ValueError("Unsafe name")
    with folder(m.root, parent) as fd:
        s = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (
            s.st_dev != os.fstat(fd).st_dev
            or not stat.S_ISREG(s.st_mode)
            or s.st_size > scanner.MAX_FILE
        ):
            raise ValueError("File not eligible")
        raw = scanner.read_bytes(fd, name, s)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("File changed. Scan again before continuing.")
    return raw


def write(m, area, name, raw, proof=None):
    if area in ("restored", "holds", "marked"):
        secure.clean_dir(m.root / "sandbox" / area)
    if "/" in name or name in ("", ".", ".."):
        raise ValueError("Invalid output name")
    with folder(m.root, area) as parent:
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=parent,
        )
        with os.fdopen(fd, "wb") as h:
            h.write(raw)
            h.flush()
            os.fsync(h.fileno())
            if proof:
                target = area + "/" + name
                m.trace22.note(
                    "APP",
                    target,
                    scanner.stamp(os.fstat(h.fileno())),
                    account=secure.operator.get(),
                    app="VaultSense X",
                    destination=target,
                    digest=hashlib.sha256(raw).hexdigest(),
                    **proof,
                )
    return area + "/" + name


def version(m, c, path, digest, size, used):
    if c.execute(
        "SELECT 1 FROM v10_vault WHERE path=? AND digest=?", (path, digest)
    ).fetchone():
        return 0
    if (
        used + size + 28 > CAP
        or c.execute("SELECT COUNT(*) FROM v10_vault").fetchone()[0] >= 2000
    ):
        raise ValueError("Version storage full")
    raw = read(m, path, digest)
    sealed = secure.encrypt(m.path, "content", path + "\n" + digest, raw)
    c.execute(
        "INSERT INTO v10_vault(path,digest,size,stamp,data) VALUES(?,?,?,?,?)",
        (path, digest, len(raw), store.now(), sealed),
    )
    return len(sealed)


def protect(m, c, found, origins):
    m.status["vault_issues"] = 0
    if not m.policy["versions"]:
        return
    used = occupied(c)
    for name, item in found.items():
        if not name.startswith("protected/") or origins[name] != "SANDBOX":
            continue
        try:
            used += version(m, c, name, item.digest, item.size, used)
        except (OSError, ValueError):
            m.status["vault_issues"] += 1


def occupied(c):
    return c.execute("SELECT coalesce(sum(size+28),0) FROM v10_vault").fetchone()[0]


def summary(c):
    return dict(
        used=occupied(c),
        limit=CAP,
        count=c.execute("SELECT count(*) FROM v10_vault").fetchone()[0],
        versions=store.rows(
            c,
            "SELECT id,path,digest,size,stamp FROM v10_vault ORDER BY id DESC LIMIT 200",
        ),
        holds=store.rows(
            c, "SELECT * FROM v10_holds WHERE status='HELD' ORDER BY id DESC LIMIT 200"
        ),
        requests=store.rows(
            c,
            "SELECT * FROM v10_transfers ORDER BY state='PENDING' DESC,id DESC LIMIT 100",
        ),
    )


def recover(m, c, vid, restore):
    item = c.execute("SELECT * FROM v10_vault WHERE id=?", (vid,)).fetchone()
    if not item:
        raise ValueError("No such version")
    raw = secure.decrypt(
        m.path, "content", item["path"] + "\n" + item["digest"], item["data"]
    )
    if hashlib.sha256(raw).hexdigest() != item["digest"]:
        raise ValueError("Content hash mismatch")
    target = "verified"
    if restore:
        name = f"version-{vid}-{secrets.token_hex(6)}-" + Path(item["path"]).name[-48:]
        target = write(m, "restored", name, raw)
        read(m, target, item["digest"])
    store.audit(
        c, "VERSION_RESTORED" if restore else "VERSION_VERIFIED", f"#{vid} · " + target
    )
    return {"result": target}


def eligible(m, c, fid, digest):
    if m.status["issues"] or m.status["error"]:
        raise ValueError("Fix scan coverage first")
    row = c.execute(
        store.FILES_SQL + " AND f.id=? AND x.present=1 AND x.origin='SANDBOX'",
        (m.endpoint, fid),
    ).fetchone()
    if (
        not row
        or not row["file_path"].startswith("protected/")
        or row["sha256"] != digest
    ):
        raise ValueError("Select a current protected sandbox file")
    if c.execute(
        "SELECT 1 FROM v10_decoys WHERE path=?", (row["file_path"],)
    ).fetchone():
        raise ValueError("This action excludes decoys")
    return row


def request(m, c, fid, digest):
    from .response20 import enforce

    enforce(c, m.endpoint, fid, digest)
    f = eligible(m, c, fid, digest)
    if c.execute(
        "SELECT 1 FROM v10_transfers WHERE fid=? AND digest=? AND state='PENDING'",
        (fid, digest),
    ).fetchone():
        raise ValueError("A request is already pending")
    state = (
        "BLOCKED"
        if f["classification"] == "RESTRICTED" and secure.config(c)["deny_restricted"]
        else "PENDING"
    )
    c.execute(
        """INSERT INTO v10_transfers(fid,source,digest,stamp,requester,state) VALUES(?,?,?,?,?,?)""",
        (fid, f["file_path"], digest, store.now(), secure.operator.get(), state),
    )
    store.audit(
        c,
        "TRANSFER_" + state,
        "file " + str(fid),
        "DENIED" if state == "BLOCKED" else "SUCCESS",
    )
    return {"result": state}


def decide(m, c, rid, approve):
    item = c.execute(
        "SELECT * FROM v10_transfers WHERE id=? AND state='PENDING'", (rid,)
    ).fetchone()
    if not item:
        raise ValueError("Request is no longer pending")
    state = "DENIED"
    target = ""
    if approve:
        from .guard import prefs

        if prefs(c)["strict_review"] and item["requester"] == secure.operator.get():
            raise ValueError(
                "Independent review is on. An analyst must submit the request for an administrator."
            )
        from .response20 import enforce

        enforce(c, m.endpoint, item["fid"], item["digest"])
        row = eligible(m, c, item["fid"], item["digest"])
        if (
            row["classification"] == "RESTRICTED"
            and secure.config(c)["deny_restricted"]
        ):
            raise ValueError("Current policy blocks restricted files")
        raw = read(m, row["file_path"], item["digest"])
        name = (
            "approved-" + secrets.token_hex(6) + "-" + Path(row["file_path"]).name[-48:]
        )
        target = write(
            m,
            "external",
            name,
            raw,
            dict(
                action="TRANSFER",
                ref=rid,
                source=item["source"],
                requester=item["requester"],
            ),
        )
        state = "APPROVED"
    c.execute(
        "UPDATE v10_transfers SET state=?,decision=?,destination=? WHERE id=?",
        (state, secure.operator.get(), target, rid),
    )
    store.audit(c, "TRANSFER_" + state, f"#{rid} " + target)
    return {"result": target or state}


def hold(m, c, fid, digest):
    """Manual local isolation. Move a verified regular file to a private folder on the same device."""
    row = eligible(m, c, fid, digest)
    path = row["file_path"]
    read(m, path, digest)
    version(m, c, path, digest, row["file_size"], occupied(c))
    secure.clean_dir(m.root / "sandbox" / "holds")
    parent, name = path.rsplit("/", 1)
    private_name = secrets.token_hex(18) + ".held"
    with folder(m.root, parent) as src, folder(m.root, "holds") as dest:
        before = os.stat(name, dir_fd=src, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("Not eligible")
        raw = scanner.read_bytes(src, name, before)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Rescan before isolating")
        # A hard link gives exclusive target creation. Unlink only after checking both identities.
        os.link(
            name, private_name, src_dir_fd=src, dst_dir_fd=dest, follow_symlinks=False
        )
        if not all(
            os.path.samestat(before, os.stat(n, dir_fd=fd, follow_symlinks=False))
            for fd, n in [(src, name), (dest, private_name)]
        ):
            raise ValueError("Folder changed during isolation. Review holds manually.")
        os.unlink(name, dir_fd=src)
    receipt22 = c.execute(
        "INSERT INTO v10_holds(source,digest,private_name,stamp,status) VALUES(?,?,?,?,'HELD')",
        (path, digest, private_name, store.now()),
    )
    m.trace22.note(
        "APP",
        path,
        scanner.stamp(before),
        account=secure.operator.get(),
        app="VaultSense X",
        source=path,
        destination="holds/",
        action="ISOLATE",
        ref=receipt22.lastrowid,
        digest=digest,
    )
    store.audit(c, "ISOLATED", path)
    return {"result": "Isolated in sandbox/holds"}


def release(m, c, hid):
    h = c.execute(
        "SELECT * FROM v10_holds WHERE id=? AND status='HELD'", (hid,)
    ).fetchone()
    if not h:
        raise ValueError("No held item")
    if "/" in h["private_name"]:
        raise ValueError("Invalid hold")
    raw = read(m, "holds/" + h["private_name"], h["digest"])
    target = write(
        m,
        "restored",
        f"released-{hid}-{secrets.token_hex(4)}-" + Path(h["source"]).name[-48:],
        raw,
    )
    read(m, target, h["digest"])
    c.execute("UPDATE v10_holds SET status='RELEASED COPY' WHERE id=?", (hid,))
    store.audit(c, "RELEASED_COPY", target)
    return {"result": target}


def decoy(m, c):
    salt = secrets.token_hex(8)
    data = ("Classification: Internal\nVaultSense test marker " + salt + "\n").encode()
    dest = write(
        m,
        "protected",
        "vsx-decoy-" + salt + ".txt",
        data,
        dict(action="DECOY", source=""),
    )
    c.execute(
        "INSERT INTO v10_decoys VALUES(?,?)", (dest, hashlib.sha256(data).hexdigest())
    )
    store.audit(c, "DECOY_CREATED", dest)
    return {"result": dest}
