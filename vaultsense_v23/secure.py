"""Local vault, audit seals and additive migration. The project root is trusted."""

import contextvars
import hashlib
import hmac
import json
import os
import secrets
import stat
import threading
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

operator = contextvars.ContextVar("operator", default="local-admin")
SCHEMA = {
    "v10_cases": """id INTEGER PRIMARY KEY,endpoint INTEGER,scope TEXT,opened TEXT,updated TEXT,
              assignee TEXT DEFAULT '',verdict TEXT DEFAULT '',closed INTEGER DEFAULT 0""",
    "v10_links": "aid INTEGER PRIMARY KEY REFERENCES security_alerts(id),cid INTEGER REFERENCES v10_cases(id)",
    "v10_notes": "id INTEGER PRIMARY KEY,cid INTEGER,actor TEXT,stamp TEXT,body TEXT",
    "v10_users": """username TEXT PRIMARY KEY,role TEXT,dept TEXT,tokenhash TEXT,enabled INTEGER,
               totp BLOB,last_used INTEGER DEFAULT -1""",
    "v10_vault": """id INTEGER PRIMARY KEY,path TEXT,digest TEXT,size INTEGER,stamp TEXT,data BLOB,UNIQUE(path,digest)""",
    "v10_seals": "id INTEGER PRIMARY KEY,mac TEXT",
    "v10_transfers": """id INTEGER PRIMARY KEY,fid INTEGER,source TEXT,digest TEXT,stamp TEXT,requester TEXT,
             state TEXT,decision TEXT DEFAULT '',destination TEXT DEFAULT '' """,
    "v10_holds": """id INTEGER PRIMARY KEY,source TEXT,digest TEXT,private_name TEXT UNIQUE,stamp TEXT,status TEXT""",
    "v10_signals": """id INTEGER PRIMARY KEY,source TEXT,host TEXT,stamp TEXT,actor TEXT,kind TEXT,
 severity TEXT,ip TEXT,process TEXT,digest TEXT,ref TEXT UNIQUE,path_id TEXT""",
    "v10_notify": """id INTEGER PRIMARY KEY,cid INTEGER,channel TEXT,priority TEXT,stamp TEXT,
 status TEXT,UNIQUE(cid,channel,priority)""",
    "v10_devices": "id INTEGER PRIMARY KEY,stamp TEXT,action TEXT,label TEXT,model TEXT,removable INTEGER",
    "v10_decoys": "path TEXT PRIMARY KEY,digest TEXT",
    "v10_agents": "name TEXT PRIMARY KEY,secret BLOB,last_seq INTEGER DEFAULT 0,enabled INTEGER DEFAULT 1",
    "v10_sessions": "name TEXT PRIMARY KEY,stamp TEXT,host TEXT,os TEXT,items INTEGER",
    "v10_reports": "id INTEGER PRIMARY KEY,stamp TEXT,period INTEGER,scope TEXT,pdf BLOB,UNIQUE(stamp,period,scope)",
}
DEFAULTS = dict(
    start=9,
    end=18,
    offset=330,
    after=False,
    burst=5,
    keywords=[],
    versions=True,
    extension=[".locked", ".encrypted", ".crypt"],
    report=0,
    deny_restricted=True,
    departments=[],
    access_limit=20,
    bridge=False,
)
INIT_LOCK = threading.RLock()


def clean_dir(path):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise OSError("Expected a private, owned folder")
    return path


def private(path):
    folder = Path(path).parent.parent / "sandbox" / "backups"
    if folder.is_symlink() or folder.parent.is_symlink() or not folder.is_dir():
        raise OSError("Invalid local backup directory")
    return clean_dir(folder / "vault10")


def key(path, purpose, create=False):
    f = private(path) / "master.key"
    if create:
        try:
            d = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(d, "wb") as h:
                h.write(secrets.token_bytes(32))
                h.flush()
                os.fsync(d)
    with os.fdopen(os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as h:
        s = os.fstat(h.fileno())
        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_nlink != 1
            or s.st_mode & 0o077
            or s.st_uid != os.geteuid()
        ):
            raise OSError("Unsafe vault key")
        master = h.read(33)
    if len(master) != 32:
        raise OSError("Invalid vault key")
    return hmac.digest(master, b"VaultSense X v1/" + purpose.encode(), "sha256")


def encrypt(path, purpose, aad, raw):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key(path, purpose)).encrypt(nonce, raw, aad.encode())


def decrypt(path, purpose, aad, data):
    try:
        return AESGCM(key(path, purpose)).decrypt(data[:12], data[12:], aad.encode())
    except (InvalidTag, ValueError) as exc:
        raise ValueError(
            "Authentication failed. Retain the original key and backup."
        ) from exc


def encode(x):
    return json.dumps(
        x, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def hmacrow(k, prev, row):
    return hmac.new(k, prev.encode() + encode(list(row)), hashlib.sha256).hexdigest()


def seal(c, path):
    row = c.execute("SELECT id,mac FROM v10_seals ORDER BY id DESC LIMIT 1").fetchone()
    aid, prev = tuple(row) if row else (0, "0" * 64)
    k = None
    for item in c.execute(
        "SELECT id,created_at,actor,action,target,result FROM audit_logs WHERE id>? ORDER BY id",
        (aid,),
    ):
        if k is None:
            k = key(path, "audit")
        prev = hmacrow(k, prev, item)
        c.execute("INSERT INTO v10_seals VALUES(?,?)", (item[0], prev))


def verify(c, path):
    k = key(path, "audit")
    prev = "0" * 64
    n = 0
    for row in c.execute("""SELECT a.id,a.created_at,a.actor,a.action,a.target,a.result,s.mac FROM audit_logs a
                  LEFT JOIN v10_seals s ON a.id=s.id ORDER BY a.id"""):
        if row[-1] is None:
            return dict(ok=False, n=n, reason="Unsealed action")
        prev = hmacrow(k, prev, row[:-1])
        if not hmac.compare_digest(prev, row[-1]):
            return dict(ok=False, n=n, reason="Audit record mismatch")
        n += 1
    if n != c.execute("SELECT COUNT(*) FROM v10_seals").fetchone()[0]:
        return dict(ok=False, n=n, reason="Missing action")
    return dict(ok=True, n=n, head=prev)


def config(c):
    entry = c.execute("SELECT value FROM vsx_meta WHERE name='policy10'").fetchone()
    return {**DEFAULTS, **(json.loads(entry[0]) if entry else {})}


def active(c):
    return bool(
        c.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='v10_cases'"
        ).fetchone()
    )


def migrate(c, path):
    tables = {
        r[0]
        for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'v10_%'"
        )
    }
    if tables:
        raise RuntimeError("Unrecognized or partial v1 schema")
    k = key(path, "audit", True)
    for name, definition in SCHEMA.items():
        c.execute(f"CREATE TABLE {name} ({definition})")
    for item in (
        "v10_links(cid)",
        "v10_signals(host,stamp)",
        "v10_signals(actor,stamp)",
        "vsx_evidence(sha256)",
        "file_events(file_id,observed_at)",
    ):
        c.execute(
            "CREATE INDEX IF NOT EXISTS vx10_" + item.split("(")[0] + " ON " + item
        )
    c.execute(
        "INSERT INTO vsx_meta VALUES('suite10',?)",
        (hmac.digest(k, b"1.0.0", "sha256").hex(),),
    )
    c.execute(
        "INSERT INTO v10_users(username,role,dept,enabled) VALUES('local-admin','ADMIN','All',1)"
    )
    from .cases import group

    group(c, False)
    seal(c, path)


def check(c, path):
    if not active(c):
        return False
    tables = {
        r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    item = c.execute("SELECT value FROM vsx_meta WHERE name='suite10'").fetchone()
    if not item or not SCHEMA.keys() <= tables:
        raise RuntimeError("Partial v1 schema. No changes made.")
    if not hmac.compare_digest(
        item[0], hmac.digest(key(path, "audit"), b"1.0.0", "sha256").hex()
    ):
        raise RuntimeError(
            "Incorrect master key. Preserve the original database and key."
        )
    return True


@contextmanager
def actor(name):
    t = operator.set(name)
    try:
        yield
    finally:
        operator.reset(t)
