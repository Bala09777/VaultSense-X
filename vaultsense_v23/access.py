"""Local account codes, review roles and optional per-user TOTP."""

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from collections import deque

from fastapi import HTTPException, Request

from . import secure, signals, store


def hotp(secret, step):
    raw = hmac.digest(secret, struct.pack(">Q", step), "sha1")
    off = raw[-1] & 15
    return f"{(int.from_bytes(raw[off : off + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"


def confirm(secret, answer, last=-1):
    tick = int(time.time() // 30)
    for t in (tick, tick - 1, tick + 1):
        if t > last and hmac.compare_digest(
            hotp(secret, t).encode(), str(answer).encode()
        ):
            return t
    return None


def create(c, p):
    name = signals.safe(p.get("name"))
    dept = signals.safe(p.get("dept")) or "General"
    role = p.get("role")
    if (
        not name
        or name in ("local-admin", "system", "unknown")
        or role not in ("VIEWER", "ANALYST")
    ):
        raise ValueError("Use a unique name and an allowed role.")
    if c.execute("SELECT 1 FROM v10_users WHERE username=?", (name,)).fetchone():
        raise ValueError("Choose a new account name")
    token = secrets.token_urlsafe(24)
    c.execute(
        "INSERT INTO v10_users(username,role,dept,tokenhash,enabled) VALUES(?,?,?,?,1)",
        (name, role, dept, hashlib.sha256(token.encode()).hexdigest()),
    )
    store.audit(c, "USER_CREATED", name)
    return {"secret": token}


ADMIN_CODE_SECONDS = 600


class Sessions:
    def __init__(self, m, code):
        self.m = m
        self.lock = threading.RLock()
        self._issue(code)
        self.sessions = {}
        self.failures = deque()
        self.pending = {}

    def _issue(self, code):
        with self.lock:
            self.code = hashlib.sha256(code.encode()).hexdigest()
            self.expires = time.monotonic() + ADMIN_CODE_SECONDS

    def reissue(self):
        # Called exclusively by the local terminal, never exposed through HTTP.
        value = secrets.token_urlsafe(16)
        self._issue(value)
        return value

    def create(self, presented, name, otp):
        with self.lock:
            tick = time.monotonic()
            while self.failures and self.failures[0] < tick - 60:
                self.failures.popleft()
            if len(self.failures) >= 8:
                raise HTTPException(429, "Too many attempts. Wait one minute.")
            with store.db(self.m.path, True) as c:
                row = c.execute(
                    "SELECT * FROM v10_users WHERE username=? AND enabled=1", (name,)
                ).fetchone()
                expected = (
                    self.code
                    if name == "local-admin"
                    else (row["tokenhash"] if row else self.code)
                )
                valid = hmac.compare_digest(
                    hashlib.sha256(presented.encode()).hexdigest(), expected or ""
                ) and bool(row)
                if name == "local-admin":
                    valid = (
                        valid
                        and self.code is not None
                        and time.monotonic() < self.expires
                    )
                if valid and row["totp"]:
                    secret = secure.decrypt(self.m.path, "totp", name, row["totp"])
                    step = confirm(secret, otp, row["last_used"])
                    if step is None:
                        valid = False
                    else:
                        c.execute(
                            "UPDATE v10_users SET last_used=? WHERE username=?",
                            (step, name),
                        )
                if not valid:
                    self.failures.append(tick)
                    raise HTTPException(
                        401,
                        "Check your account and authenticator. Admin codes work once for 10 minutes. Press Enter in the Kali server terminal for a new one.",
                    )
            if name == "local-admin":
                # DB commit (including TOTP when enrolled) succeeded inside this lock.
                self.code = None
                self.expires = 0
            self.failures.clear()
            key = secrets.token_urlsafe(32)
            self.sessions = {k: v for k, v in self.sessions.items() if v[0] > tick}
            if len(self.sessions) >= 20:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[key] = (tick + 3600, name, row["role"])
            return key

    async def require(self, request: Request):
        v = request.headers.get("authorization", "")
        token = v[7:] if v.startswith("Bearer ") else ""
        with self.lock:
            info = self.sessions.get(token)
            if not info or info[0] <= time.monotonic():
                raise HTTPException(401, "Local session expired")
            _, name, role = info
        request.state.username = name
        request.state.role = role
        path = request.url.path
        if request.method != "GET" and path not in ("/api/logout", "/api/work"):
            if role != "ADMIN" and not (
                role == "ANALYST" and path.startswith("/api/alerts/")
            ):
                raise HTTPException(403, "This action requires an administrator.")
        if role == "VIEWER" and path.startswith("/api/report/"):
            raise HTTPException(403, "Review role required.")
        with secure.actor(name):
            yield token

    def revoke(self, name, keep=None):
        with self.lock:
            self.sessions = {
                k: v for k, v in self.sessions.items() if v[1] != name or k == keep
            }

    def mfa(self, token, act, answer):
        name = secure.operator.get()
        with self.lock, store.db(self.m.path, True) as c:
            if token not in self.sessions:
                raise HTTPException(401, "Sign in again")
            old = c.execute(
                "SELECT totp FROM v10_users WHERE username=?", (name,)
            ).fetchone()[0]
            if act == "mfa-start":
                if old:
                    raise ValueError("Already enrolled")
                raw = secrets.token_bytes(20)
                self.pending = {
                    k: v
                    for k, v in self.pending.items()
                    if k in self.sessions and v[1] > time.monotonic()
                }
                self.pending[token] = (raw, time.monotonic() + 300)
                return {"secret": base64.b32encode(raw).decode()}
            if act == "mfa-disable" and old:
                raw = secure.decrypt(self.m.path, "totp", name, old)
            elif (
                act == "mfa-confirm"
                and not old
                and token in self.pending
                and self.pending[token][1] > time.monotonic()
            ):
                raw = self.pending[token][0]
            else:
                raise ValueError("Start enrollment again")
            step = confirm(raw, answer)
            if step is None:
                self.pending.pop(token, None)
                raise ValueError("Invalid code. Start again and check your clock.")
            val = None if old else secure.encrypt(self.m.path, "totp", name, raw)
            c.execute(
                "UPDATE v10_users SET totp=?,last_used=? WHERE username=?",
                (val, step, name),
            )
            self.pending.pop(token, None)
            self.revoke(name, token)
            store.audit(c, "MFA_DISABLED" if old else "MFA_ENABLED", name)
            return {"result": "Authenticator updated"}
