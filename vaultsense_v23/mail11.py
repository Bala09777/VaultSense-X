"""Opt-in ingestion of operator-provided .eml samples, without network access."""

import hashlib
import os
import stat
from email import policy
from email.parser import BytesParser

from . import documents, guard, scanner, secure, signals, store


def analyze(m, raw):
    attachments = []
    skipped = total = 0
    parsed = BytesParser(policy=policy.default).parsebytes(raw)
    for index, item in enumerate(parsed.walk()):
        if index >= 60 or len(attachments) >= 8:
            skipped += 1
            break
        if item.is_multipart():
            continue
        name = item.get_filename()
        if not name and item.get_content_disposition() != "attachment":
            continue
        payload = item.get_payload(decode=True)
        if not payload or len(payload) > scanner.MAX_FILE:
            skipped += 1
            continue
        total += len(payload)
        if total > scanner.MAX_FILE:
            skipped += 1
            break
        digest = hashlib.sha256(payload).hexdigest()
        words, marker = documents.extract(payload, name or "")
        level, evidence = (
            scanner.classify(words, m.policy["keywords"])
            if words is not None
            else ("UNCLASSIFIED", ["hash only"])
        )
        if any("hash only" in x for x in evidence):
            skipped += 1
        attachments.append((digest, level))
    return attachments, skipped


def record(m, c, sha, attachments, skipped):
    if c.execute("SELECT 1 FROM v11_mail WHERE fingerprint=?", (sha,)).fetchone():
        return
    flagged = 0
    for count, (digest, level) in enumerate(attachments, 1):
        exact = signals.match(c, m.endpoint, digest)
        if exact or level in scanner.SENSITIVE:
            flagged += 1
            guard.warn(
                c,
                "Mail sample",
                [sha, digest],
                "Sensitive attachment in supplied message",
                f"Message {sha[:12]} · attachment {count} · "
                + ("protected fingerprint match" if exact else level),
                "Check the selected message and approved recipient list. This scan does not establish delivery.",
            )
    count = len(attachments)
    c.execute(
        "INSERT INTO v11_mail VALUES(?,?,?,?,?)",
        (sha, store.now(), count, flagged, skipped),
    )
    store.audit(
        c,
        "MAIL_SAMPLE_CHECKED",
        f"{sha[:12]} · {count} attachments · {flagged} flagged",
        "SUCCESS",
        "system",
    )


def prepare(m):
    # PDF extraction runs outside the write transaction, even on slow devices.
    with store.db(m.path) as view:
        if not guard.prefs(view)["mail"]:
            return None
    batch = []
    directory = m.root / "sandbox" / "feeds" / "mail"
    if (
        (m.root / "sandbox").is_symlink()
        or directory.parent.is_symlink()
        or directory.is_symlink()
    ):
        raise ValueError("Unsafe source")
    secure.clean_dir(directory)
    fd = os.open(directory, scanner.DIR)
    problems = n = 0
    try:
        with os.scandir(fd) as it:
            for i, entry in enumerate(it):
                if i >= 60:
                    problems += 1
                    break
                if not entry.name.casefold().endswith(".eml"):
                    continue
                try:
                    s = entry.stat(follow_symlinks=False)
                    if (
                        not stat.S_ISREG(s.st_mode)
                        or s.st_nlink != 1
                        or s.st_size > scanner.MAX_FILE
                        or s.st_dev != os.fstat(fd).st_dev
                    ):
                        problems += 1
                        continue
                    if m.mail_seen.get(entry.name) == scanner.stamp(s):
                        continue
                    if n >= 3:
                        continue
                    n += 1
                    raw = scanner.read_bytes(fd, entry.name, s)
                    digest = hashlib.sha256(raw).hexdigest()
                    with store.db(m.path) as view:
                        done = view.execute(
                            "SELECT 1 FROM v11_mail WHERE fingerprint=?", (digest,)
                        ).fetchone()
                    batch.append(
                        (
                            entry.name,
                            scanner.stamp(s),
                            digest,
                            None if done else analyze(m, raw),
                        )
                    )
                except (ValueError, OSError, LookupError, RecursionError, TypeError):
                    problems += 1
    finally:
        os.close(fd)
    return batch, problems


def run(m, c, prepared=False):
    if not guard.prefs(c)["mail"]:
        m.guard_mail = {"enabled": False}
        return
    if prepared is False:
        prepared = prepare(m)
    if prepared is None:
        return
    batch, problems = prepared
    for name, stamp, digest, analyzed in batch:
        if analyzed is not None:
            record(m, c, digest, *analyzed)
        if len(m.mail_seen) > 120:
            m.mail_seen.clear()
        m.mail_seen[name] = stamp
    m.guard_mail = dict(
        enabled=True,
        problems=problems,
        **dict(
            c.execute("""SELECT count(*) AS messages,
        coalesce(sum(parts),0) AS parts,coalesce(sum(flagged),0) AS flagged,
        coalesce(sum(skipped),0) AS skipped FROM v11_mail""").fetchone()
        ),
    )
