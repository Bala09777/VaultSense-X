"""Read only the two lab directories. Never persist document contents or captures."""

import hashlib
import os
import re
import stat
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import detection15, discovery20
from .documents import extract

MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILES = 300
MAX_ENTRIES = 900
MAX_DEPTH = 8
FOLDERS = ("protected", "external")
DIR = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
SENSITIVE = frozenset(("RESTRICTED", "CONFIDENTIAL"))

# Bounded, local rules. Evidence is limited to the category, never the matched text.
MAIL = re.compile(
    r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,6}\b", re.ASCII
)
CARD = re.compile(r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])")
PRIVATE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
LABEL = re.compile(
    r"(?im)^[ \t]{0,12}(?:classification|sensitivity)[ \t]*[:=][ \t]*(public|internal|confidential|restricted)\b"
)
HR = re.compile(r"(?i)\b(?:payroll|salary|medical record|patient id|bank account)\b")
CLASSES = ("UNCLASSIFIED", "PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED")


def luhn(s):
    digits = [int(c) for c in s if "0" <= c <= "9"]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    values = [n * (2 if i % 2 else 1) for i, n in enumerate(reversed(digits))]
    return sum(v - 9 if v > 9 else v for v in values) % 10 == 0


def classify(raw, keywords=()):
    try:
        if b"\x00" in raw:
            return "UNCLASSIFIED", ["Binary · hash only"]
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        return "UNCLASSIFIED", ["Non-UTF-8 · hash only"]
    hits = []
    labels = {m.group(1).upper() for m in LABEL.finditer(text)}
    if labels:
        label = max(labels, key=CLASSES.index)
        hits.append((label, "Explicit " + label.lower() + " label"))
    if HR.search(text):
        hits.append(("CONFIDENTIAL", "HR or financial term"))
    if MAIL.search(text):
        hits.append(("CONFIDENTIAL", "Email pattern"))
    hits.extend(("RESTRICTED", item) for item in detection15.categories(text))
    hits.extend(discovery20.fields(text))
    if PRIVATE.search(text):
        hits.append(("RESTRICTED", "Private key header"))
    if any(luhn(m.group()) for m in CARD.finditer(text)):
        hits.append(("RESTRICTED", "Luhn-valid number pattern"))
    if keywords and any(w.casefold() in text.casefold() for w in keywords):
        hits.append(("RESTRICTED", "Custom keyword matched"))
    if not hits:
        return "UNCLASSIFIED", ["No rule matched"]
    return max((h[0] for h in hits), key=CLASSES.index), [h[1] for h in hits]


@dataclass(frozen=True)
class Sample:
    stamp: tuple
    digest: str
    classification: str
    reasons: list
    size: int
    mode: int
    uid: int
    gid: int
    features: frozenset = field(default_factory=frozenset, repr=False)
    limited: bool = False
    blocks: tuple = field(default_factory=tuple, repr=False)
    entropy: float | None = None


def stamp(st):
    return (
        st.st_dev,
        st.st_ino,
        st.st_mtime_ns,
        st.st_ctime_ns,
        st.st_size,
        st.st_mode,
        st.st_uid,
        st.st_gid,
    )


def read_bytes(fd, name, before):
    # Nonblocking plus an identity recheck handles replacement with a FIFO, symlink or other file.
    handle = os.open(name, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        st = os.fstat(handle)
        if (
            stamp(before) != stamp(st)
            or not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
        ):
            raise OSError("changed")
        raw = stream.read(MAX_FILE + 1)
        if len(raw) != st.st_size or stamp(os.fstat(handle)) != stamp(st):
            raise OSError("unstable")
    return raw


def read_one(fd, name, before, keywords=(), previous=None):
    st = before
    raw = read_bytes(fd, name, before)
    digest = hashlib.sha256(raw).hexdigest()
    # Rehash bytes on a forced scan. Reuse metadata only for an identical path,
    # digest and classification policy. Retry failed text extraction.
    if (
        previous
        and previous.digest == digest
        and all("hash only" not in r for r in previous.reasons)
    ):
        blocks, entropy = previous.blocks, previous.entropy
        features, limited = previous.features, previous.limited
        tag, reasons = previous.classification, list(previous.reasons)
    else:
        words, origin = extract(raw, name)
        tag, reasons = (
            classify(words, keywords) if words is not None else ("UNCLASSIFIED", [])
        )
        features, limited = (
            detection15.fingerprints(words)
            if not any("hash only" in reason for reason in reasons)
            else (frozenset(), False)
        )
        blocks = discovery20.windows(words, limited)
        entropy = discovery20.entropy(raw)
        if origin:
            reasons.append(origin)
    return Sample(
        stamp(st),
        digest,
        tag,
        reasons,
        len(raw),
        stat.S_IMODE(st.st_mode),
        st.st_uid,
        st.st_gid,
        features,
        limited,
        blocks,
        entropy,
    )


def collect(root: Path, cache=None, keywords=(), recheck=None, directories=None):
    """Bounded, descriptor-relative walk. A partial pass never implies a deletion."""
    found = {}
    issues = Counter()
    total = visited = 0
    cache = cache or {}
    if root.is_symlink() or (root / "sandbox").is_symlink():
        raise OSError("Unsafe scope")
    parent = os.open(root / "sandbox", DIR)
    dev = os.fstat(parent).st_dev

    def visit(fd, prefix, depth):
        nonlocal total, visited
        if directories is not None:
            directory = os.fstat(fd)
            directories[prefix] = (directory.st_dev, directory.st_ino)
        with os.scandir(fd) as items:
            for e in items:
                visited += 1
                if visited > MAX_ENTRIES or len(found) >= MAX_FILES:
                    issues["Entry limit reached"] += 1
                    break
                name = e.name
                key = prefix + "/" + name
                if not name.isprintable() or len(key) > 512:
                    issues["Unsupported path"] += 1
                    continue
                try:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if st.st_dev != dev or stat.S_ISLNK(st.st_mode):
                        issues["Link or mount skipped"] += 1
                    elif stat.S_ISDIR(st.st_mode):
                        if depth >= MAX_DEPTH:
                            issues["Depth limit reached"] += 1
                            continue
                        child = os.open(name, DIR, dir_fd=fd)
                        try:
                            cs = os.fstat(child)
                            if (cs.st_dev, cs.st_ino) != (dev, st.st_ino):
                                raise OSError("changed folder")
                            visit(child, key, depth + 1)
                        finally:
                            os.close(child)
                    elif not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                        issues["Special file or hard link"] += 1
                    elif st.st_size > MAX_FILE or total + st.st_size > MAX_TOTAL:
                        issues["File or scan size limit"] += 1
                    else:
                        total += st.st_size
                        prev = cache.get(key)
                        found[key] = (
                            prev
                            if prev and prev.stamp == stamp(st)
                            else read_one(
                                fd, name, st, keywords, (recheck or {}).get(key)
                            )
                        )
                except OSError:
                    issues["Unreadable or changing entry"] += 1

    try:
        for folder in FOLDERS:
            try:
                fd = os.open(folder, DIR, dir_fd=parent)
                try:
                    if os.fstat(fd).st_dev != dev:
                        raise OSError("different mount")
                    visit(fd, folder, 1)
                finally:
                    os.close(fd)
            except OSError:
                issues["Missing or unsafe folder"] += 1
    finally:
        os.close(parent)
    return found, dict(issues)
