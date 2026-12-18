"""Bounded, category-only discovery and additional in-memory document samples."""

import hashlib
import math
import re
import unicodedata
from collections import Counter, deque
from itertools import islice

from . import detection15 as d

RULES = (
    (
        "RESTRICTED",
        "Government ID field",
        r"""\b(?:passport(?:[ _-]?(?:number|no|id))?|national[ _-]?id|tax[ _-]?id|pan(?:[ _-]?number)?|aadhaar)\b["']?[ \t]{0,8}[:=][ \t]{0,8}["']?[A-Za-z0-9][A-Za-z0-9 -]{5,24}""",
    ),
    (
        "RESTRICTED",
        "Bank reference field",
        r"""\b(?:iban|bank[ _-]?account|account[ _-]?(?:number|no)|routing[ _-]?number)\b["']?[ \t]{0,8}[:=][ \t]{0,8}["']?[A-Z0-9][A-Z0-9 -]{5,36}""",
    ),
    (
        "CONFIDENTIAL",
        "Birth date field",
        r"""\b(?:dob|date[ _-]?of[ _-]?birth|birth[ _-]?date)\b["']?[ \t]{0,8}[:=][ \t]{0,8}["']?\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}\b""",
    ),
    (
        "CONFIDENTIAL",
        "Phone field",
        r"""\b(?:mobile|phone|telephone)(?:[ _-]?(?:number|no))?\b["']?[ \t]{0,8}[:=][ \t]{0,8}["']?\+?\d[ \t().\d-]{6,22}\d\b""",
    ),
    (
        "RESTRICTED",
        "Patient reference field",
        r"""\b(?:patient[ _-]?(?:id|number)|medical[ _-]?record[ _-]?id)\b["']?[ \t]{0,8}[:=][ \t]{0,8}["']?[A-Za-z0-9-]{4,42}""",
    ),
)
COMPILED = [
    (level, name, re.compile(pattern, re.I | re.ASCII))
    for level, name, pattern in RULES
]


def fields(text):
    return [(level, name) for level, name, rule in COMPILED if rule.search(text)]


def entropy(raw):
    chunk = raw[:32768]
    if len(chunk) < 2048:
        return None
    return round(
        -sum(
            (count / len(chunk)) * math.log2(count / len(chunk))
            for count in Counter(chunk).values()
        ),
        3,
    )


def windows(raw, limited):
    if not limited or not raw:
        return ()
    start = max(0, len(raw) // 2 - 4096)
    parts = (raw[start : start + 8192], raw[-16384:])
    result = []
    for i, part in enumerate(parts):
        terms = d._TERMS.finditer(
            unicodedata.normalize("NFKC", part.decode("utf-8", "ignore")).casefold()
        )
        subset = deque(terms, maxlen=d.WORDS) if i else islice(terms, d.WORDS)
        tokens = [m.group() for m in subset]
        keyset = frozenset(
            hashlib.blake2b(
                " ".join(tokens[j : j + d.WIDTH]).encode(), key=d._KEY, digest_size=12
            ).digest()
            for j in range(len(tokens) - d.WIDTH + 1)
        )
        result.append(keyset)
    return tuple(result)


def expanded(found, origins, sensitive):
    prior = d.overlaps(found, origins, sensitive)
    sources = {"SANDBOX": [], "SIMULATED": []}
    for p, src in sorted(found.items()):
        if (
            p.startswith("protected/")
            and src.classification in sensitive
            and (src.features or any(src.blocks))
        ):
            sources[origins[p]].append(src)
    for path, item in found.items():
        if (
            path in prior
            or not path.startswith("external/")
            or not (item.features or any(item.blocks))
        ):
            continue
        pool = sources[origins[path]]
        if any(s.digest == item.digest for s in pool):
            continue
        best = None
        for src in pool:
            if not (src.blocks or item.blocks):
                continue
            for i, a in enumerate((src.features, *src.blocks)):
                for j, b in enumerate((item.features, *item.blocks)):
                    if not i and not j:
                        continue
                    smaller = min(len(a), len(b))
                    if smaller < d.MIN_SHARED:
                        continue
                    shared = len(a & b)
                    percent = 100 * shared // smaller
                    if shared >= d.MIN_SHARED and percent >= d.MIN_PERCENT:
                        candidate = (shared, percent, smaller, src.digest, -i, -j)
                        if not best or candidate > best:
                            best = candidate
        if best:
            shared, percent, smaller, digest, i, j = best
            names = ("start", "middle", "end")
            prior[path] = (
                f"{d.PREFIX}{shared}/{smaller} distinct 5-word groups ({percent}% of smaller sample)"
                f" · protected SHA-256 {digest[:16]} · protected {names[-i]} / external {names[-j]}"
            )
    return prior


def categories(reasons):
    tags = []
    for item in reasons:
        if item.startswith(d.SECRET) or item == "Private key header":
            tags.append("Secrets")
        elif item.startswith(d.PREFIX):
            tags.append("Shared text")
        elif item in ("Government ID field", "Birth date field"):
            tags.append("Identity")
        elif item in ("Email pattern", "Phone field"):
            tags.append("Contact")
        elif item in ("Bank reference field", "Luhn-valid number pattern"):
            tags.append("Financial")
        elif item == "Patient reference field":
            tags.append("Health")
        elif item == "HR or financial term":
            tags.append("HR / finance")
        elif item == "Custom keyword matched":
            tags.append("Policy")
        elif item.startswith("Explicit "):
            tags.append("Label")
    return sorted(set(tags))
