"""Bounded text comparison inside the two lab folders. Only categories leave this module."""

import hashlib
import re
import secrets
import unicodedata
from itertools import islice

_KEY = secrets.token_bytes(32)
SAMPLE_BYTES = 65536
WORDS = 768
WIDTH = 5
MIN_SHARED = 8
MIN_PERCENT = 40
PREFIX = "Text overlap · "
SECRET = "Possible secret · "
_TERMS = re.compile(r"[^\W_]+", re.UNICODE)
_CONFIG = re.compile(
    r"""(?ix)(?<![a-z0-9])(?P<key>api[-_ ]?key|client[-_ ]?secret|secret[-_ ]?(?:key|access[-_ ]?key)|access[-_ ]?token|auth[-_ ]?token|refresh[-_ ]?token|password|passwd|pwd|token)"""
    r"""["']?[ \t]{0,16}[:=][ \t]{0,16}["']?(?P<value>[^\s"',;<>}{]{8,256})"""
)
_BEARER = re.compile(
    r"(?i)\bauthorization[ \t]{0,8}:[ \t]{0,8}bearer[ \t]{1,8}([a-z0-9._~+/=-]{12,256})"
)
_IGNORED = (
    "redacted",
    "changeme",
    "placeholder",
    "your_",
    "your-",
    "yourkey",
    "example",
    "os.getenv",
    "os.environ",
    "process.env",
    "getenv(",
    "replace_",
    "vault://",
    "********",
    "xxxxxxxx",
    "password",
    "some-token",
)


def plausible(value):
    return (
        len(set(value)) >= 4
        and not value.startswith(("$", "%", "*"))
        and not value.casefold().startswith(_IGNORED)
    )


def categories(text):
    found = set()
    for match in _CONFIG.finditer(text):
        if not plausible(match["value"]):
            continue
        name = match["key"].lower()
        if name.startswith(("pass", "pwd")):
            found.add("Password assignment")
        elif "token" in name:
            found.add("Token assignment")
        else:
            found.add("API key or client secret")
    if any(plausible(m.group(1)) for m in _BEARER.finditer(text)):
        found.add("Bearer header")
    return [SECRET + cat for cat in sorted(found)]


def indications(reasons):
    return tuple(
        x for x in reasons if x.startswith(SECRET) or x == "Private key header"
    )


def fingerprints(raw):
    if not raw or b"\x00" in raw:
        return frozenset(), False
    try:
        # A partial final character at the sample boundary is not a decoding failure.
        text = raw[:SAMPLE_BYTES].decode(
            "utf-8-sig", "ignore" if len(raw) > SAMPLE_BYTES else "strict"
        )
    except UnicodeError:
        return frozenset(), False
    tokens = list(
        islice(
            _TERMS.finditer(unicodedata.normalize("NFKC", text).casefold()), WORDS + 1
        )
    )
    limited = len(tokens) > WORDS or len(raw) > SAMPLE_BYTES
    words = [t.group() for t in tokens[:WORDS]]
    return frozenset(
        hashlib.blake2b(
            " ".join(words[i : i + WIDTH]).encode(), key=_KEY, digest_size=12
        ).digest()
        for i in range(len(words) - WIDTH + 1)
    ), limited


def overlaps(found, origins, sensitive):
    # Compare the two scopes independently. An exact copy takes priority over an excerpt.
    sources = {"SIMULATED": [], "SANDBOX": []}
    for path in sorted(found):
        sample = found[path]
        if path.startswith("protected/") and sample.classification in sensitive:
            sources[origins[path]].append(sample)
    results = {}
    for path, item in found.items():
        if not path.startswith("external/") or len(item.features) < MIN_SHARED:
            continue
        pool = sources[origins[path]]
        if any(src.digest == item.digest for src in pool):
            continue
        best = None
        for src in pool:
            smaller = min(len(src.features), len(item.features))
            if smaller < MIN_SHARED:
                continue
            shared = len(src.features & item.features)
            percent = (100 * shared) // smaller
            if shared >= MIN_SHARED and percent >= MIN_PERCENT:
                candidate = (
                    shared,
                    percent,
                    smaller,
                    src.digest,
                    src.limited or item.limited,
                )
                if not best or candidate > best:
                    best = candidate
        if best:
            shared, percent, smaller, digest, limited = best
            results[path] = (
                f"{PREFIX}{shared}/{smaller} distinct 5-word groups ({percent}% of smaller sample)"
                f" · protected SHA-256 {digest[:16]}"
                + (" · limited sample" if limited else "")
            )
    return results
