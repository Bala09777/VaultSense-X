"""Standalone VaultSense recovery utility. Requires Python 3.10+ and cryptography.
Verify one .vsxb file, optionally restore into a new private folder. Never overwrites source files.
"""

import argparse
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import struct
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"VSX-B11\x01"
MAX = 4 * 1024 * 1024
TOTAL = 64 * 1024 * 1024


def key(secret, salt):
    if not isinstance(secret, str) or not 14 <= len(secret.strip()) <= 256:
        raise ValueError("Use a strong passphrase of 14–256 characters.")
    return AESGCM(
        Scrypt(salt=salt, length=32, n=32768, r=8, p=1).derive(secret.encode())
    )


def block(stream, n):
    b = stream.read(n)
    if len(b) != n:
        raise ValueError("Incomplete bundle")
    return b


def emit(stream, manifest, collect, secret):
    salt = secrets.token_bytes(16)
    header = MAGIC + salt
    cipher = key(secret, salt)
    stream.write(header)
    meta = json.dumps(manifest, ensure_ascii=True, separators=(",", ":")).encode()
    if not 1 <= len(manifest) <= 300 or len(meta) > 1 << 20:
        raise ValueError("Manifest exceeds bundle limits")
    data = cipher.encrypt(bytes(12), meta, header)
    stream.write(struct.pack(">I", len(data)))
    stream.write(data)
    for i, row in enumerate(manifest, 1):
        raw = collect(row)
        if hashlib.sha256(raw).hexdigest() != row["digest"]:
            raise ValueError("Version changed")
        stream.write(
            cipher.encrypt(i.to_bytes(12, "big"), raw, header + row["digest"].encode())
        )
    stream.flush()
    os.fsync(stream.fileno())


def read_archive(stream, secret, save=None):
    if block(stream, len(MAGIC)) != MAGIC:
        raise ValueError("Not a VaultSense 1.1 bundle")
    salt = block(stream, 16)
    cipher = key(secret, salt)
    n = int.from_bytes(block(stream, 4), "big")
    if n > 1048592:
        raise ValueError("Invalid manifest")
    try:
        rows = json.loads(cipher.decrypt(bytes(12), block(stream, n), MAGIC + salt))
        if not isinstance(rows, list) or not 1 <= len(rows) <= 300:
            raise ValueError("Check archive count")
        total = 0
        for i, row in enumerate(rows, 1):
            size = row["size"]
            digest = row["digest"]
            if (
                not isinstance(size, int)
                or not 0 <= size <= MAX
                or not re.fullmatch("[0-9a-f]{64}", digest)
            ):
                raise ValueError("Bad file data")
            total += size
            if total > TOTAL:
                raise ValueError("Archive size exceeds limit")
            raw = cipher.decrypt(
                i.to_bytes(12, "big"),
                block(stream, size + 16),
                MAGIC + salt + digest.encode(),
            )
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("Hash mismatch")
            if save is not None:
                save(i, row, raw)
        if stream.read(1):
            raise ValueError("Unexpected content after bundle")
        return rows
    except (KeyError, InvalidTag, TypeError, OverflowError, json.JSONDecodeError) as e:
        raise ValueError("Wrong passphrase or damaged archive") from e


def output(parent, rows, read):
    """Flatten paths, index restored names and verify every byte before publishing."""
    folder = Path(tempfile.mkdtemp(prefix="restored-", dir=parent))
    try:
        index = []

        def save(i, row, raw):
            name = re.sub(r"[^A-Za-z0-9_.-]", "_", row["path"].split("/")[-1])[:96]
            target = folder / f"{i:03d}-{name}"
            with target.open("xb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            if hashlib.sha256(target.read_bytes()).hexdigest() != row["digest"]:
                raise ValueError("Restored hash mismatch")
            index.append(
                dict(original=row["path"], restored=target.name, sha256=row["digest"])
            )

        read(save)
        if not index or len(index) != len(rows):
            raise ValueError("Missing items in recovery set")
        with (folder / "inventory.json").open("x", encoding="utf-8") as f:
            json.dump(index, f, indent=2)
        return folder
    except BaseException:
        # Only this new staging folder contains our partial output.
        shutil.rmtree(folder, ignore_errors=True)
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle", type=Path)
    p.add_argument("--restore-to", type=Path, help="An existing private directory")
    args = p.parse_args()
    os.umask(0o077)
    if not args.bundle.is_file() or args.bundle.is_symlink():
        p.error("Expected a regular bundle")
    with args.bundle.open("rb") as f:
        secret = getpass.getpass("Bundle passphrase: ")
        items = read_archive(f, secret)
        print("Verified files:", len(items))
        if args.restore_to:
            if not args.restore_to.is_dir() or args.restore_to.is_symlink():
                p.error("Select an existing private directory")
            f.seek(0)
            out = output(
                args.restore_to, items, lambda save: read_archive(f, secret, save)
            )
            print("Recovered copies:", out)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as e:
        raise SystemExit(str(e)) from None
