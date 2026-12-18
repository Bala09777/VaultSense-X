"""Explicit, read-only inspection of a single review folder on eligible local removable media."""

import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
from pathlib import Path

from . import guard, scanner, secure, signals, store


def volumes(m):
    cmd = "/usr/bin/lsblk"
    if not Path(cmd).is_file():
        raise OSError("Inventory unavailable")
    data = subprocess.run(
        [
            cmd,
            "--json",
            "--output",
            "NAME,TYPE,RM,TRAN,MODEL,SERIAL,MAJ:MIN,MOUNTPOINTS",
        ],
        capture_output=True,
        timeout=4,
        env={"PATH": "/usr/bin:/bin", "LANG": "C"},
        check=True,
    )
    if len(data.stdout) > 1 << 20:
        raise ValueError("Inventory too large")
    units = []
    for dev in json.loads(data.stdout)["blockdevices"]:
        if dev.get("type") != "disk" or not (
            dev.get("tran") == "usb" or dev.get("rm") in (True, 1, "1")
        ):
            continue
        name = str(dev.get("name") or "")[:32]
        model = str(dev.get("model") or "Unknown").strip()[:48]
        serial = str(dev.get("serial") or "").strip()
        if not re.fullmatch("[a-zA-Z0-9_-]{1,32}", name):
            continue
        key = (
            hmac.digest(
                secure.key(m.path, "usb"), secure.encode([model, serial]), "sha256"
            ).hex()
            if serial
            else ""
        )
        mounts = []
        for part in [dev] + dev.get("children", []):
            if part.get("type") not in ("disk", "part"):
                continue
            for point in part.get("mountpoints") or []:
                if point:
                    mounts.append((point, part.get("maj:min", "")))
        units.append(dict(name=name, model=model, key=key, mounts=mounts))
    return units[:24]


def eligible_mount(root, number):
    if not root.is_absolute() or not any(
        root.is_relative_to(x) for x in ("/media", "/mnt", "/run/media")
    ):
        return False
    if root.resolve(strict=True) != root or not root.is_mount():
        return False
    s = root.stat().st_dev
    return number == f"{os.major(s)}:{os.minor(s)}"


def compare_folder(m, c, root, number, label, cache):
    # Reading is restricted to the direct children of a purpose-specific folder.
    if not eligible_mount(root, number):
        return "Unsupported mount", 0, 0, 0
    parent = os.open(root, scanner.DIR)
    skipped = examined = hits = total = 0
    try:
        st = os.fstat(parent).st_dev
        if f"{os.major(st)}:{os.minor(st)}" != number:
            raise OSError("Mount changed")
        try:
            folder = os.open("VaultSense-Review", scanner.DIR, dir_fd=parent)
        except FileNotFoundError:
            return "Review folder absent", 0, 0, 0
        try:
            if os.fstat(folder).st_dev != st:
                raise OSError("Nested filesystem")
            with os.scandir(folder) as it:
                for num, entry in enumerate(it):
                    if num >= 80:
                        skipped += 1
                        break
                    try:
                        s = entry.stat(follow_symlinks=False)
                        if (
                            not stat.S_ISREG(s.st_mode)
                            or s.st_nlink != 1
                            or s.st_dev != st
                            or s.st_size > scanner.MAX_FILE
                            or total + s.st_size > 16 << 20
                        ):
                            skipped += 1
                            continue
                        total += s.st_size
                        pos = (
                            label,
                            number,
                            scanner.stamp(s),
                            hashlib.sha256(os.fsencode(entry.name)).hexdigest(),
                        )
                        sig = m.guard_scans.get(pos)
                        if not sig:
                            sig = hashlib.sha256(
                                scanner.read_bytes(folder, entry.name, s)
                            ).hexdigest()
                        cache[pos] = sig
                        examined += 1
                        if signals.match(c, m.endpoint, sig):
                            hits += 1
                            hint = label + " · " + sig[:14]
                            guard.warn(
                                c,
                                "USB match",
                                [label, sig],
                                "Sensitive content on reviewed media",
                                hint,
                                "Compare approval history and the original document. Identical content does not establish transfer direction.",
                            )
                    except OSError:
                        skipped += 1
        finally:
            os.close(folder)
    finally:
        os.close(parent)
    return ("Partial" if skipped else "Reviewed"), examined, hits, skipped


def check(m, c, devices=None):
    if devices is None:
        devices = volumes(m)
    out = []
    cache = {}
    enabled = guard.prefs(c)["usb"]
    for x in devices:
        fp = x["key"]
        registered = (
            c.execute("SELECT state FROM v11_usb WHERE fingerprint=?", (fp,)).fetchone()
            if fp
            else None
        )
        status = (
            registered[0] if registered else ("UNREVIEWED" if fp else "UNIDENTIFIED")
        )
        label = (
            x["name"]
            + " · "
            + x["model"]
            + " · "
            + (fp[:10] if fp else "No stable serial")
        )
        if status != "APPROVED":
            guard.warn(
                c,
                "Media",
                [fp or label, status],
                "Removable device needs review",
                label,
                "Validate device ownership with the administrator. Classification here cannot block operating-system access.",
                "HIGH" if status == "REVOKED" else "MEDIUM",
            )
        checks = []
        for point, number in x["mounts"][:4] if enabled else []:
            try:
                result, n, h, skip = compare_folder(
                    m, c, Path(point), number, label, cache
                )
                checks.append(f"{result} · {n} checked · {h} matched · {skip} skipped")
            except (OSError, ValueError, RuntimeError):
                checks.append("Review unavailable")
        out.append(
            dict(
                key=fp,
                name=x["name"],
                model=x["model"],
                state=status,
                results=checks or (["Unmounted"] if enabled else ["Folder review off"]),
            )
        )
    m.guard_usb = out
    m.guard_scans = cache


def record(m, c, fp, decision):
    if (
        not isinstance(fp, str)
        or not re.fullmatch("[a-f0-9]{64}", fp)
        or decision not in ("APPROVED", "REVOKED")
    ):
        raise ValueError("Select a device with a stable identifier")
    item = next((x for x in volumes(m) if x["key"] == fp), None)
    if not item:
        raise ValueError("Device changed or disconnected")
    c.execute(
        "INSERT OR REPLACE INTO v11_usb VALUES(?,?,?,?)",
        (fp, item["model"], decision, store.now()),
    )
    store.audit(c, "USB_" + decision, fp[:12])
