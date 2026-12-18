"""Bounded OOXML and PDF text extraction with a bundled offline reader."""

import io
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from xml.parsers import expat

LIMIT = 2 * 1024 * 1024


def office(raw, kind):
    if raw.count(b"PK\x01\x02") > 512:
        raise ValueError
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        if len(infos) > 512 or len(set(i.filename for i in infos)) != len(infos):
            raise ValueError
        if kind == "docx":
            targets = [
                i
                for i in infos
                if re.fullmatch(
                    r"word/(?:document|header\d*|footer\d*|comments|endnotes|footnotes)\.xml",
                    i.filename,
                )
            ]
            if "word/document.xml" not in z.namelist():
                raise ValueError
        else:
            targets = [
                i
                for i in infos
                if re.fullmatch(
                    r"xl/(?:sharedStrings|worksheets/sheet\d+)\.xml", i.filename
                )
            ]
            if not any("worksheets/" in i.filename for i in targets):
                raise ValueError
        if not targets or sum(i.file_size for i in targets) > 4 * LIMIT:
            raise ValueError
        chunks = []
        size = count = depth = 0

        def push(s):
            nonlocal size, count
            count += 1
            size += len(s)
            if size > LIMIT or count > 160000:
                raise ValueError
            chunks.append(s)

        def deny(*_):
            raise ValueError

        def start(tag, attrs):
            nonlocal depth
            depth += 1
            if depth > 120:
                raise ValueError

        def end(tag):
            nonlocal depth
            depth -= 1
            if tag.split(":")[-1] in ("p", "si", "c", "row", "br", "tab"):
                push("\n")

        for i in targets:
            if i.flag_bits & 1 or i.compress_type not in (0, 8):
                raise ValueError
            p = expat.ParserCreate()
            p.StartDoctypeDeclHandler = p.EntityDeclHandler = (
                p.ExternalEntityRefHandler
            ) = deny
            p.CharacterDataHandler = push
            p.StartElementHandler = start
            p.EndElementHandler = end
            p.Parse(z.read(i), True)
            push("\n")
    return "".join(chunks).encode("utf-8")


def poppler(raw):
    # A clean short-lived process sets hard limits before exec. No user filename is passed.
    if not Path("/usr/bin/pdftotext").is_file():
        raise ValueError
    opts = dict(user=65534, group=65534, extra_groups=[]) if os.geteuid() == 0 else {}
    child = subprocess.Popen(
        [
            "/usr/bin/python3" if opts else sys.executable,
            "-I",
            "-B",
            "-c",
            "import resource as r,os\n"
            "r.setrlimit(r.RLIMIT_AS,(192<<20,192<<20))\n"
            "r.setrlimit(r.RLIMIT_CPU,(3,3))\n"
            "r.setrlimit(r.RLIMIT_FSIZE,(2097152,2097152))\n"
            "os.execv('/usr/bin/pdftotext',['pdftotext','-q','-f','1','-l','30','-enc','UTF-8','-','-'])",
        ],
        cwd="/",
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"},
        **opts,
    )
    # Bound stdout without leaving plaintext files on disk.
    import selectors
    import time

    out = bytearray()
    try:
        with selectors.DefaultSelector() as s:
            s.register(child.stdin, selectors.EVENT_WRITE)
            s.register(child.stdout, selectors.EVENT_READ)
            end = time.monotonic() + 5
            pos = 0
            while time.monotonic() < end:
                for event, _ in s.select(0.12):
                    if event.fileobj is child.stdin:
                        pos += os.write(child.stdin.fileno(), raw[pos : pos + 4096])
                        if pos >= len(raw):
                            s.unregister(child.stdin)
                            child.stdin.close()
                    else:
                        block = os.read(child.stdout.fileno(), 16384)
                        if not block:
                            if child.wait(timeout=0.5) or not out.strip():
                                raise ValueError
                            return bytes(out)
                        out += block
                        if len(out) > LIMIT:
                            raise ValueError
            raise ValueError
    finally:
        if child.poll() is None:
            child.kill()
        child.wait()
        child.stdin.close()
        child.stdout.close()


def bundled(raw, code=""):
    import pkgutil

    payload = pkgutil.get_data(__package__, "pdfengine.zip")
    task = pkgutil.get_data(__package__, "pdf_task.py").decode()
    fd = os.memfd_create("vsx-pdf-library", os.MFD_CLOEXEC)
    try:
        os.fchmod(fd, 0o444)
        if os.write(fd, payload) != len(payload):
            raise ValueError
        os.lseek(fd, 0, 0)
        p = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", task, str(fd), code],
            input=raw,
            cwd="/",
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            pass_fds=(fd,),
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"},
            timeout=8,
        )
        if p.returncode or not p.stdout.strip():
            raise ValueError("No PDF text or unsupported PDF")
        return p.stdout
    finally:
        os.close(fd)


def pdf(raw):
    if Path("/usr/bin/pdftotext").is_file():
        try:
            return poppler(raw)
        except Exception:
            pass
    return bundled(raw)


def extract(raw, name):
    kind = Path(name).suffix.casefold().lstrip(".")
    if raw.startswith(b"%PDF-"):
        kind = "pdf"
    if kind not in ("pdf", "docx", "xlsx"):
        return raw, None
    try:
        content = pdf(raw) if kind == "pdf" else office(raw, kind)
        if not content.strip():
            raise ValueError
        return content, (
            "PDF text · first 30 pages" if kind == "pdf" else kind.upper() + " text"
        )
    except Exception:
        return None, kind.upper() + " unavailable or unsupported · hash only"
