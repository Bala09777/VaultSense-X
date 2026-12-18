"""Bounded offline worker. Invoked in a child process with a trusted, bundled engine."""

import io
import os
import re
import resource
import sys


def label_page(code, width, height):
    from pypdf import PdfReader

    # Visible document ID in the footer and diagonal on every page.
    size = max(8, min(25, int(width / 22)))
    ops = (
        f"q BT /F1 8 Tf 0.13 0.38 0.35 rg 14 11 Td (VAULTSENSE  /  {code}) Tj ET Q\n"
        f"q /Alpha gs BT /F1 {size} Tf 0.07 0.38 0.33 rg 0.866 0.5 -0.5 0.866 {width * 0.16:.2f} {height * 0.36:.2f} Tm ({code}) Tj ET Q\n"
    ).encode()
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 4 0 R >> /ExtGState << /Alpha << /Type /ExtGState /ca 0.16 >> >> >> /Contents 5 0 R >>"
        % (width, height),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
        b"<< /Length %d >>\nstream\n" % len(ops) + ops + b"endstream",
    ]
    raw = b"%PDF-1.4\n"
    ofs = []
    for index, obj in enumerate(objs, 1):
        ofs.append(len(raw))
        raw += b"%d 0 obj\n" % index + obj + b"\nendobj\n"
    last = len(raw)
    raw += b"xref\n0 6\n0000000000 65535 f \n"
    for i in ofs:
        raw += b"%010d 00000 n \n" % i
    raw += b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % last
    return PdfReader(io.BytesIO(raw)).pages[0]


def main():
    resource.setrlimit(resource.RLIMIT_AS, (232 << 20, 232 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    sys.path.insert(0, "/proc/self/fd/" + str(int(sys.argv[1])))
    from pypdf import PdfReader, PdfWriter

    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
    payload = sys.stdin.buffer.read((4 << 20) + 1)
    if len(payload) > (4 << 20) or not payload.startswith(b"%PDF"):
        return 1
    reader = PdfReader(io.BytesIO(payload))
    if reader.is_encrypted:
        return 1
    stamp = sys.argv[2]
    if stamp:
        if (
            not re.fullmatch(r"VSX-[A-F0-9]{16}", stamp)
            or not 1 <= len(reader.pages) <= 30
        ):
            return 1
        writer = PdfWriter()
        for page in reader.pages:
            if page.rotation:
                page.transfer_rotation_to_content()
            w, h = float(page.mediabox.width), float(page.mediabox.height)
            if not (140 <= w <= 4000 and 150 <= h <= 4000):
                return 1
            page.merge_page(label_page(stamp, w, h), over=True)
            writer.add_page(
                page, excluded_keys=("/AA", "/Annots", "/OpenAction", "/JavaScript")
            )
        stream = io.BytesIO()
        writer.write(stream)
        out = stream.getvalue()
        if len(out) > (4 << 20):
            return 1
        check = PdfReader(io.BytesIO(out))
        if not all(stamp in (p.extract_text() or "") for p in check.pages):
            return 1
    else:
        text = bytearray()
        for idx, page in enumerate(reader.pages):
            if idx >= 30:
                break
            text.extend((page.extract_text() or "").encode("utf-8", "replace") + b"\n")
            if len(text) > 2 << 20:
                return 1
        if not text.strip():
            return 1
        out = bytes(text)
    sys.stdout.buffer.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
