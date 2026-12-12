"""Hostile PDF uploads: small files that expand into huge page instructions.

Found in the Phase 4 recheck: a 140 KB PDF of drawing operators took 81 s and 3.7 GB of
memory to extract (the server has 512 MB), and a 50 KB PDF of five million tiny text
fragments ran for more than 5 minutes. pypdf's own decompression-bomb limit (75 MB) let
both through. These build such files by hand and require a fast, clean rejection.
"""

import time
import zlib

import pytest

from app.services import knowledge
from app.services.knowledge import DocumentRejected

FONT = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"


def _pdf(objects: dict[int, bytes]) -> bytes:
    out = bytearray(b"%PDF-1.7\n")
    offsets = {}
    for num in sorted(objects):
        offsets[num] = len(out)
        out += f"{num} 0 obj\n".encode() + objects[num] + b"\nendobj\n"
    start, size = len(out), max(objects) + 1
    out += f"xref\n0 {size}\n0000000000 65535 f \n".encode()
    for n in range(1, size):
        out += (
            f"{offsets[n]:010d} 00000 n \n" if n in offsets else "0000000000 65535 f \n"
        ).encode()
    out += f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode()
    return bytes(out)


def _stream(raw: bytes) -> bytes:
    data = zlib.compress(raw, 9)
    return b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(data) + data + b"\nendstream"


def pdf_with_pages(contents: list[bytes]) -> bytes:
    """One page per content stream, all sharing a Helvetica font."""
    objects = {1: b"<< /Type /Catalog /Pages 2 0 R >>", 3: FONT}
    kids = []
    for i, raw in enumerate(contents):
        page_num, content_num = 10 + 2 * i, 11 + 2 * i
        kids.append(b"%d 0 R" % page_num)
        objects[page_num] = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>" % content_num
        )
        objects[content_num] = _stream(raw)
    objects[2] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(kids), len(kids))
    return _pdf(objects)


def text_page(text: str) -> bytes:
    return b"BT /F1 12 Tf 72 720 Td (" + text.encode() + b") Tj ET"


def drawing_ops(megabytes: float) -> bytes:
    unit = b"0 0 m 1 1 l S\n"
    return unit * int(megabytes * 1_000_000 / len(unit))


def tiny_text_ops(megabytes: float) -> bytes:
    unit = b"(a) Tj "
    return b"BT /F1 1 Tf " + unit * int(megabytes * 1_000_000 / len(unit)) + b"ET"


def _rejected_quickly(data: bytes, limit_s: float = 3.0) -> str:
    assert len(data) < knowledge.MAX_PDF_BYTES  # small file: only its contents are hostile
    start = time.perf_counter()
    with pytest.raises(DocumentRejected) as raised:
        knowledge._extract_pdf(data)
    assert time.perf_counter() - start < limit_s
    return str(raised.value)


def test_a_page_of_drawing_operators_is_rejected_before_parsing():
    message = _rejected_quickly(pdf_with_pages([drawing_ops(70)]))
    assert "too complex" in message


def test_a_page_of_millions_of_text_fragments_is_rejected_before_parsing():
    message = _rejected_quickly(pdf_with_pages([tiny_text_ops(35)]))
    assert "too complex" in message


def test_many_moderately_heavy_pages_hit_the_document_limit():
    pages = [drawing_ops(0.9)] * 12  # each under the page limit, 10.8 MB together
    message = _rejected_quickly(pdf_with_pages(pages))
    assert "too complex" in message


def test_pypdf_ceilings_are_lowered_only_during_extraction(monkeypatch):
    import pypdf

    seen = []
    real = knowledge._extract_pdf_limited

    def spy(data):
        seen.append(pypdf.get_configuration())
        return real(data)

    monkeypatch.setattr(knowledge, "_extract_pdf_limited", spy)
    knowledge._extract_pdf(pdf_with_pages([text_page("hello")]))
    assert seen[0].zlib_maximum_output_length == knowledge.PDF_DECOMPRESS_LIMIT
    assert seen[0].lzw_maximum_output_length == knowledge.PDF_DECOMPRESS_LIMIT
    # Restored afterwards: other code in the process keeps pypdf's defaults.
    assert pypdf.get_configuration().zlib_maximum_output_length > knowledge.PDF_DECOMPRESS_LIMIT


def test_extraction_stops_when_its_time_budget_is_spent(monkeypatch):
    clock = iter([0.0] + [100.0] * 10)
    monkeypatch.setattr(knowledge.time, "monotonic", lambda: next(clock))
    with pytest.raises(DocumentRejected, match="took too long"):
        knowledge._extract_pdf(pdf_with_pages([text_page("one"), text_page("two")]))


def test_ordinary_multi_page_pdfs_still_work():
    data = pdf_with_pages([text_page(f"Runbook page {i} contain the host") for i in range(1, 41)])
    start = time.perf_counter()
    text = knowledge._extract_pdf(data)
    assert time.perf_counter() - start < 3
    assert "Runbook page 1 " in text and "Runbook page 40 " in text
