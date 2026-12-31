#!/usr/bin/env python3
"""Build knowledge_base/public/12_erasmus_guide_en.pdf (stdlib only).

Writes a minimal, valid PDF 1.4: standard Type1 font Helvetica / Helvetica-Bold with
WinAnsiEncoding (no embedding), one content stream per page, and a correctly computed
cross-reference table, so pypdf (and any viewer) can extract the text.

Usage: python knowledge_base/_tools/build_sample_pdf.py [--out PATH] [--check]
"""
from __future__ import annotations

import argparse
import sys
import textwrap
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "public" / "12_erasmus_guide_en.pdf"

TITLE = "Erasmus+ Student Mobility Guide"
SUBTITLE = "Hellenic University of Digital Sciences (EPSE) - Department of Informatics"

# (kind, text): kind is "h" (heading) or "p" (paragraph) or "b" (bullet)
CONTENT: list[tuple[str, str]] = [
    ("p", "This guide explains how undergraduate students of the Department of Informatics of the "
          "Hellenic University of Digital Sciences (EPSE) can study abroad for one or two semesters "
          "through the Erasmus+ programme. It is intended for students who are considering an exchange "
          "in the next academic year and summarises eligibility, deadlines, funding and the recognition "
          "of courses. The Greek-language regulations of the Department always prevail in case of doubt."),
    ("h", "1. What Erasmus+ offers"),
    ("p", "Erasmus+ allows you to spend a study period of 3 to 12 months at a partner university in "
          "another programme country without paying tuition fees at the host institution. You remain "
          "registered at EPSE during the mobility, you keep any national benefits you already receive, "
          "and the courses you pass abroad are recognised towards your degree. Each student may take "
          "part in Erasmus+ mobility for up to 12 months per study cycle, including traineeships."),
    ("h", "2. Eligibility"),
    ("b", "You must be a registered undergraduate student of the Department of Informatics."),
    ("b", "You must have completed your first year of studies and passed at least 60 ECTS credits "
          "by the application deadline."),
    ("b", "You need English language knowledge at level B2 or higher, proven by a certificate or by "
          "the language test organised by the Erasmus Office. Some partners also require the local language."),
    ("b", "Students beyond the maximum duration of studies (n+2 years) are not eligible."),
    ("h", "3. Application deadline and documents"),
    ("p", "Applications for the following academic year are submitted electronically through the "
          "Student Portal (Foititologio EPSE) by 15 February. Late applications are considered only if "
          "places remain available after the first selection round. Your application must include:"),
    ("b", "the online application form with up to three preferred partner universities;"),
    ("b", "your transcript of records issued by the Student Portal;"),
    ("b", "a proof of English language level B2 or higher;"),
    ("b", "a short motivation letter (maximum one page) written in English."),
    ("h", "4. Selection criteria"),
    ("p", "The Departmental Erasmus Committee ranks candidates using a weighted score: 50 percent "
          "average grade, 30 percent number of ECTS credits passed relative to the semester of study, "
          "and 20 percent language level. A minimum average grade of 6.0 is required. Results are "
          "announced in March, and selected students are nominated to the host universities by the "
          "Erasmus Office."),
    ("h", "5. Learning Agreement and recognition"),
    ("p", "Before departure you prepare a Learning Agreement together with the Departmental Erasmus "
          "Coordinator. It lists the courses you will attend abroad and the EPSE courses they will "
          "replace. A full semester normally corresponds to 30 ECTS credits. The Learning Agreement must "
          "be signed by you, the Department and the host university before the mobility starts. Changes "
          "are allowed within five weeks from the start of the semester abroad. After your return, the "
          "courses you passed are recognised automatically according to the signed agreement, and the "
          "grades are converted to the Greek 0-10 scale using the conversion table of the Department."),
    ("h", "6. Erasmus+ grant"),
    ("p", "Selected students receive a monthly Erasmus+ grant that depends on the cost of living in "
          "the host country. For the current call the indicative monthly amounts are: Group 1 countries "
          "(for example Denmark, Ireland, Sweden) 600 EUR per month; Group 2 countries (for example "
          "Germany, France, Spain, Italy) 540 EUR per month; Group 3 countries (for example Poland, "
          "Romania, Bulgaria) 490 EUR per month. Students who receive the free meals benefit or who have "
          "fewer opportunities receive a top-up of 250 EUR per month. Typically, 80 percent of the grant "
          "is paid before departure and the remaining 20 percent after the submission of all final documents."),
    ("h", "7. Before you leave"),
    ("b", "Sign the grant agreement with the Erasmus Office at least two weeks before departure."),
    ("b", "Obtain a European Health Insurance Card (EHIC) and, if needed, additional insurance."),
    ("b", "Complete the online language assessment of the European Commission, if requested."),
    ("b", "Inform the Secretariat if your mobility overlaps with an exam period at EPSE."),
    ("h", "8. During and after the mobility"),
    ("p", "Within the first week abroad, send the Certificate of Arrival signed by the host university "
          "to the Erasmus Office. At the end of the mobility you must submit the Certificate of Attendance, "
          "the host Transcript of Records and the online participant report within one month of your return. "
          "Your EPSE course declarations for the semester abroad are handled by the Secretariat according to "
          "your Learning Agreement, so you do not need to declare the replaced courses yourself."),
    ("h", "9. Traineeships abroad"),
    ("p", "Erasmus+ also funds traineeships of 2 to 12 months in companies or research organisations in "
          "another programme country. A traineeship can be recognised as the optional Internship of the "
          "curriculum (10 ECTS) if it meets the requirements of the Internship Office. Applications for "
          "traineeships are accepted throughout the year, at least two months before the planned start date."),
    ("h", "10. Contact"),
    ("p", "Erasmus Office, Department of Informatics, EPSE. Email: erasmus@informatics.example.org. "
          "Telephone: 2105550103. Office hours: Tuesday and Thursday, 10:00-13:00, Building B, ground floor. "
          "For general administrative questions, contact the Secretariat at grammateia@informatics.example.org "
          "or 2105550101. Up-to-date announcements are published on the Student Portal at "
          "https://students.informatics.example.org."),
]

PAGE_W, PAGE_H = 595, 842  # A4 in points
MARGIN_L, MARGIN_T, MARGIN_B = 64, 72, 72
FONT_SIZE, LEADING = 10.5, 14.5
WRAP = 92  # characters per line for 10.5 pt Helvetica on A4 with these margins


def _esc(s: str) -> str:
    s.encode("cp1252")  # raises if not representable in WinAnsi
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def layout() -> list[list[tuple[str, float, str]]]:
    """Return pages as lists of (font, size, text) lines."""
    lines: list[tuple[str, float, str]] = [("F2", 17.0, TITLE), ("F1", 10.5, SUBTITLE), ("F1", 10.5, "")]
    for kind, text in CONTENT:
        if kind == "h":
            lines += [("F1", FONT_SIZE, ""), ("F2", 12.5, text)]
        elif kind == "b":
            wrapped = textwrap.wrap(text, WRAP - 4)
            lines += [("F1", FONT_SIZE, "- " + wrapped[0])] + [("F1", FONT_SIZE, "  " + w) for w in wrapped[1:]]
        else:
            lines += [("F1", FONT_SIZE, w) for w in textwrap.wrap(text, WRAP)]
    per_page = int((PAGE_H - MARGIN_T - MARGIN_B) // LEADING)
    return [lines[i:i + per_page] for i in range(0, len(lines), per_page)]


def build_pdf() -> bytes:
    pages = layout()
    objs: list[bytes] = []  # index i -> object number i+1

    def add(body: bytes) -> int:
        objs.append(body)
        return len(objs)

    catalog = add(b"")  # placeholder, filled later
    pages_obj = add(b"")
    f1 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    f2 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    info = add(b"<< /Title (" + _esc(TITLE).encode("cp1252") + b") /Producer (build_sample_pdf.py) "
               b"/Subject (Fictional sample document for the EPSE secretariat knowledge base) >>")
    page_ids = []
    total = len(pages)
    for n, page in enumerate(pages, start=1):
        y = PAGE_H - MARGIN_T
        ops = ["BT"]
        for font, size, text in page:
            if text:
                ops.append(f"/{font} {size} Tf 1 0 0 1 {MARGIN_L} {y:.1f} Tm ({_esc(text)}) Tj")
            y -= LEADING if size <= 12.5 else LEADING + 6
        ops.append(f"/F1 9 Tf 1 0 0 1 {PAGE_W / 2 - 20:.1f} 40 Tm (Page {n} of {total}) Tj")
        ops.append("ET")
        stream = "\n".join(ops).encode("cp1252")
        content = add(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
        page_ids.append(add(
            f"<< /Type /Page /Parent {pages_obj} 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
            f"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R >> >> /Contents {content} 0 R >>".encode()))
    objs[catalog - 1] = f"<< /Type /Catalog /Pages {pages_obj} 0 R >>".encode()
    kids = " ".join(f"{p} 0 R" for p in page_ids)
    objs[pages_obj - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode()

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_pos = len(out)
    out += f"xref\n0 {len(objs) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objs) + 1} /Root {catalog} 0 R /Info {info} 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n").encode()
    return bytes(out)


def word_count() -> int:
    return sum(len(t.split()) for _, t in CONTENT) + len(TITLE.split()) + len(SUBTITLE.split())


def check(path: Path) -> None:
    data = path.read_bytes()
    assert data.startswith(b"%PDF-"), "missing %PDF- magic"
    xref_pos = int(data.rsplit(b"startxref", 1)[1].split()[0])
    assert data[xref_pos:xref_pos + 4] == b"xref", "startxref does not point at xref"
    print(f"{path}: {len(data)} bytes, {word_count()} words, xref ok")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--check", action="store_true", help="only verify an existing file")
    args = ap.parse_args(argv)
    if not args.check:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(build_pdf())
    check(args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
