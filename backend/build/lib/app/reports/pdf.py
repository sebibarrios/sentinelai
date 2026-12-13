"""Render a stored report version to PDF (fpdf2, bundled DejaVu fonts for full Unicode).

Everything comes from the stored version's content, so the PDF matches what was reviewed;
each page's footer carries the version and the start of its SHA-256 content hash. The
three kinds of content are visually separate: verified evidence (green), AI interpretation
(periwinkle) and the analyst's own text (plain). Text is drawn as plain text, never interpreted
as markup, and control and bidirectional-override characters are removed so a log value
can't make the document display something other than what's stored.
"""

import re
from pathlib import Path
from typing import Any

from fpdf import FPDF, XPos, YPos
from fpdf.enums import WrapMode

FONTS = Path(__file__).parent / "fonts"
INK = (15, 23, 42)
MUTED = (100, 116, 139)
RULE = (203, 213, 225)
# The app's light-theme colors, so the PDF reads the same way as the screen.
VERIFIED = (36, 112, 95)  # --verified
AI = (58, 95, 196)  # --accent, used for AI-proposed content
ANALYST = (22, 32, 51)  # --fg: the analyst's own words are plain

# C0/C1 controls (except tab and newline), zero-width characters and bidi overrides.
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁠-⁤⁦-⁩﻿]")


def clean(value: Any) -> str:
    if value is None:
        return ""
    return _UNSAFE.sub("", str(value)).replace("\t", "    ")


def _when(iso: str | None) -> str:
    return iso.replace("T", " ").replace("Z", " UTC") if iso else "—"


class ReportPDF(FPDF):
    def __init__(self, content: dict[str, Any], sha256: str):
        super().__init__(format="Letter", unit="mm")
        self.content = content
        self.sha256 = sha256
        inc = content.get("incident", {})
        self.reference = clean(inc.get("reference"))
        self.version = content.get("version")
        self.add_font("Sans", "", FONTS / "DejaVuSans.ttf")
        self.add_font("Sans", "B", FONTS / "DejaVuSans-Bold.ttf")
        self.add_font("Mono", "", FONTS / "DejaVuSansMono.ttf")
        self.set_margins(18, 16, 18)
        self.set_auto_page_break(True, margin=18)
        self.set_title(f"{self.reference} incident report v{self.version}")
        self.set_author("SentinelAI")
        self.set_subject(clean(inc.get("title"))[:200])
        self.set_creator("SentinelAI")

    # --- page furniture ---------------------------------------------------------------

    def header(self) -> None:
        self.set_font("Sans", "", 8)
        self.set_text_color(*MUTED)
        self.cell(0, 5, "SentinelAI · Incident report", new_x=XPos.LMARGIN, new_y=YPos.TOP)
        self.cell(0, 5, f"{self.reference} · version {self.version}", align="R")
        self.ln(8)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Sans", "", 7)
        self.set_text_color(*MUTED)
        self.cell(
            0,
            4,
            f"{self.reference} · report v{self.version} · SHA-256 {self.sha256[:16]}… · "
            "rendered from the stored version",
            new_x=XPos.LMARGIN,
            new_y=YPos.TOP,
        )
        self.cell(0, 4, f"Page {self.page_no()} of {{nb}}", align="R")

    # --- building blocks ------------------------------------------------------------------

    def para(
        self,
        value: Any,
        size: float = 10,
        bold: bool = False,
        color=INK,
        mono=False,
        height: float | None = None,
    ) -> None:
        self.set_font("Mono" if mono else "Sans", "" if mono or not bold else "B", size)
        self.set_text_color(*color)
        self.multi_cell(
            0,
            height or size * 0.5,
            clean(value),
            align="L",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            # Break long unbroken values (hashes, encoded commands) instead of overflowing.
            wrapmode=WrapMode.CHAR if mono else WrapMode.WORD,
        )

    def label_value(self, label: str, value: Any) -> None:
        self.set_font("Sans", "B", 9)
        self.set_text_color(*MUTED)
        self.cell(34, 5, label)
        self.set_font("Sans", "", 9)
        self.set_text_color(*INK)
        self.multi_cell(0, 5, clean(value) or "—", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def band(self, title: str, subtitle: str, color) -> None:
        if self.will_page_break(30):
            self.add_page()
        self.ln(4)
        y = self.get_y()
        self.set_fill_color(*color)
        self.rect(self.l_margin, y, 2, 11, style="F")
        self.set_x(self.l_margin + 5)
        self.set_font("Sans", "B", 12)
        self.set_text_color(*color)
        self.cell(0, 6, title, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_x(self.l_margin + 5)
        self.set_font("Sans", "", 8)
        self.set_text_color(*MUTED)
        self.cell(0, 5, subtitle, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(3)

    def subheading(self, value: str) -> None:
        if self.will_page_break(16):
            self.add_page()
        self.ln(2)
        self.para(value, size=10.5, bold=True)
        self.set_draw_color(*RULE)
        self.line(self.l_margin, self.get_y() + 0.5, self.w - self.r_margin, self.get_y() + 0.5)
        self.ln(2.5)

    def bullet(self, value: Any, color=INK) -> None:
        self.set_font("Sans", "", 9.5)
        self.set_text_color(*color)
        self.cell(5, 5, "•")
        self.multi_cell(0, 5, clean(value), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _title_block(pdf: ReportPDF, c: dict[str, Any]) -> None:
    inc = c.get("incident", {})
    pdf.para(f"{inc.get('reference', '')} · {inc.get('title', '')}", size=16, bold=True, height=8)
    pdf.ln(2)
    pdf.label_value("Severity", (inc.get("severity") or "").capitalize())
    pdf.label_value("Status", (inc.get("status") or "").capitalize())
    pdf.label_value("Opened", _when(inc.get("opened_at")))
    if inc.get("closed_at"):
        pdf.label_value("Closed", _when(inc.get("closed_at")))
    pdf.label_value("Assignee", inc.get("assignee") or "Unassigned")
    gen = c.get("generated", {})
    pdf.label_value(
        "Report", f"Version {c.get('version')}, {_when(gen.get('at'))}, by {gen.get('by', '')}"
    )
    pdf.label_value("SHA-256", pdf.sha256)
    if inc.get("description"):
        pdf.subheading("Summary")
        pdf.para(inc["description"], size=9.5)


def _analyst(pdf: ReportPDF, c: dict[str, Any]) -> None:
    a = c.get("analyst", {})
    pdf.band("Analyst conclusion", f"Written by {a.get('author', 'the analyst')}", ANALYST)
    pdf.para(a.get("conclusion") or "No conclusion recorded.", size=10)
    if a.get("remediation"):
        pdf.subheading("Remediation steps")
        for i, step in enumerate(a["remediation"], start=1):
            pdf.set_font("Sans", "B", 9.5)
            pdf.set_text_color(*ANALYST)
            pdf.cell(7, 5, f"{i}.")
            pdf.set_font("Sans", "", 9.5)
            pdf.set_text_color(*INK)
            pdf.multi_cell(0, 5, clean(step), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _verified(pdf: ReportPDF, c: dict[str, Any]) -> None:
    v = c.get("verified", {})
    pdf.band(
        "Verified evidence",
        "From detection rules and log data. No AI was involved in this section.",
        VERIFIED,
    )
    pdf.subheading(f"Alerts ({len(v.get('alerts', []))})")
    if not v.get("alerts"):
        pdf.para("No alerts are linked to this investigation.", size=9.5, color=MUTED)
    for a in v.get("alerts", []):
        pdf.para(f"{a.get('rule_id')} · {a.get('title')}", size=9.5, bold=True)
        pdf.para(
            f"{a.get('rule_name')} · {str(a.get('severity', '')).capitalize()} severity · "
            f"{a.get('event_count')} event{'' if a.get('event_count') == 1 else 's'} · "
            f"{_when(a.get('first_seen'))} to "
            f"{_when(a.get('last_seen'))}",
            size=8.5,
            color=MUTED,
        )
        pdf.ln(1.5)

    if v.get("techniques"):
        pdf.subheading("MITRE ATT&CK techniques (from detection rules)")
        for t in v["techniques"]:
            pdf.bullet(
                f"{t['id']} {t['name']} · {', '.join(t.get('tactics', []))} · "
                f"rule {', '.join(t.get('rules', []))}"
            )

    entities = v.get("entities", {})
    labels = {
        "accounts": "Accounts",
        "hosts": "Hosts",
        "source_ips": "Source IPs",
        "destinations": "Destinations",
        "domains": "Domains",
    }
    if any(entities.get(k) for k in labels):
        pdf.subheading("Involved")
        for key, label in labels.items():
            if entities.get(key):
                pdf.label_value(label, ", ".join(entities[key]))

    events = v.get("timeline", [])
    total = v.get("timeline_total", len(events))
    pdf.subheading(
        f"Timeline ({total} evidence events"
        + (f", first {len(events)} shown)" if total > len(events) else ")")
    )
    if not events:
        pdf.para("No evidence events.", size=9.5, color=MUTED)
    for e in events:
        if pdf.will_page_break(12):
            pdf.add_page()
        pdf.para(
            f"{_when(e.get('time'))} · {e.get('category')} {e.get('action')} "
            f"({e.get('outcome')}) · {', '.join(e.get('rules', []))}",
            size=8.5,
            bold=True,
        )
        details = [
            f"{k.replace('_', ' ')}: {e[k]}"
            for k in (
                "username",
                "host",
                "src_ip",
                "dst_ip",
                "dst_port",
                "process_name",
                "parent_process",
                "service_name",
                "query_name",
            )
            if e.get(k) not in (None, "")
        ]
        if details:
            pdf.para(" · ".join(details), size=8, color=MUTED)
        if e.get("command_line"):
            pdf.para(e["command_line"], size=7.5, mono=True)
        pdf.ln(1)


def _ai(pdf: ReportPDF, c: dict[str, Any]) -> None:
    ai = c.get("ai", {})
    pdf.band(
        "AI interpretation",
        "Proposed by an AI model and accepted by an analyst. Check it against the "
        "verified evidence.",
        AI,
    )
    findings = ai.get("findings", [])
    if not findings:
        pdf.para("No AI findings were accepted for this report.", size=9.5, color=MUTED)
    for f in findings:
        if pdf.will_page_break(25):
            pdf.add_page()
        pdf.para(f.get("title"), size=10, bold=True, color=AI)
        status = f"Accepted by {f.get('accepted_by') or 'an analyst'} {_when(f.get('accepted_at'))}"
        if f.get("edited"):
            status += " · edited by the analyst"
        pdf.para(
            f"{str(f.get('severity', '')).capitalize()} severity · "
            f"{f.get('confidence')} confidence · {status} · model {f.get('model')}",
            size=8,
            color=MUTED,
        )
        pdf.ln(0.5)
        pdf.para(f.get("statement"), size=9.5)
        if f.get("techniques"):
            pdf.para("Techniques: " + ", ".join(f["techniques"]), size=8.5, color=MUTED)
        if f.get("evidence"):
            pdf.para("Evidence: " + "; ".join(f["evidence"]), size=8.5, color=MUTED)
        if f.get("rationale"):
            pdf.para("Rationale: " + f["rationale"], size=8.5, color=MUTED)
        pdf.ln(2.5)
    if ai.get("techniques"):
        pdf.subheading("ATT&CK techniques suggested by AI and accepted")
        for t in ai["techniques"]:
            pdf.bullet(f"{t['id']} {t['name']} · {', '.join(t.get('tactics', []))}", color=AI)
    if ai.get("unreviewed"):
        pdf.ln(1)
        pdf.para(
            f"{ai['unreviewed']} proposed finding(s) had not been reviewed and are not included.",
            size=8.5,
            color=MUTED,
        )


def _notes(pdf: ReportPDF, c: dict[str, Any]) -> None:
    notes = c.get("analyst", {}).get("notes", [])
    if not notes:
        return
    pdf.subheading(f"Investigation notes ({len(notes)})")
    for n in notes:
        pdf.para(f"{_when(n.get('time'))} · {n.get('author')}", size=8.5, bold=True)
        pdf.para(n.get("body"), size=9)
        pdf.ln(1.5)


def render(content: dict[str, Any], sha256: str) -> bytes:
    pdf = ReportPDF(content, sha256)
    pdf.alias_nb_pages()
    pdf.add_page()
    _title_block(pdf, content)
    _analyst(pdf, content)
    _verified(pdf, content)
    _ai(pdf, content)
    _notes(pdf, content)
    pdf.ln(4)
    masked = content.get("masked_values", 0)
    pdf.para(
        f"Secrets and personal data masked in this report: {masked}. "
        f"MITRE ATT&CK data: {content.get('attack_dataset', 'bundled dataset')}.",
        size=7.5,
        color=MUTED,
    )
    return bytes(pdf.output())
