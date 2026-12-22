"""
The page style of 'AI-Powered Network Analyzer - the project from scratch' (Parts 9 onwards), shared by the
part generators in this folder, and the step that appends a new part to Network_Analyzer_From_Scratch_v2.pdf.
Needs: pip install reportlab pypdf
"""
import os
import re

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import CondPageBreak, Image, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PDF = os.path.join(ROOT, "Network_Analyzer_From_Scratch_v2.pdf")
NAVY, GREY = colors.HexColor("#1F3A5F"), colors.HexColor("#5A6270")
ROW, GRID = colors.HexColor("#F2F5FA"), colors.HexColor("#C9D3E3")
YELLOW, GREEN, BLUE = colors.HexColor("#FFF6DD"), colors.HexColor("#E7F4EA"), colors.HexColor("#E8EEF8")
SS = {
    "part": ParagraphStyle("part", fontName="Helvetica-Bold", fontSize=26, leading=30, textColor=NAVY, spaceAfter=4),
    "sub": ParagraphStyle("sub", fontName="Helvetica", fontSize=12.5, leading=16, textColor=GREY, spaceAfter=12),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=NAVY, spaceBefore=12,
                         spaceAfter=5),
    "p": ParagraphStyle("p", fontName="Helvetica", fontSize=10, leading=14, spaceAfter=6),
    "b": ParagraphStyle("b", fontName="Helvetica", fontSize=10, leading=14, leftIndent=14, bulletIndent=4, spaceAfter=3),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.8, leading=11.5),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.8, leading=11.5),
    "head": ParagraphStyle("head", fontName="Helvetica-Bold", fontSize=9, leading=11.5, textColor=colors.white),
    "note": ParagraphStyle("note", fontName="Helvetica", fontSize=9.8, leading=13.5),
    "code": ParagraphStyle("code", fontName="Courier", fontSize=8.4, leading=10.6),
}


def C(text):
    return f"<font name=Courier>{text}</font>"


class Doc:
    """Collects one part's content."""

    def __init__(self):
        self.story = []

    def part(self, title, sub):
        self.story += [Paragraph(title, SS["part"]), Paragraph(sub, SS["sub"])]

    def h2(self, text):
        self.story += [CondPageBreak(1.6 * inch), Paragraph(text, SS["h2"])]

    def p(self, text):
        self.story.append(Paragraph(text, SS["p"]))

    def bullets(self, items):
        self.story += [Paragraph(t, SS["b"], bulletText="•") for t in items]

    def table(self, rows, widths):
        data = [[Paragraph(c, SS["head"]) for c in rows[0]]]
        data += [[Paragraph(c, SS["cellb"] if j == 0 else SS["cell"]) for j, c in enumerate(r)] for r in rows[1:]]
        t = Table(data, colWidths=[w * inch for w in widths], repeatRows=1)
        style = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("GRID", (0, 0), (-1, -1), 0.5, GRID), ("TOPPADDING", (0, 0), (-1, -1), 4),
                 ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("LEFTPADDING", (0, 0), (-1, -1), 5)]
        style += [("BACKGROUND", (0, i), (-1, i), ROW) for i in range(2, len(data), 2)]
        t.setStyle(TableStyle(style))
        self.story += [t, Spacer(1, 8)]

    def note(self, text, color=YELLOW):
        box = Table([[Paragraph(text, SS["note"])]], colWidths=[7.0 * inch])
        box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), color), ("LEFTPADDING", (0, 0), (-1, -1), 9),
                                 ("RIGHTPADDING", (0, 0), (-1, -1), 9), ("TOPPADDING", (0, 0), (-1, -1), 7),
                                 ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
        self.story += [Spacer(1, 2), box, Spacer(1, 8)]

    def code(self, text):
        box = Table([[Preformatted(text, SS["code"])]], colWidths=[7.0 * inch])
        box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F4F4F4")),
                                 ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 6),
                                 ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        self.story += [box, Spacer(1, 8)]

    def image(self, path, width, height):
        if os.path.exists(path):
            self.story += [Image(path, width=width * inch, height=height * inch), Spacer(1, 6)]

    def build(self, out, first_page):
        def footer(canvas, doc):
            canvas.saveState()
            canvas.setFont("Helvetica", 8.5)
            canvas.setFillColor(GREY)
            canvas.drawString(0.75 * inch, 0.5 * inch, "AI-Powered Network Analyzer - the project from scratch")
            canvas.drawRightString(7.75 * inch, 0.5 * inch, f"Page {doc.page + first_page - 1}")
            canvas.restoreState()
        SimpleDocTemplate(out, pagesize=letter, leftMargin=0.75 * inch, rightMargin=0.75 * inch,
                          topMargin=0.75 * inch, bottomMargin=0.8 * inch).build(self.story, onFirstPage=footer,
                                                                                 onLaterPages=footer)
        return out


def append_part(part_pdf, title, words_title=None, base_pdf=PDF):
    """Add part_pdf's pages after base_pdf's, keeping every existing bookmark and adding this part's."""
    from pypdf import PdfReader, PdfWriter
    base, part = PdfReader(base_pdf), PdfReader(part_pdf)
    n = len(base.pages)
    w = PdfWriter()
    for pg in list(base.pages) + list(part.pages):
        w.add_page(pg)
    marks = [(base.get_destination_page_number(o), o.title) for o in base.outline if not isinstance(o, list)]
    marks.append((n, title))
    if words_title:
        for i in range(n, len(w.pages)):
            if re.search(r"^New words", w.pages[i].extract_text() or "", re.MULTILINE):
                marks.append((i, words_title))
                break
    for i, t in sorted(marks, key=lambda m: m[0]):
        w.add_outline_item(title=t, page_number=i)
    w.add_metadata({"/Title": "AI-Powered Network Analyzer - the project from scratch (updated December 2026)",
                    "/Author": "Network Analyzer project"})
    tmp = base_pdf + ".tmp"
    with open(tmp, "wb") as f:
        w.write(f)
    os.replace(tmp, base_pdf)
    return len(w.pages)
