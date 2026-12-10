"""Build FYP_B_Final_Report_Draft_v1.{md,docx,pdf} in UCSI Honours Thesis layout.

Follows UCSI high-grade FYP report structure:
- Unnumbered Cover Page
- Front Matter (Roman numerals i, ii, iii, ...): Acknowledgement, Declaration,
  Abstract, Table of Contents (Word TOC field + structured lists), List of Tables,
  List of Figures, List of Equations, List of Abbreviations & Symbols
- 5 Chapters (Arabic numerals starting at 1): I Introduction, II Literature Review,
  III Methodology, IV Results and Discussions, V Conclusion
- References (Harvard Author-Date, hanging indent) & Appendices A–C
- Table titles ABOVE tables; Figure captions BELOW figures; right-aligned equation numbers.

    python reports/fyp_b_draft_v1_20261210/build_draft_v1.py
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION_START
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

HERE = Path(__file__).resolve().parent
CHAP_DIR = HERE / "chapters"
FIG_DIR = HERE / "figures"

MD_OUT = HERE / "FYP_B_Final_Report_Draft_v1.md"
DOCX_OUT = HERE / "FYP_B_Final_Report_Draft_v1.docx"
PDF_OUT = HERE / "FYP_B_Final_Report_Draft_v1.pdf"

FONT_BODY = "Times New Roman"
FONT_CODE = "Consolas"
COLOR_INK = RGBColor(20, 20, 20)
COLOR_MUTED = RGBColor(75, 85, 99)


def set_cell_shading(cell, fill_hex: str) -> None:
    cell._tc.get_or_add_tcPr().append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>'))


def set_table_borders(table, border_color: str = "B8C4D0") -> None:
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="6" w:space="0" w:color="334155"/>'
        f'<w:bottom w:val="single" w:sz="6" w:space="0" w:color="334155"/>'
        f'<w:left w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:right w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:insideV w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'</w:tblBorders>'
    )
    table._tbl.tblPr.append(borders)


def set_cell_margins(cell, top=65, bottom=65, left=90, right=90) -> None:
    tcMar = OxmlElement("w:tcMar")
    for m, val in [("top", top), ("bottom", bottom), ("left", left), ("right", right)]:
        node = OxmlElement(f"w:{m}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    cell._tc.get_or_add_tcPr().append(tcMar)


def repeat_header_row(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))


def prevent_row_split(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))


def add_page_number_field(paragraph, fmt: str = "decimal") -> None:
    run = paragraph.add_run()
    run.font.name = FONT_BODY
    run.font.size = Pt(11)
    fld1 = OxmlElement("w:fldChar")
    fld1.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld2 = OxmlElement("w:fldChar")
    fld2.set(qn("w:fldCharType"), "separate")
    fld3 = OxmlElement("w:fldChar")
    fld3.set(qn("w:fldCharType"), "end")
    r = run._r
    r.append(fld1); r.append(instr); r.append(fld2); r.append(fld3)


def set_section_page_numbering(section, fmt: str = "decimal", start: int | None = None) -> None:
    sectPr = section._sectPr
    for old in sectPr.findall(qn("w:pgNumType")):
        sectPr.remove(old)
    pgNum = OxmlElement("w:pgNumType")
    pgNum.set(qn("w:fmt"), fmt)
    if start is not None:
        pgNum.set(qn("w:start"), str(start))
    sectPr.append(pgNum)


def add_toc_field(doc: Document) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(6)
    run = p.add_run()
    run.font.name = FONT_BODY
    run.font.size = Pt(11)
    fld1 = OxmlElement("w:fldChar")
    fld1.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = ' TOC \\o "1-3" \\h \\z \\u '
    fld2 = OxmlElement("w:fldChar")
    fld2.set(qn("w:fldCharType"), "separate")
    txt = OxmlElement("w:t")
    txt.text = "(Update field in Word to refresh Table of Contents)"
    fld3 = OxmlElement("w:fldChar")
    fld3.set(qn("w:fldCharType"), "end")
    r = run._r
    r.append(fld1); r.append(instr); r.append(fld2); r.append(txt); r.append(fld3)


def clean_math(text: str) -> str:
    s = text.replace(r"\$", "$").replace(r"\|", "|")
    replacements = [
        (r"s_1(x, n) = 2^{-\frac{E[h(x)]}{c(n)}}", "s₁(x, n) = 2^( −E[h(x)] / c(n) )"),
        (r"\text{MSE}_{\text{win}}(i) = \frac{\sum_{s=0}^{W-1} m_{i,s} \cdot \frac{1}{D}\sum_{d=1}^{D} \left(X_{i,s,d} - \hat{X}_{i,s,d}\right)^2}{\sum_{s=0}^{W-1} m_{i,s}}",
         "MSE_win(i) = [ Σ_{s=0..W−1} m_{i,s} · (1/D) Σ_{d=1..D} (X_{i,s,d} − X̂_{i,s,d})² ] / [ Σ_{s=0..W−1} m_{i,s} ]"),
        (r"\text{MSE}_{\text{step}}(i) = \frac{1}{D}\sum_{d=1}^{D} \left(X_{i,W-1,d} - \hat{X}_{i,W-1,d}\right)^2",
         "MSE_step(i) = (1/D) Σ_{d=1..D} (X_{i,W−1,d} − X̂_{i,W−1,d})²"),
        (r"\widehat{F}_k(s) = \frac{1}{N_{\text{cal}}} \sum_{j=1}^{N_{\text{cal}}} \mathbb{I}\!\left(s_{k,j}^{\text{cal}} \le s\right), \quad k \in \{1, 2\}",
         "F̂_k(s) = (1 / N_cal) Σ_{j=1..N_cal} I(s_{k,j}^cal ≤ s),    k ∈ {1, 2}"),
        (r"S_{\text{joint}}(i) = \max\!\left(\widehat{F}_1(s_{1,i}),\, \widehat{F}_2(s_{2,i})\right)",
         "S_joint(i) = max( F̂₁(s_{1,i}),  F̂₂(s_{2,i}) )"),
        (r"\text{Flag}_{\text{primary}}(i) = \mathbb{I}\!\left(S_{\text{joint}}(i) \ge q_{\text{joint}}^{(q)}\right) \;\lor\; \mathbb{I}\!\left(\text{Verdict}_{\text{L3}}(i) = \text{CONTAIN}\right)",
         "Flag_primary(i) = I( S_joint(i) ≥ q_joint^(q) )  ∨  I( Verdict_L3(i) = CONTAIN )"),
        (r"\text{FPR}_{\text{session}} = \frac{1}{N_{\text{ben}}} \sum_{u=1}^{N_{\text{ben}}} \mathbb{I}\!\left(\exists\, i \in \mathcal{C}_u : \text{Flag}(i) = 1\right)",
         "FPR_session = (1 / N_ben) Σ_{u=1..N_ben} I( ∃ i ∈ C_u : Flag(i) = 1 )"),
        (r"\text{DR}_{\text{strict}} = \frac{1}{N_{\text{atk}}} \sum_{v=1}^{N_{\text{atk}}} \mathbb{I}\!\left(\exists\, i \in \mathcal{C}_v : \text{Flag}(i) = 1 \;\land\; y_i = 1\right)",
         "DR_strict = (1 / N_atk) Σ_{v=1..N_atk} I( ∃ i ∈ C_v : Flag(i) = 1  ∧  y_i = 1 )"),
        (r"\text{CI}_{95\%} = \frac{\hat{p} + \frac{z^2}{2n} \pm z\sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}}",
         "CI_95% = [ p̂ + z²/(2n) ± z · √( p̂(1 − p̂)/n + z²/(4n²) ) ] / ( 1 + z²/n )"),
        (r"\bar{H}_{\text{mode}} = \frac{1}{N_{\text{atk}}} \sum_{v=1}^{N_{\text{atk}}} h_v^{\text{mode}}, \quad \text{mode} \in \{\text{pre}, \text{post}\}",
         "H̄_mode = (1 / N_atk) Σ_{v=1..N_atk} h_v^mode,    mode ∈ {pre, post}"),
        (r"\text{Strict} \le \text{Anywhere}", "Strict ≤ Anywhere"),
        (r"\text{mean} \pm \text{SD}", "mean ± SD"),
        (r"z \in [-1, +1]^{16}", "z ∈ [−1, +1]¹⁶"),
        (r"O(n)", "O(n)"),
        (r"\widehat{F}_1", "F̂₁"),
        (r"q_{\text{joint}}^{(q)}", "q_joint^(q)"),
        (r"\hat{p} = k / n", "p̂ = k / n"),
        (r"m_{i,s} \in \{0, 1\}", "m_{i,s} ∈ {0, 1}"),
        (r"k \in \{1, 2\}", "k ∈ {1, 2}"),
        (r"s_1(x, n)", "s₁(x, n)"),
        (r"E[h(x)]", "E[h(x)]"),
        (r"c(n)", "c(n)"),
        (r"N_{\text{cal}}", "N_cal"),
        (r"N_{\text{ben}}", "N_ben"),
        (r"N_{\text{atk}}", "N_atk"),
        (r"h_v^{\text{pre}}", "h_v^pre"),
        (r"h_v^{\text{post}}", "h_v^post"),
        (r"k_v^*", "k_v*"),
        (r"\infty", "∞"),
        (r"\le", "≤"),
        (r"\ge", "≥"),
        (r"\pm", "±"),
    ]
    for old, new in replacements:
        s = s.replace(old, new)
    s = re.sub(r"\\text\{([^}]*)\}", r"\1", s)
    s = re.sub(r"\$\$(.*?)\$\$", r"\1", s)
    s = re.sub(r"\$([^$]+)\$", r"\1", s)
    return s


def add_runs(p, text: str, size: float = 12.0, color: RGBColor = COLOR_INK,
             bold_all: bool = False, italic_all: bool = False, font_name: str = FONT_BODY) -> None:
    text = clean_math(text)
    tokens = re.split(r"(\*\*.*?\*\*|\*[^*]+?\*|`[^`]+?`)", text)
    for tok in tokens:
        if not tok:
            continue
        r = p.add_run()
        r.font.name = font_name
        r.font.size = Pt(size)
        r.font.color.rgb = color
        if tok.startswith("**") and tok.endswith("**"):
            r.text = tok[2:-2].replace("`", "")
            r.bold = True
            r.italic = italic_all
        elif tok.startswith("*") and tok.endswith("*"):
            r.text = tok[1:-1].replace("`", "")
            r.bold = bold_all
            r.italic = True
        elif tok.startswith("`") and tok.endswith("`"):
            r.text = tok[1:-1]
            r.font.name = FONT_CODE
            r.font.size = Pt(max(size - 1.5, 8.5))
            r.bold = bold_all
            r.italic = italic_all
        else:
            r.text = tok
            r.bold = bold_all
            r.italic = italic_all


def configure_margins(section, left: float = 1.25, right: float = 1.0, top: float = 1.0, bottom: float = 1.0) -> None:
    section.left_margin = Inches(left)
    section.right_margin = Inches(right)
    section.top_margin = Inches(top)
    section.bottom_margin = Inches(bottom)


def add_centered_heading(doc: Document, text: str, size: float = 14.0, space_before: float = 0, space_after: float = 12,
                         heading_level: int | None = None) -> None:
    if heading_level is not None:
        p = doc.add_heading("", level=heading_level)
    else:
        p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text)
    r.font.name = FONT_BODY
    r.font.size = Pt(size)
    r.bold = True
    r.font.color.rgb = COLOR_INK


def render_table(doc: Document, table_lines: list[str]) -> None:
    parsed = []
    for tline in table_lines:
        safe = tline.replace(r"\|", "\uFFF0")
        cells = [c.strip().replace("\uFFF0", "|") for c in safe.strip("|").split("|")]
        if all(re.match(r"^:?-{2,}:?$", c) for c in cells if c):
            continue
        parsed.append(cells)
    if not parsed:
        return
    ncols = max(len(r) for r in parsed)
    tbl = doc.add_table(rows=len(parsed), cols=ncols)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl)
    font_sz = 8.5 if ncols >= 7 else (9.0 if ncols >= 5 else 9.5)
    for r_idx, row_data in enumerate(parsed):
        row = tbl.rows[r_idx]
        prevent_row_split(row)
        if r_idx == 0:
            repeat_header_row(row)
        for c_idx in range(ncols):
            txt = row_data[c_idx] if c_idx < len(row_data) else ""
            cell = row.cells[c_idx]
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            set_cell_margins(cell, top=55, bottom=55, left=75, right=75)
            if r_idx == 0:
                set_cell_shading(cell, "E9EEF4")
            elif r_idx % 2 == 0:
                set_cell_shading(cell, "F8FAFC")
            cp = cell.paragraphs[0]
            cp.paragraph_format.space_before = Pt(1)
            cp.paragraph_format.space_after = Pt(1)
            cp.paragraph_format.line_spacing = 1.12
            if r_idx == 0:
                clean_h = clean_math(txt).replace("**", "").replace("`", "")
                r = cp.add_run(clean_h)
                r.font.name = FONT_BODY
                r.font.size = Pt(font_sz)
                r.bold = True
                r.font.color.rgb = COLOR_INK
            else:
                add_runs(cp, txt, size=font_sz)
    # Spacer after table
    sp = doc.add_paragraph()
    sp.paragraph_format.space_before = Pt(0)
    sp.paragraph_format.space_after = Pt(6)


def parse_lists_metadata(body_md: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]]]:
    tables, figures, equations = [], [], []
    for m in re.finditer(r"\[TABLE:\s*(TABLE\s+[A-Z0-9.]+):\s*(.+?)\]", body_md):
        tables.append((m.group(1), m.group(2).strip()))
    for m in re.finditer(r"\[FIGURE:\s*[^\s|]+\s*\|\s*(FIGURE\s+[0-9.]+):\s*(.+?)\]", body_md):
        figures.append((m.group(1), m.group(2).strip()))
    for m in re.finditer(r"\$\$(.+?)\\qquad\s*\((3\.\d+)\)\$\$", body_md):
        equations.append((f"Equation {m.group(2)}", clean_math(m.group(1).strip())))
    return tables, figures, equations


def render_markdown_stream(doc: Document, md_text: str, *, is_references: bool = False) -> None:
    lines = md_text.splitlines()
    i, n = 0, len(lines)
    in_code = False
    code_buf: list[str] = []

    while i < n:
        line = lines[i].rstrip()

        # Fenced code block
        if line.strip().startswith("```"):
            if not in_code:
                in_code = True
                code_buf = []
            else:
                in_code = False
                tbl = doc.add_table(rows=1, cols=1)
                tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
                set_table_borders(tbl, "CBD5E1")
                c = tbl.cell(0, 0)
                set_cell_shading(c, "F8FAFC")
                set_cell_margins(c, top=80, bottom=80, left=120, right=120)
                cp = c.paragraphs[0]
                cp.paragraph_format.space_before = Pt(0)
                cp.paragraph_format.space_after = Pt(0)
                cp.paragraph_format.line_spacing = 1.08
                r = cp.add_run("\n".join(code_buf))
                r.font.name = FONT_CODE
                r.font.size = Pt(8.5)
                r.font.color.rgb = RGBColor(15, 23, 42)
                sp = doc.add_paragraph()
                sp.paragraph_format.space_after = Pt(4)
            i += 1
            continue
        if in_code:
            code_buf.append(line)
            i += 1
            continue

        if not line.strip() or line.strip() == "---":
            i += 1
            continue

        # Chapter title pair: # CHAPTER X followed by # TITLE
        if line.startswith("# CHAPTER "):
            chap_num = line[2:].strip()
            chap_title = ""
            if i + 1 < n and lines[i + 1].startswith("# "):
                chap_title = lines[i + 1][2:].strip()
                i += 1
            if chap_num != "CHAPTER I":
                doc.add_page_break()
            add_centered_heading(doc, f"{chap_num}: {chap_title}", size=14.0, space_before=6, space_after=14, heading_level=1)
            i += 1
            continue

        if line == "# REFERENCES":
            doc.add_page_break()
            add_centered_heading(doc, "REFERENCES", size=14.0, space_before=6, space_after=14, heading_level=1)
            is_references = True
            i += 1
            continue

        if line == "# APPENDICES":
            doc.add_page_break()
            add_centered_heading(doc, "APPENDICES", size=14.0, space_before=6, space_after=14, heading_level=1)
            is_references = False
            i += 1
            continue

        # Level-2 Heading (## ...)
        if line.startswith("## "):
            hdr = line[3:].strip()
            p = doc.add_heading("", level=2)
            p.paragraph_format.space_before = Pt(14)
            p.paragraph_format.space_after = Pt(6)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(hdr)
            r.font.name = FONT_BODY
            r.font.size = Pt(12.5)
            r.bold = True
            r.font.color.rgb = COLOR_INK
            i += 1
            continue

        # Level-3 Heading (### ...)
        if line.startswith("### "):
            hdr = line[4:].strip()
            p = doc.add_heading("", level=3)
            p.paragraph_format.space_before = Pt(10)
            p.paragraph_format.space_after = Pt(4)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(hdr)
            r.font.name = FONT_BODY
            r.font.size = Pt(12.0)
            r.bold = True
            r.font.color.rgb = COLOR_INK
            i += 1
            continue

        # Table caption tag ABOVE table
        m_tbl = re.match(r"^\[TABLE:\s*(.+?)\]$", line.strip())
        if m_tbl:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_before = Pt(8)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.keep_with_next = True
            cap = m_tbl.group(1)
            if ":" in cap:
                head, rest = cap.split(":", 1)
                add_runs(p, f"**{head.strip()}:**{rest}", size=10.5)
            else:
                add_runs(p, cap, size=10.5, bold_all=True)
            i += 1
            continue

        # Figure block (image + caption BELOW)
        m_fig = re.match(r"^\[FIGURE:\s*([^\s|]+)\s*\|\s*(.+?)\]$", line.strip())
        if m_fig:
            fname, cap = m_fig.group(1), m_fig.group(2)
            fpath = FIG_DIR / fname
            if fpath.is_file():
                p_img = doc.add_paragraph()
                p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p_img.paragraph_format.space_before = Pt(8)
                p_img.paragraph_format.space_after = Pt(3)
                p_img.paragraph_format.keep_with_next = True
                p_img.add_run().add_picture(str(fpath), width=Inches(5.95))
            p_cap = doc.add_paragraph()
            p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p_cap.paragraph_format.space_before = Pt(2)
            p_cap.paragraph_format.space_after = Pt(10)
            if ":" in cap:
                head, rest = cap.split(":", 1)
                add_runs(p_cap, f"**{head.strip()}:**{rest}", size=10.0)
            else:
                add_runs(p_cap, cap, size=10.0)
            i += 1
            continue

        # Markdown Table
        if line.lstrip().startswith("|"):
            tlines = []
            while i < n and lines[i].lstrip().startswith("|"):
                tlines.append(lines[i].strip())
                i += 1
            render_table(doc, tlines)
            continue

        # Numbered display equation ($$... \qquad (3.x)$$)
        m_eq = re.match(r"^\$\$(.+?)\\qquad\s*\((3\.\d+)\)\$\$$", line.strip())
        if m_eq:
            eq_expr, eq_num = clean_math(m_eq.group(1).strip()), m_eq.group(2)
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(6)
            p.paragraph_format.space_after = Pt(6)
            p.paragraph_format.tab_stops.add_tab_stop(Inches(3.0), WD_TAB_ALIGNMENT.CENTER)
            p.paragraph_format.tab_stops.add_tab_stop(Inches(6.0), WD_TAB_ALIGNMENT.RIGHT)
            r1 = p.add_run(f"\t{eq_expr}\t")
            r1.font.name = FONT_BODY
            r1.font.size = Pt(11.0)
            r1.italic = True
            r2 = p.add_run(f"({eq_num})")
            r2.font.name = FONT_BODY
            r2.font.size = Pt(11.0)
            i += 1
            continue

        # References (hanging indent)
        if is_references:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.left_indent = Inches(0.45)
            p.paragraph_format.first_line_indent = Inches(-0.45)
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(6)
            p.paragraph_format.line_spacing = 1.25
            add_runs(p, line, size=11.0)
            i += 1
            continue

        # Roman-numeral objective items (i., ii., iii.) or numbered/bullet lists
        m_list = re.match(r"^(\s*(?:[-*]|[0-9]+\.|i{1,3}\.)\s+)(.+)$", line)
        if m_list:
            prefix, body = m_list.group(1).strip(), m_list.group(2)
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Inches(0.35)
            p.paragraph_format.first_line_indent = Inches(-0.22)
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(5)
            p.paragraph_format.line_spacing = 1.4
            pre_txt = "• " if prefix in ("-", "*") else f"{prefix} "
            rp = p.add_run(pre_txt)
            rp.font.name = FONT_BODY
            rp.font.size = Pt(12.0)
            rp.bold = prefix not in ("-", "*")
            add_runs(p, body, size=12.0)
            i += 1
            continue

        # Standard justified thesis body paragraph (Times New Roman 12pt, 1.45 spacing)
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(8)
        p.paragraph_format.line_spacing = 1.45
        add_runs(p, line, size=12.0)
        i += 1


def build_docx() -> None:
    front_md = (CHAP_DIR / "00_front_matter.md").read_text(encoding="utf-8")
    body_parts = [
        (CHAP_DIR / "01_ch1_introduction.md").read_text(encoding="utf-8"),
        (CHAP_DIR / "02_ch2_literature_review.md").read_text(encoding="utf-8"),
        (CHAP_DIR / "03_ch3_methodology.md").read_text(encoding="utf-8"),
        (CHAP_DIR / "04_ch4_results_discussions.md").read_text(encoding="utf-8"),
        (CHAP_DIR / "05_ch5_conclusion_refs_appendices.md").read_text(encoding="utf-8"),
    ]
    body_md = "\n\n".join(body_parts)
    tables_meta, figures_meta, equations_meta = parse_lists_metadata(body_md)

    # Also write consolidated Markdown file
    toc_lines = [
        "# FYP B FINAL REPORT — DRAFT v1 (CONSOLIDATED MARKDOWN)",
        "",
        "## LIST OF TABLES",
        *[f"- **{t}:** {cap}" for t, cap in tables_meta],
        "",
        "## LIST OF FIGURES",
        *[f"- **{f}:** {cap}" for f, cap in figures_meta],
        "",
        "## LIST OF EQUATIONS",
        *[f"- **{e}:** `{expr}`" for e, expr in equations_meta],
        "",
    ]
    MD_OUT.write_text(front_md + "\n\n" + "\n".join(toc_lines) + "\n\n---\n\n" + body_md, encoding="utf-8")

    # Parse front matter sections
    def extract_sec(src: str, header: str) -> str:
        pat = rf"## {re.escape(header)}\n(.*?)(?=\n---\n|\n## |\Z)"
        m = re.search(pat, src, flags=re.DOTALL)
        return m.group(1).strip() if m else ""

    ack_txt = extract_sec(front_md, "ACKNOWLEDGEMENT")
    decl_txt = extract_sec(front_md, "DECLARATION OF ORIGINALITY & EXCLUSIVENESS")
    abs_txt = extract_sec(front_md, "ABSTRACT")
    abbr_txt = front_md.split("## LIST OF ABBREVIATIONS & SYMBOLS", 1)[1].strip()

    doc = Document()
    normal = doc.styles["Normal"]
    normal.font.name = FONT_BODY
    normal.font.size = Pt(12)
    normal.font.color.rgb = COLOR_INK

    # === SECTION 1: COVER PAGE (Unnumbered) ===
    s1 = doc.sections[0]
    configure_margins(s1, left=1.25, right=1.0, top=1.2, bottom=1.0)
    s1.different_first_page_header_footer = True

    for _ in range(3):
        doc.add_paragraph()

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(48)
    r = p.add_run("AGENTIC AI SECURITY MONITORING SYSTEM IN\nENTERPRISE ENVIRONMENT")
    r.font.name = FONT_BODY; r.font.size = Pt(16); r.bold = True

    for txt, sz, bold, sp in [
        ("By", 12, False, 14),
        ("MAHMOUD ASHRAF MAHMOUD EBRAHIM ALI", 13.5, True, 4),
        ("1002267967", 12, False, 48),
        ("A Report Submitted in Partial Fulfilment of the Requirement\nfor the Degree of BEng (Hons) Computer Engineering\n(Artificial Intelligence)", 12, False, 44),
        ("Supervised by:\nAssoc. Prof. Ir. Ts. Dr. Chow Li Sze", 12, True, 44),
        ("Faculty of Engineering, Technology & Built Environment", 12.5, False, 14),
        ("UCSI University", 13, True, 28),
        ("December 2026\n(Final Report Draft v1 — 10 December 2026)", 12, False, 0),
    ]:
        pc = doc.add_paragraph()
        pc.alignment = WD_ALIGN_PARAGRAPH.CENTER
        pc.paragraph_format.space_after = Pt(sp)
        rc = pc.add_run(txt)
        rc.font.name = FONT_BODY; rc.font.size = Pt(sz); rc.bold = bold

    # === SECTION 2: FRONT MATTER (Roman numerals i, ii, iii, ...) ===
    s2 = doc.add_section(WD_SECTION_START.NEW_PAGE)
    configure_margins(s2, left=1.25, right=1.0, top=1.0, bottom=1.0)
    s2.different_first_page_header_footer = False
    s2.footer.is_linked_to_previous = False
    set_section_page_numbering(s2, fmt="lowerRoman", start=1)
    fp2 = s2.footer.paragraphs[0]
    fp2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_page_number_field(fp2, "lowerRoman")

    # i. Acknowledgement
    add_centered_heading(doc, "ACKNOWLEDGEMENT", size=14.0, space_after=14)
    for para in ack_txt.split("\n\n"):
        pp = doc.add_paragraph()
        pp.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        pp.paragraph_format.line_spacing = 1.45
        pp.paragraph_format.space_after = Pt(8)
        add_runs(pp, para.strip(), size=12.0)

    # ii. Declaration
    doc.add_page_break()
    add_centered_heading(doc, "DECLARATION OF ORIGINALITY & EXCLUSIVENESS", size=14.0, space_after=14)
    for para in decl_txt.split("\n\n"):
        pp = doc.add_paragraph()
        pp.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY if len(para) > 120 else WD_ALIGN_PARAGRAPH.LEFT
        pp.paragraph_format.line_spacing = 1.45
        pp.paragraph_format.space_after = Pt(12)
        add_runs(pp, para.strip(), size=12.0)

    # iii. Abstract
    doc.add_page_break()
    add_centered_heading(doc, "ABSTRACT", size=14.0, space_after=14)
    pa = doc.add_paragraph()
    pa.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pa.paragraph_format.line_spacing = 1.45
    pa.paragraph_format.space_after = Pt(8)
    add_runs(pa, abs_txt, size=12.0)

    # iv. Table of Contents (Word automatic TOC field!)
    doc.add_page_break()
    add_centered_heading(doc, "TABLE OF CONTENTS", size=14.0, space_after=10)
    add_toc_field(doc)

    # List of Tables
    doc.add_page_break()
    add_centered_heading(doc, "LIST OF TABLES", size=14.0, space_after=10)
    tbl_lot = doc.add_table(rows=len(tables_meta) + 1, cols=2)
    tbl_lot.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_lot, "CBD5E1")
    for idx, (col1, col2) in enumerate([("Table No.", "Title")] + tables_meta):
        row = tbl_lot.rows[idx]
        prevent_row_split(row)
        if idx == 0:
            repeat_header_row(row)
        for ci, val in enumerate((col1, col2)):
            cell = row.cells[ci]
            set_cell_margins(cell, top=45, bottom=45, left=75, right=75)
            if idx == 0:
                set_cell_shading(cell, "E9EEF4")
            cp = cell.paragraphs[0]
            cp.paragraph_format.space_after = Pt(1)
            cp.paragraph_format.line_spacing = 1.15
            add_runs(cp, val, size=9.8, bold_all=(idx == 0 or ci == 0))
    for row in tbl_lot.rows:
        row.cells[0].width = Inches(1.15)
        row.cells[1].width = Inches(4.85)

    # List of Figures
    doc.add_page_break()
    add_centered_heading(doc, "LIST OF FIGURES", size=14.0, space_after=10)
    tbl_lof = doc.add_table(rows=len(figures_meta) + 1, cols=2)
    tbl_lof.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_lof, "CBD5E1")
    for idx, (col1, col2) in enumerate([("Figure No.", "Caption")] + figures_meta):
        row = tbl_lof.rows[idx]
        prevent_row_split(row)
        if idx == 0:
            repeat_header_row(row)
        for ci, val in enumerate((col1, col2)):
            cell = row.cells[ci]
            set_cell_margins(cell, top=45, bottom=45, left=75, right=75)
            if idx == 0:
                set_cell_shading(cell, "E9EEF4")
            cp = cell.paragraphs[0]
            cp.paragraph_format.space_after = Pt(1)
            cp.paragraph_format.line_spacing = 1.15
            add_runs(cp, val, size=9.8, bold_all=(idx == 0 or ci == 0))
    for row in tbl_lof.rows:
        row.cells[0].width = Inches(1.15)
        row.cells[1].width = Inches(4.85)

    # List of Equations
    doc.add_page_break()
    add_centered_heading(doc, "LIST OF EQUATIONS", size=14.0, space_after=10)
    tbl_loe = doc.add_table(rows=len(equations_meta) + 1, cols=2)
    tbl_loe.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_loe, "CBD5E1")
    for idx, (col1, col2) in enumerate([("Equation No.", "Expression")] + equations_meta):
        row = tbl_loe.rows[idx]
        prevent_row_split(row)
        if idx == 0:
            repeat_header_row(row)
        for ci, val in enumerate((col1, col2)):
            cell = row.cells[ci]
            set_cell_margins(cell, top=45, bottom=45, left=75, right=75)
            if idx == 0:
                set_cell_shading(cell, "E9EEF4")
            cp = cell.paragraphs[0]
            cp.paragraph_format.space_after = Pt(1)
            cp.paragraph_format.line_spacing = 1.15
            add_runs(cp, val, size=9.5, bold_all=(idx == 0 or ci == 0), italic_all=(idx > 0 and ci == 1))
    for row in tbl_loe.rows:
        row.cells[0].width = Inches(1.25)
        row.cells[1].width = Inches(4.75)

    # List of Abbreviations & Symbols
    doc.add_page_break()
    add_centered_heading(doc, "LIST OF ABBREVIATIONS & SYMBOLS", size=14.0, space_after=10)
    for line in abbr_txt.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("### "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(8)
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(s[4:].strip())
            r.font.name = FONT_BODY; r.font.size = Pt(11.5); r.bold = True
        elif s.startswith("- "):
            item = s[2:].strip()
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.line_spacing = 1.18
            p.paragraph_format.tab_stops.add_tab_stop(Inches(1.45), WD_TAB_ALIGNMENT.LEFT)
            if "—" in item:
                left, right = item.split("—", 1)
                add_runs(p, f"{left.strip()}\t{right.strip()}", size=10.8)
            else:
                add_runs(p, item, size=10.8)

    # === SECTION 3: MAIN BODY (Arabic numerals starting at 1) ===
    s3 = doc.add_section(WD_SECTION_START.NEW_PAGE)
    configure_margins(s3, left=1.25, right=1.0, top=1.0, bottom=1.0)
    s3.different_first_page_header_footer = False
    s3.footer.is_linked_to_previous = False
    set_section_page_numbering(s3, fmt="decimal", start=1)
    fp3 = s3.footer.paragraphs[0]
    fp3.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_page_number_field(fp3, "decimal")

    # Subtle running header on main body
    s3.header.is_linked_to_previous = False
    hp3 = s3.header.paragraphs[0]
    hp3.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = hp3.add_run("Agentic AI Security Monitoring System in Enterprise Environment  |  FYP-B Draft v1")
    hr.font.name = FONT_BODY; hr.font.size = Pt(9.0); hr.italic = True; hr.font.color.rgb = COLOR_MUTED

    render_markdown_stream(doc, body_md)

    doc.save(str(DOCX_OUT))
    print(f"Built DOCX: {DOCX_OUT} ({DOCX_OUT.stat().st_size:,} bytes)")
    print(f"Built MD:   {MD_OUT} ({MD_OUT.stat().st_size:,} bytes)")


def export_pdf_and_update_toc(docx: Path, pdf: Path) -> None:
    """Open DOCX in Microsoft Word COM, refresh TOC & fields, save DOCX, and export PDF."""
    ps_script = (
        "$w = New-Object -ComObject Word.Application; "
        "$w.Visible = $false; $w.DisplayAlerts = 0; "
        f"$d = $w.Documents.Open('{docx.resolve()}'); "
        "foreach ($toc in $d.TablesOfContents) { $toc.Update() }; "
        "$d.Fields.Update() | Out-Null; "
        "$d.Save(); "
        f"$d.SaveAs([ref]'{pdf.resolve()}', [ref]17); "
        "$d.Close($false); $w.Quit()"
    )
    subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], check=True)
    print(f"Built PDF:  {pdf} ({pdf.stat().st_size:,} bytes)")


def main() -> None:
    build_docx()
    export_pdf_and_update_toc(DOCX_OUT, PDF_OUT)


if __name__ == "__main__":
    main()
