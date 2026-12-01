"""Build styled Word (.docx) and PDF files for FYP-B Progress Report 1 and Progress Report 2.

Matches the exact visual layout, typography (Calibri), table shading (#E9EEF4 header, #D0D7DE borders),
justified body paragraphs, and card-style figure diagrams of the user's FYP-A Progress Report 1 PDF.
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

import docx
from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT / "reports"
ARTIFACT_DIR = Path(r"C:\Users\User\.gemini\antigravity\brain\32dc8a8e-febe-4851-a9e1-1d0f62c28405")


def draw_rounded_box(ax, x, y, w, h, title, subtitle, bg_color, border_color, title_color="#1a1a1a", sub_color="#4a5568", title_size=9.5, sub_size=8.0, align="left"):
    box = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.012,rounding_size=0.02",
        linewidth=1.3,
        edgecolor=border_color,
        facecolor=bg_color,
    )
    ax.add_patch(box)
    if align == "center":
        tx = x + w / 2.0
        ha = "center"
    else:
        tx = x + 0.02
        ha = "left"

    if subtitle:
        ax.text(tx, y + h * 0.64, title, fontsize=title_size, fontweight="bold", color=title_color, ha=ha, va="center", family="Calibri")
        ax.text(tx, y + h * 0.30, subtitle, fontsize=sub_size, color=sub_color, ha=ha, va="center", family="Calibri")
    else:
        ax.text(tx, y + h * 0.50, title, fontsize=title_size, fontweight="bold", color=title_color, ha=ha, va="center", family="Calibri")


def generate_pr1_figure(out_path: Path) -> None:
    """Render Figure 1 for FYP-B Progress Report 1 matching the FYP-A card diagram aesthetic."""
    fig, ax = plt.subplots(figsize=(8.2, 4.6), dpi=300)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Header inside diagram
    ax.text(0.02, 0.95, "Single Choke-Point Policy Interception Architecture (Layer 3)", fontsize=11.5, fontweight="bold", color="#1a1a1a", family="Calibri")
    ax.text(0.02, 0.905, "Every multi-agent tool proposal is intercepted by guarded_tool_call() prior to execution.", fontsize=8.8, color="#6b7280", family="Calibri")

    # Column headers
    headers = [
        (0.02, 0.81, 0.28, 0.06, "1. Agent Orchestration"),
        (0.34, 0.81, 0.32, 0.06, "2. Choke Point & Layer 3 Engine"),
        (0.70, 0.81, 0.28, 0.06, "3. Enforcement & Telemetry"),
    ]
    for x, y, w, h, label in headers:
        draw_rounded_box(ax, x, y, w, h, label, "", "#e9eef4", "#c5d0dc", title_size=8.8, align="center")

    # Left column cards
    draw_rounded_box(
        ax, 0.02, 0.56, 0.28, 0.20,
        "Active Enterprise Agent",
        "hr / finance / devops / cs_agent\nMulti-turn perception-action loop",
        "#e6f2fb", "#5b9bd5",
    )
    draw_rounded_box(
        ax, 0.02, 0.31, 0.28, 0.20,
        "Inter-Agent Delegation Hop",
        "Bounded depth <= 3 (ASI07)\nTracks delegation_source & path",
        "#f3f4f6", "#9ca3af",
    )
    draw_rounded_box(
        ax, 0.02, 0.08, 0.28, 0.18,
        "Monotonic Simulation Clock",
        "sim_hour (0..23 UTC) & sim_time_s\nDeterministic 60s sliding window",
        "#f3f4f6", "#9ca3af",
    )

    # Middle column cards
    draw_rounded_box(
        ax, 0.34, 0.56, 0.32, 0.20,
        "guarded_tool_call() Choke Point",
        "Mandatory gateway in graph.py\nZero direct tool bypass paths",
        "#fff4e5", "#d97706",
    )
    draw_rounded_box(
        ax, 0.34, 0.27, 0.32, 0.24,
        "Layer 3: SecurityMonitor",
        "Declarative policy.yaml (RB-000..RB-006)\n5-Tier Lattice: PASS < WARN < ALERT\n< REVIEW < CONTAIN (Fail-Closed)",
        "#fde8e8", "#dc2626",
    )
    draw_rounded_box(
        ax, 0.34, 0.08, 0.32, 0.14,
        "Observe vs. Enforce Separation",
        "Observe Mode prevents bytes=0\nlabel leakage (Arp et al., 2022)",
        "#eef2ff", "#6366f1",
    )

    # Right column cards
    draw_rounded_box(
        ax, 0.70, 0.62, 0.28, 0.14,
        "CONTAIN Verdict",
        "Blocked pre-execution (0.00% FPR)",
        "#fde8e8", "#dc2626", align="center",
    )
    draw_rounded_box(
        ax, 0.70, 0.44, 0.28, 0.14,
        "REVIEW Verdict (RB-006)",
        "Queued in logs/review_queue.jsonl",
        "#fef3c7", "#d97706", align="center",
    )
    draw_rounded_box(
        ax, 0.70, 0.26, 0.28, 0.14,
        "PASS / WARN / ALERT",
        "Tool executes in TOOL_REGISTRY",
        "#def7ec", "#10b981", align="center",
    )
    draw_rounded_box(
        ax, 0.70, 0.08, 0.28, 0.14,
        "Structured Audit & L1/L2 Score",
        "Emits ToolCallRecord JSONL + OWASP",
        "#e6f2fb", "#5b9bd5", align="center",
    )

    # Arrows
    arrow_kw = dict(arrowstyle="->", color="#64748b", lw=1.3, mutation_scale=11)
    ax.annotate("", xy=(0.34, 0.66), xytext=(0.30, 0.66), arrowprops=arrow_kw)
    ax.annotate("", xy=(0.50, 0.51), xytext=(0.50, 0.56), arrowprops=arrow_kw)
    ax.annotate("", xy=(0.70, 0.69), xytext=(0.66, 0.43), arrowprops=arrow_kw)
    ax.annotate("", xy=(0.70, 0.51), xytext=(0.66, 0.39), arrowprops=arrow_kw)
    ax.annotate("", xy=(0.70, 0.33), xytext=(0.66, 0.35), arrowprops=arrow_kw)
    ax.annotate("", xy=(0.84, 0.22), xytext=(0.84, 0.26), arrowprops=arrow_kw)

    fig.tight_layout(pad=0.2)
    fig.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def generate_pr2_figure(out_path: Path) -> None:
    """Render Figure 1 for FYP-B Progress Report 2 matching the FYP-A card diagram aesthetic."""
    fig, ax = plt.subplots(figsize=(8.2, 4.7), dpi=300)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(0.02, 0.95, "Layer 2 Sliding-Window LSTM Autoencoder (32 -> 16 -> 32) & Three-Layer ECDF Fusion", fontsize=11.2, fontweight="bold", color="#1a1a1a", family="Calibri")
    ax.text(0.02, 0.905, "Compresses 8-step causal windows (240 floats) 15x into a 16-D latent routine vector z without attack labels.", fontsize=8.8, color="#6b7280", family="Calibri")

    # Top row pipeline (Stages 1 to 3)
    draw_rounded_box(
        ax, 0.02, 0.55, 0.29, 0.29,
        "1. Causal Window (W=8, D=30)",
        "16 Static Layer-1 Features\n+ 5 Step-to-Step Transition Deltas\n+ 9 One-Hot Tool Identity Slots\nLeft-padded mask m in {0,1}^8",
        "#e6f2fb", "#5b9bd5",
    )
    draw_rounded_box(
        ax, 0.355, 0.55, 0.29, 0.29,
        "2. Robust SequenceScaler & LSTM",
        "Median / IQR Scaling (floor 0.25)\nClipped to [-10.0, +10.0]\n1-Layer LSTM Encoder (30 -> 32)\nExtracts terminal summary h_T",
        "#eef2ff", "#6366f1",
    )
    draw_rounded_box(
        ax, 0.69, 0.55, 0.29, 0.29,
        "3. 15x Bottleneck (z in R^16)",
        "Dropout(0.1) + Linear(32 -> 16)\n+ Tanh activation in [-1, +1]^16\n240 input floats -> 16 floats\nPrevents identity memorisation",
        "#fde8e8", "#dc2626",
    )

    # Bottom row pipeline (Stages 4 to 6)
    draw_rounded_box(
        ax, 0.69, 0.14, 0.29, 0.29,
        "4. Positional LSTM Decoder",
        "Repeat z (8x16) || Slot Emb (8x16)\n1-Layer LSTM Decoder (32 -> 32)\nLinear(32 -> 30) reconstructs X_hat\nNo teacher forcing at inference",
        "#fef3c7", "#d97706",
    )
    draw_rounded_box(
        ax, 0.355, 0.14, 0.29, 0.29,
        "5. Dual Masked MSE & ECDF",
        "win_raw: Masked 8-step mean MSE\nstep_raw: Current slot (W-1) MSE\nCalibrated on benign_calib (n=500)\nq95 = 0.6495 | q99 = 0.7279",
        "#def7ec", "#10b981",
    )
    draw_rounded_box(
        ax, 0.02, 0.14, 0.29, 0.29,
        "6. Three-Layer Score Fusion",
        "S_joint = max(ECDF_L1, ECDF_L2)\nFused with Layer 3 CONTAIN gate\nEnterprise: 85.0% recall @ 5.1% FPR\nAgentDojo: +107 LLM hijacks @ 2.5% FPR",
        "#e9eef4", "#475569",
    )

    arrow_kw = dict(arrowstyle="->", color="#475569", lw=1.5, mutation_scale=12)
    # Top left -> top mid -> top right
    ax.annotate("", xy=(0.355, 0.695), xytext=(0.31, 0.695), arrowprops=arrow_kw)
    ax.annotate("", xy=(0.69, 0.695), xytext=(0.645, 0.695), arrowprops=arrow_kw)
    # Top right -> bottom right
    ax.annotate("", xy=(0.835, 0.43), xytext=(0.835, 0.55), arrowprops=arrow_kw)
    # Bottom right -> bottom mid -> bottom left
    ax.annotate("", xy=(0.645, 0.285), xytext=(0.69, 0.285), arrowprops=arrow_kw)
    ax.annotate("", xy=(0.31, 0.285), xytext=(0.355, 0.285), arrowprops=arrow_kw)

    ax.text(0.50, 0.04, "Online streaming latency via Layer2Scorer: 0.31 ms per tool call (< 50 ms budget).", fontsize=8.8, fontweight="bold", color="#b91c1c", ha="center", family="Calibri")

    fig.tight_layout(pad=0.2)
    fig.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def set_cell_shading(cell, fill_hex: str) -> None:
    shading_elm = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shading_elm)


def set_table_borders(table, border_color: str = "D0D7DE") -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:left w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:bottom w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:right w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:insideV w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'</w:tblBorders>'
    )
    tblPr.append(borders)


def set_cell_margins(cell, top=90, bottom=90, left=130, right=130) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for m, val in [("top", top), ("bottom", bottom), ("left", left), ("right", right)]:
        node = OxmlElement(f"w:{m}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def clean_math_and_md(text: str) -> str:
    """Convert inline LaTeX math notations to clean Unicode typography for Word."""
    s = text.replace(r"\$", "$")
    s = s.replace(r"\|", "|")
    s = re.sub(r"\\text\{([^}]*)\}", r"\1", s)
    # Display / inline equations replacements
    replacements = [
        (r"\widehat{F}_k(s) = \frac{1}{N_{\text{cal}}} \sum_{j=1}^{N_{\text{cal}}} \mathbb{I}\!\left(s_{k,j}^{\text{cal}} \le s\right), \quad k \in \{1, 2\}",
         "F̂_k(s) = (1 / N_cal) Σ_{j=1..N_cal} I(s_{k,j}^cal ≤ s),    for k ∈ {1, 2}"),
        (r"S_{\text{joint}} = \max\!\left(\widehat{F}_1(s_1),\, \widehat{F}_2(s_2)\right)",
         "S_joint = max( F̂_1(s_1),  F̂_2(s_2) )"),
        (r"\text{Flag}_{\text{L1+L2+L3}} = \mathbb{I}\!\left(S_{\text{joint}} \ge q_{\text{joint}}^{(0.95)}\right) \;\lor\; \mathbb{I}\!\left(\text{Layer 3 Verdict} = \text{CONTAIN}\right)",
         "Flag_{L1+L2+L3} = I( S_joint ≥ q_joint^(0.95) )  ∨  I( Layer 3 Verdict = CONTAIN )"),
        (r"\text{MSE}_{\text{win}}(i) = \frac{\sum_{s=0}^{W-1} m_{i,s} \cdot \frac{1}{D}\sum_{d=1}^{D} \left(X_{i,s,d} - \hat{X}_{i,s,d}\right)^2}{\sum_{s=0}^{W-1} m_{i,s}}",
         "MSE_win(i) = [ Σ_{s=0..W-1} m_{i,s} · (1/D) Σ_{d=1..D} (X_{i,s,d} − X̂_{i,s,d})² ] / [ Σ_{s=0..W-1} m_{i,s} ]"),
        (r"\text{MSE}_{\text{step}}(i) = \frac{1}{D}\sum_{d=1}^{D} \left(X_{i,W-1,d} - \hat{X}_{i,W-1,d}\right)^2",
         "MSE_step(i) = (1/D) Σ_{d=1..D} (X_{i,W-1,d} − X̂_{i,W-1,d})²"),
        (r"\log(1 + \max(0, \Delta t))", "log(1 + max(0, Δt))"),
        (r"\log(1 + \text{consecutive tool streak})", "log(1 + consecutive tool streak)"),
        (r"X^{(t)} \in \mathbb{R}^{W \times D}", "X^(t) ∈ ℝ^(W×D)"),
        (r"m^{(t)} \in \{0, 1\}^W", "m^(t) ∈ {0, 1}^W"),
        (r"t \in \{0, \dots, T-1\}", "t ∈ {0, ..., T−1}"),
        (r"m_s^{(t)} = 0", "m_s^(t) = 0"),
        (r"m^{(t)} = \mathbf{1}_W", "m^(t) = 1_W"),
        (r"L \ge \text{min\_calls}", "L ≥ min_calls"),
        (r"z \in [-1, +1]^{16}", "z ∈ [−1, +1]^16"),
        (r"8 \times 30", "8 × 30"),
        (r"15\times", "15×"),
        (r"W \in \{5, 8, 12\}", "W ∈ {5, 8, 12}"),
        (r"\widehat{F}_1, \widehat{F}_2", "F̂_1, F̂_2"),
        (r"p_k = \widehat{F}_k(s_k) \in [0, 1]", "p_k = F̂_k(s_k) ∈ [0, 1]"),
        (r"q_{\text{joint}} = 0.95", "q_joint = 0.95"),
        (r"S_{\text{joint}}", "S_joint"),
        (r"\hat{X}", "X̂"),
        (r"h_T", "h_T"),
        (r"\ge", "≥"),
        (r"\le", "≤"),
        (r"\times", "×"),
        (r"\in", "∈"),
        (r"\dots", "..."),
    ]
    for old, new in replacements:
        s = s.replace(old, new)
    # Strip remaining $$ or $ delimiters around math expressions
    s = re.sub(r"\$\$(.*?)\$\$", r"\1", s)
    s = re.sub(r"\$([^$]+)\$", r"\1", s)
    return s


def add_formatted_runs(p, text: str, base_size: float = 11.0, base_color: RGBColor = RGBColor(26, 26, 26), default_italic: bool = False) -> None:
    """Parse **bold**, *italic*, and `code` tokens into Calibri runs."""
    text = clean_math_and_md(text)
    pattern = re.compile(r"(\*\*.*?\*\*|\*[^*]+?\*|`[^`]+?`)")
    tokens = pattern.split(text)
    for tok in tokens:
        if not tok:
            continue
        run = p.add_run()
        run.font.name = "Calibri"
        run.font.size = Pt(base_size)
        run.font.color.rgb = base_color
        if tok.startswith("**") and tok.endswith("**"):
            inner = tok[2:-2]
            # Strip backticks inside bold
            inner = inner.replace("`", "")
            run.text = inner
            run.bold = True
            run.italic = default_italic
        elif tok.startswith("*") and tok.endswith("*"):
            inner = tok[1:-1].replace("`", "")
            run.text = inner
            run.italic = True
        elif tok.startswith("`") and tok.endswith("`"):
            inner = tok[1:-1]
            run.text = inner
            run.italic = default_italic
        else:
            run.text = tok
            run.italic = default_italic


def build_docx_from_markdown(md_path: Path, fig_path: Path, docx_out: Path) -> None:
    doc = Document()

    # Page margins matching FYP-A Progress Report 1 (1 inch all around)
    for section in doc.sections:
        section.top_margin = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin = Inches(1.0)
        section.right_margin = Inches(1.0)

    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Calibri"
    normal_style.font.size = Pt(11)
    normal_style.font.color.rgb = RGBColor(26, 26, 26)

    lines = md_path.read_text(encoding="utf-8").splitlines()
    i = 0
    n = len(lines)
    in_header_block = True

    while i < n:
        line = lines[i].rstrip()

        # Skip horizontal rules
        if line.strip() == "---":
            in_header_block = False
            i += 1
            continue

        # Skip empty lines
        if not line.strip():
            i += 1
            continue

        # Mermaid block -> insert rendered PNG figure!
        if line.strip().startswith("```mermaid"):
            while i < n and not lines[i].strip().startswith("```", 3):
                i += 1
                if i < n and lines[i].strip() == "```":
                    break
            i += 1
            if fig_path.exists():
                p_img = doc.add_paragraph()
                p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p_img.paragraph_format.space_before = Pt(8)
                p_img.paragraph_format.space_after = Pt(4)
                run_img = p_img.add_run()
                run_img.add_picture(str(fig_path), width=Inches(6.35))
            continue

        # Title (# Agentic AI Security Monitor)
        if line.startswith("# ") and in_header_block:
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(6)
            r = p.add_run(line[2:].strip())
            r.font.name = "Calibri"
            r.font.size = Pt(18)
            r.bold = True
            r.font.color.rgb = RGBColor(17, 24, 39)
            i += 1
            continue

        # Subtitle (## ...) in header block
        if line.startswith("## ") and in_header_block:
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(5)
            r = p.add_run(line[3:].strip())
            r.font.name = "Calibri"
            r.font.size = Pt(12.5)
            r.bold = True
            r.font.color.rgb = RGBColor(17, 24, 39)
            i += 1
            continue

        # Progress Report line (*Progress Report X of 4 | Final Year Project (FYP-B)*)
        if line.startswith("*Progress Report") and in_header_block:
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(12)
            r = p.add_run(line.strip("*").strip())
            r.font.name = "Calibri"
            r.font.size = Pt(10.5)
            r.italic = True
            r.font.color.rgb = RGBColor(89, 89, 89)
            i += 1
            continue

        # Author metadata block lines
        if in_header_block:
            clean_line = line.replace("**", "").strip()
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(3 if "Academic Supervisor" not in clean_line else 14)
            r = p.add_run(clean_line)
            r.font.name = "Calibri"
            r.font.size = Pt(11)
            r.font.color.rgb = RGBColor(26, 26, 26)
            i += 1
            continue

        # Section Heading (## 1. ...)
        if line.startswith("## "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(14)
            p.paragraph_format.space_after = Pt(6)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(line[3:].replace("`", "").strip())
            r.font.name = "Calibri"
            r.font.size = Pt(13.5)
            r.bold = True
            r.font.color.rgb = RGBColor(17, 24, 39)
            i += 1
            continue

        # Subsection Heading (### 1.1 ...)
        if line.startswith("### "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(11)
            p.paragraph_format.space_after = Pt(5)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(line[4:].replace("`", "").strip())
            r.font.name = "Calibri"
            r.font.size = Pt(11.5)
            r.bold = True
            r.font.color.rgb = RGBColor(17, 24, 39)
            i += 1
            continue

        # Sub-subsection Heading (#### 4.1.1 ...)
        if line.startswith("#### "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(9)
            p.paragraph_format.space_after = Pt(4)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(line[5:].replace("`", "").strip())
            r.font.name = "Calibri"
            r.font.size = Pt(11.0)
            r.bold = True
            r.font.color.rgb = RGBColor(31, 41, 55)
            i += 1
            continue

        # Markdown Table
        if line.lstrip().startswith("|"):
            table_lines = []
            while i < n and lines[i].lstrip().startswith("|"):
                table_lines.append(lines[i].strip())
                i += 1
            # Parse rows (skipping separator row like | :--- | :---: |)
            parsed_rows = []
            for tline in table_lines:
                safe_line = tline.replace(r"\|", "\uFFF0")
                raw_cells = [c.strip().replace("\uFFF0", "|") for c in safe_line.strip("|").split("|")]
                if all(re.match(r"^:?-{2,}:?$", c) for c in raw_cells if c):
                    continue
                parsed_rows.append(raw_cells)

            if parsed_rows:
                num_cols = max(len(r) for r in parsed_rows)
                tbl = doc.add_table(rows=len(parsed_rows), cols=num_cols)
                tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
                set_table_borders(tbl, "D0D7DE")

                for r_idx, row_data in enumerate(parsed_rows):
                    row = tbl.rows[r_idx]
                    for c_idx in range(num_cols):
                        cell_text = row_data[c_idx] if c_idx < len(row_data) else ""
                        cell = row.cells[c_idx]
                        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
                        set_cell_margins(cell, top=85, bottom=85, left=110, right=110)
                        if r_idx == 0:
                            set_cell_shading(cell, "E9EEF4")
                        cp = cell.paragraphs[0]
                        cp.paragraph_format.space_before = Pt(1)
                        cp.paragraph_format.space_after = Pt(1)
                        cp.paragraph_format.line_spacing = 1.15
                        if r_idx == 0:
                            clean_hdr = clean_math_and_md(cell_text).replace("**", "").replace("`", "")
                            run = cp.add_run(clean_hdr)
                            run.font.name = "Calibri"
                            run.font.size = Pt(9.5)
                            run.bold = True
                            run.font.color.rgb = RGBColor(17, 24, 39)
                        else:
                            add_formatted_runs(cp, cell_text, base_size=9.2)
            continue

        # Figure / Table caption (*Figure 1. ...* or *Table 1. ...*)
        if (line.startswith("*Figure ") or line.startswith("*Table ")) and line.endswith("*"):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(10)
            p.paragraph_format.line_spacing = 1.25
            if line.startswith("*Figure "):
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            else:
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            add_formatted_runs(p, line[1:-1], base_size=9.5, base_color=RGBColor(55, 65, 81), default_italic=True)
            i += 1
            continue

        # Display equation line ($$...$$)
        if line.strip().startswith("$$") and line.strip().endswith("$$"):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(6)
            eq_txt = clean_math_and_md(line.strip())
            r = p.add_run(eq_txt)
            r.font.name = "Calibri"
            r.font.size = Pt(10.5)
            r.italic = True
            r.font.color.rgb = RGBColor(17, 24, 39)
            i += 1
            continue

        # Bullet or numbered list items
        if re.match(r"^(\s*[-*]\s+|\s*\d+\.\s+)", line):
            indent_level = 1 if line.startswith("   ") else 0
            clean_item = re.sub(r"^\s*([-*]|\d+\.)\s+", "", line)
            prefix_match = re.match(r"^\s*(\d+\.)\s+", line)
            bullet_prefix = f"{prefix_match.group(1)} " if prefix_match else "• "

            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Inches(0.28 * (indent_level + 1))
            p.paragraph_format.first_line_indent = Inches(-0.18)
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(4)
            p.paragraph_format.line_spacing = 1.32
            r_pre = p.add_run(bullet_prefix)
            r_pre.font.name = "Calibri"
            r_pre.font.size = Pt(10.8)
            r_pre.bold = bool(prefix_match)
            add_formatted_runs(p, clean_item, base_size=10.8)
            i += 1
            continue

        # Standard justified body paragraph
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(8)
        p.paragraph_format.line_spacing = 1.38
        add_formatted_runs(p, line, base_size=11.0)
        i += 1

    doc.save(str(docx_out))


def export_docx_to_pdf(docx_paths: list[tuple[Path, Path]]) -> None:
    import win32com.client
    word = win32com.client.DispatchEx("Word.Application")
    word.Visible = False
    word.DisplayAlerts = 0
    try:
        for docx_path, pdf_path in docx_paths:
            doc = word.Documents.Open(str(docx_path.resolve()), ReadOnly=True)
            # wdFormatPDF = 17
            doc.SaveAs2(str(pdf_path.resolve()), FileFormat=17)
            doc.Close(0)
            print(f"Exported PDF: {pdf_path} ({pdf_path.stat().st_size:,} bytes)")
    finally:
        word.Quit()


def main() -> None:
    fig1_pr1 = REPORTS_DIR / "fig1_pr1_architecture.png"
    fig1_pr2 = REPORTS_DIR / "fig1_pr2_lstm_ae.png"
    generate_pr1_figure(fig1_pr1)
    generate_pr2_figure(fig1_pr2)

    pr1_md = REPORTS_DIR / "fyp_b_progress_report_1.md"
    pr2_md = REPORTS_DIR / "fyp_b_progress_report_2.md"

    pr1_docx = REPORTS_DIR / "FYP_B_Progress_Report_1.docx"
    pr2_docx = REPORTS_DIR / "FYP_B_Progress_Report_2.docx"
    pr1_pdf = REPORTS_DIR / "FYP_B_Progress_Report_1.pdf"
    pr2_pdf = REPORTS_DIR / "FYP_B_Progress_Report_2.pdf"

    build_docx_from_markdown(pr1_md, fig1_pr1, pr1_docx)
    build_docx_from_markdown(pr2_md, fig1_pr2, pr2_docx)
    print(f"Built DOCX: {pr1_docx.name}, {pr2_docx.name}")

    export_docx_to_pdf([(pr1_docx, pr1_pdf), (pr2_docx, pr2_pdf)])

    if ARTIFACT_DIR.exists():
        for f in [pr1_pdf, pr2_pdf, pr1_docx, pr2_docx]:
            shutil.copy2(f, ARTIFACT_DIR / f.name)
            print(f"Copied to artifact dir: {ARTIFACT_DIR / f.name}")


if __name__ == "__main__":
    main()
