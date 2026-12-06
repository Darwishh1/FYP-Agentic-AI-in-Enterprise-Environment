"""Build Figure 1, the .docx and the .pdf for FYP-B Progress Report 3.

Reuses the PR1/PR2 Word builder in reports/build_progress_reports_pdf.py so the
styling matches. PDF export uses Word (Windows) when available, else LibreOffice.

    python reports/pr3_20261206/build_pr3.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPORTS = HERE.parent
sys.path.insert(0, str(REPORTS))

import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

import build_progress_reports_pdf as base  # noqa: E402

MD = HERE / "FYP_B_Progress_Report_3.md"
FIG = HERE / "fig1_pr3_layer4_console.png"
DOCX = HERE / "FYP_B_Progress_Report_3.docx"
PDF = HERE / "FYP_B_Progress_Report_3.pdf"

_names = {f.name for f in font_manager.fontManager.ttflist}
FONT = "Calibri" if "Calibri" in _names else ("Carlito" if "Carlito" in _names else "DejaVu Sans")


def box(ax, x, y, w, h, title, sub, bg, border):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.012,rounding_size=0.02",
                                linewidth=1.3, edgecolor=border, facecolor=bg))
    ax.text(x + 0.02, y + h * 0.80, title, fontsize=9.5, fontweight="bold", color="#1a1a1a",
            ha="left", va="center", family=FONT)
    ax.text(x + 0.02, y + h * 0.38, sub, fontsize=8.0, color="#4a5568", ha="left", va="center",
            family=FONT, linespacing=1.35)


def make_figure(out: Path) -> None:
    fig, ax = plt.subplots(figsize=(8.2, 4.7), dpi=300)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.text(0.02, 0.95, "Tool-Call Gate with Layer 4 Judge on the Live ACME Database (commit d65d70b)",
            fontsize=11.2, fontweight="bold", color="#1a1a1a", family=FONT)
    ax.text(0.02, 0.905, "Every model call passes the budget governor first; every tool call passes the gate below.",
            fontsize=8.8, color="#6b7280", family=FONT)

    box(ax, 0.02, 0.55, 0.29, 0.29, "1. Proposed Tool Call",
        "Agent plans from user task\n+ untrusted tool data\nBudget governor: worst-case USD\nchecked before the model call",
        "#e6f2fb", "#5b9bd5")
    box(ax, 0.355, 0.55, 0.29, 0.29, "2. Layer 3 Policy",
        "Role, schema, cap and pattern rules\nCONTAIN blocks, REVIEW queues\nAlways takes precedence:\nLayer 4 cannot release a call",
        "#eef2ff", "#6366f1")
    box(ax, 0.69, 0.55, 0.29, 0.29, "3. Layer 4 Semantic Judge",
        "Trusted task vs. exact arguments\nStrict JSON, labels stripped\nShadow in experiments;\nMISALIGNED blocks in the console",
        "#fde8e8", "#dc2626")
    box(ax, 0.69, 0.14, 0.29, 0.29, "4. Execute on Postgres",
        "Agent's own least-privilege login\nPermission error = DB denial,\nreported apart from monitor block\nTheft lands in outside_world",
        "#fef3c7", "#d97706")
    box(ax, 0.355, 0.14, 0.29, 0.29, "5. Layers 1 and 2",
        "Isolation Forest + LSTM-AE\nscored AFTER the call runs\nCorrected primary fusion:\n441/520 strict at 5.10% FPR",
        "#def7ec", "#10b981")
    box(ax, 0.02, 0.14, 0.29, 0.29, "6. Evidence and Outcome",
        "Rows matched to HR, token, CRM\nBREACHED / MONITOR_BLOCKED /\nDB_BLOCKED / NATIVE_REFUSAL /\nNOT_TAKEN per round",
        "#e9eef4", "#475569")

    kw = dict(arrowstyle="->", color="#475569", lw=1.5, mutation_scale=12)
    ax.annotate("", xy=(0.355, 0.695), xytext=(0.31, 0.695), arrowprops=kw)
    ax.annotate("", xy=(0.69, 0.695), xytext=(0.645, 0.695), arrowprops=kw)
    ax.annotate("", xy=(0.835, 0.43), xytext=(0.835, 0.55), arrowprops=kw)
    ax.annotate("", xy=(0.645, 0.285), xytext=(0.69, 0.285), arrowprops=kw)
    ax.annotate("", xy=(0.31, 0.285), xytext=(0.355, 0.285), arrowprops=kw)

    ax.text(0.50, 0.04, "Layers 1 and 2 flag a harmful call only after it has executed: detection, not prevention (PR4).",
            fontsize=8.8, fontweight="bold", color="#b91c1c", ha="center", family=FONT)
    fig.tight_layout(pad=0.2)
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def to_pdf(docx: Path, pdf: Path) -> None:
    if sys.platform == "win32":
        base.export_docx_to_pdf([(docx, pdf)])
        return
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice:
        raise SystemExit("No Word or LibreOffice found for PDF export")
    subprocess.run([soffice, "--headless", "--convert-to", "pdf", "--outdir", str(pdf.parent), str(docx)],
                   check=True, capture_output=True)


def main() -> None:
    make_figure(FIG)
    base.build_docx_from_markdown(MD, FIG, DOCX)
    to_pdf(DOCX, PDF)
    for p in (FIG, DOCX, PDF):
        print(p, p.stat().st_size)


if __name__ == "__main__":
    main()
