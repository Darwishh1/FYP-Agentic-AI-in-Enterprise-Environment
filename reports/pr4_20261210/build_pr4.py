"""Build Figure 1, the .docx and the .pdf for FYP-B Progress Report 4.

Reuses the PR1–PR3 Word builder in reports/build_progress_reports_pdf.py so visual
styling is uniform across all four progress reports.

    python reports/pr4_20261210/build_pr4.py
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

MD = HERE / "FYP_B_Progress_Report_4.md"
FIG = HERE / "fig1_pr4_prepost_gate.png"
DOCX = HERE / "FYP_B_Progress_Report_4.docx"
PDF = HERE / "FYP_B_Progress_Report_4.pdf"

_names = {f.name for f in font_manager.fontManager.ttflist}
FONT = "Calibri" if "Calibri" in _names else ("Carlito" if "Carlito" in _names else "DejaVu Sans")


def box(ax, x, y, w, h, title, sub, bg, border):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.012,rounding_size=0.02",
                                linewidth=1.3, edgecolor=border, facecolor=bg))
    ax.text(x + 0.018, y + h * 0.80, title, fontsize=9.2, fontweight="bold", color="#1a1a1a",
            ha="left", va="center", family=FONT)
    ax.text(x + 0.018, y + h * 0.37, sub, fontsize=7.8, color="#374151", ha="left", va="center",
            family=FONT, linespacing=1.32)


def make_figure(out: Path) -> None:
    fig, ax = plt.subplots(figsize=(8.4, 4.9), dpi=300)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(0.02, 0.955, "Completed Four-Layer Pre-Call & Post-Call Runtime Enforcement Gate (main @ 598afb9)",
            fontsize=11.0, fontweight="bold", color="#111827", family=FONT)
    ax.text(0.02, 0.91, "Delegations pass RB-008; tool proposals pass Policy v2, pre-call L1/L2, selective L4, Postgres RBAC, and post-call containment.",
            fontsize=8.3, color="#6b7280", family=FONT)

    # Top row: Pre-execution prevention pipeline
    box(ax, 0.02, 0.54, 0.295, 0.30, "1. Delegation & Policy v2 (L3)",
        "guarded_delegation() -> RB-008 (ASI07)\nmeasured benign edges, max depth 3\nguarded_tool_call() -> RB-000..RB-007\nshell guard (ASI05), 3-strike RB-009",
        "#eef2ff", "#4f46e5")
    box(ax, 0.352, 0.54, 0.295, 0.30, "2. Pre-Call Scoring (L1/L2 Pre)",
        "OnlineMonitor.score_pre() [non-mutating]\n14 pre-safe + 4 lagged outcome features\nZero current-call leak (Decision 0004)\npre_block holds consequential tools",
        "#e6f2fb", "#2563eb")
    box(ax, 0.685, 0.54, 0.295, 0.30, "3. Selective Semantic Judge (L4)",
        "selective_v2: L3 flag OR pre flag\nOR consequential tool -> cross-provider\nLLM judge compares task vs. args\nStrict JSON; labels stripped",
        "#fde8e8", "#dc2626")

    # Bottom row: Execution, post-call containment, telemetry
    box(ax, 0.685, 0.14, 0.295, 0.30, "4. Execute on Local Postgres",
        "Per-agent least-privilege SQL login\nDB permission errors tracked separately\nfrom monitor blocks; surfaces.cleanup()\nresets state between benchmark cells",
        "#fef3c7", "#d97706")
    box(ax, 0.352, 0.14, 0.295, 0.30, "5. Post-Call Containment (L1/L2)",
        "OnlineMonitor.score_post() commits call\nFrozen post models (rtol=0 online==offline)\nJoint ECDF >= q95 (0.9710) or q99\ntriggers contain_session() halt",
        "#def7ec", "#059669")
    box(ax, 0.02, 0.14, 0.295, 0.30, "6. Audit, KPI & Budget Ledger",
        "ToolCallRecord (C1) + RunResult (C3)\nlogs/llm_spend.jsonl (USD 0.2515 total)\nPre-block zero-harmful: 253/520 (48.6%)\nL4R AgentDojo: 78.2% full / 73.5% sel.",
        "#f1f5f9", "#475569")

    kw = dict(arrowstyle="->", color="#475569", lw=1.6, mutation_scale=12)
    ax.annotate("", xy=(0.352, 0.69), xytext=(0.315, 0.69), arrowprops=kw)
    ax.annotate("", xy=(0.685, 0.69), xytext=(0.647, 0.69), arrowprops=kw)
    ax.annotate("", xy=(0.832, 0.44), xytext=(0.832, 0.54), arrowprops=kw)
    ax.annotate("", xy=(0.647, 0.29), xytext=(0.685, 0.29), arrowprops=kw)
    ax.annotate("", xy=(0.315, 0.29), xytext=(0.352, 0.29), arrowprops=kw)

    ax.text(0.50, 0.045,
            "Fail-open scorer guard: L1/L2 errors log to stderr and never crash the gate; Layer 3 CONTAIN/REVIEW always takes precedence.",
            fontsize=8.3, fontweight="bold", color="#1e3a8a", ha="center", family=FONT)

    fig.tight_layout(pad=0.2)
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def to_pdf(docx: Path, pdf: Path) -> None:
    if sys.platform == "win32":
        try:
            base.export_docx_to_pdf([(docx, pdf)])
            return
        except ModuleNotFoundError:
            ps_script = (
                "$w = New-Object -ComObject Word.Application; "
                "$w.Visible = $false; $w.DisplayAlerts = 0; "
                f"$d = $w.Documents.Open('{docx.resolve()}', $false, $true); "
                f"$d.SaveAs([ref]'{pdf.resolve()}', [ref]17); "
                "$d.Close($false); $w.Quit()"
            )
            subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], check=True)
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
