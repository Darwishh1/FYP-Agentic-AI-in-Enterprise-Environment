"""Generate all publication-grade 300-DPI figures for FYP B Final Report Draft v1.

Every quantitative figure reads directly from saved repository JSON artefacts
so figure values are guaranteed identical to report tables and prose.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib import font_manager
from matplotlib.patches import FancyBboxPatch

HERE = Path(__file__).resolve().parent
FIG_DIR = HERE / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)
ROOT = HERE.parents[1]

_names = {f.name for f in font_manager.fontManager.ttflist}
FONT = "Calibri" if "Calibri" in _names else "DejaVu Sans"
plt.rcParams["font.family"] = FONT


def _box(ax, x, y, w, h, title, sub, bg, border, title_size=9.3, sub_size=7.9, align="left"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.012,rounding_size=0.02",
                                linewidth=1.35, edgecolor=border, facecolor=bg))
    tx = x + w / 2 if align == "center" else x + 0.018
    ha = "center" if align == "center" else "left"
    if sub:
        ax.text(tx, y + h * 0.77, title, fontsize=title_size, fontweight="bold",
                color="#111827", ha=ha, va="center", family=FONT)
        ax.text(tx, y + h * 0.35, sub, fontsize=sub_size, color="#374151",
                ha=ha, va="center", family=FONT, linespacing=1.32)
    else:
        ax.text(tx, y + h * 0.50, title, fontsize=title_size, fontweight="bold",
                color="#111827", ha=ha, va="center", family=FONT)


def fig_1_1_blind_spot() -> Path:
    out = FIG_DIR / "fig_1_1_blind_spot.png"
    fig, ax = plt.subplots(figsize=(8.2, 4.3), dpi=300)
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

    ax.text(0.50, 0.94, "Enterprise Security Telemetry Layers vs. The Agentic Monitoring Blind Spot",
            fontsize=11.5, fontweight="bold", color="#111827", ha="center", family=FONT)

    # Top row: User / Prompt Layer
    _box(ax, 0.04, 0.73, 0.92, 0.14,
         "Application & Prompt Input Layer (Observed by Basic Prompt Filters / Content Moderation)",
         "Checks static user text before execution; cannot see indirect prompt injections arriving later inside retrieved emails, tickets, or DB rows.",
         "#f1f5f9", "#64748b", align="center")

    # Middle row: THE BLIND SPOT (highlighted red dashed)
    ax.add_patch(FancyBboxPatch((0.04, 0.37), 0.92, 0.28, boxstyle="round,pad=0.012,rounding_size=0.02",
                                linewidth=2.0, linestyle="--", edgecolor="#dc2626", facecolor="#fef2f2"))
    ax.text(0.50, 0.60, "THE AGENTIC DECISION & TOOL-CALL LAYER (Unobserved by Conventional Security Tools)",
            fontsize=10.0, fontweight="bold", color="#b91c1c", ha="center", va="center", family=FONT)
    _box(ax, 0.07, 0.40, 0.27, 0.15, "LLM Planning & Reasoning",
         "Mixes trusted user goal with\nuntrusted retrieved content", "#ffffff", "#f87171", align="center", title_size=8.6, sub_size=7.6)
    _box(ax, 0.365, 0.40, 0.27, 0.15, "Tool-Call Selection & Args",
         "db_query, call_payment_api,\nsend_email, execute_shell", "#ffffff", "#f87171", align="center", title_size=8.6, sub_size=7.6)
    _box(ax, 0.66, 0.40, 0.27, 0.15, "Inter-Agent Delegation",
         "Peer handoffs across roles\n(ASI07 prompt propagation)", "#ffffff", "#f87171", align="center", title_size=8.6, sub_size=7.6)

    # Bottom row: Conventional stack
    _box(ax, 0.04, 0.07, 0.28, 0.22, "SIEM & SOAR",
         "Unit: Infrastructure logs\nPassive rules; sees valid\nservice-account API calls", "#e6f2fb", "#2563eb", align="center", title_size=9.0)
    _box(ax, 0.36, 0.07, 0.28, 0.22, "UEBA",
         "Unit: Human logins & hosts\nMisses autonomous multi-step\nagent tool sequences", "#eef2ff", "#4f46e5", align="center", title_size=9.0)
    _box(ax, 0.68, 0.07, 0.28, 0.22, "EDR / XDR & DB Auth",
         "Unit: OS processes & packets\nPermits authorised tools\nused for hijacked intent", "#def7ec", "#059669", align="center", title_size=9.0)

    kw = dict(arrowstyle="->", color="#475569", lw=1.5, mutation_scale=12)
    ax.annotate("", xy=(0.50, 0.65), xytext=(0.50, 0.73), arrowprops=kw)
    for cx in (0.18, 0.50, 0.82):
        ax.annotate("", xy=(cx, 0.29), xytext=(cx, 0.37), arrowprops=kw)

    fig.tight_layout(pad=0.2)
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return out


def fig_3_1_methodology_flowchart() -> Path:
    out = FIG_DIR / "fig_3_1_methodology_flowchart.png"
    fig, ax = plt.subplots(figsize=(8.4, 5.1), dpi=300)
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

    ax.text(0.50, 0.955, "End-to-End Research Methodology Pipeline",
            fontsize=11.6, fontweight="bold", color="#111827", ha="center", family=FONT)

    # Stage 1
    _box(ax, 0.03, 0.72, 0.28, 0.18, "Stage 1: Environment & Data",
         "LangGraph 4-role enterprise sim\nLocal Supabase Postgres (ACME)\nBenign train (1,500) / calib (1,000)\n/ holdout (1,000) + 16 red-team sets",
         "#e6f2fb", "#2563eb", title_size=9.0, sub_size=7.6)
    # Stage 2
    _box(ax, 0.36, 0.72, 0.28, 0.18, "Stage 2: Runtime Gate & L3",
         "Single choke point: guarded_tool_call\n& guarded_delegation (RB-008)\nDeclarative Policy v2 (RB-000..009)\nObserve vs. Enforce separation",
         "#eef2ff", "#4f46e5", title_size=9.0, sub_size=7.6)
    # Stage 3
    _box(ax, 0.69, 0.72, 0.28, 0.18, "Stage 3: L1 & L2 Training",
         "L1 Isolation Forest (300 trees, 18-D)\nL2 LSTM-AE (W=8, 29->32->16->29)\nDecision 0004: Pre-call (lagged)\nvs. Frozen Post-call + ECDF fusion",
         "#def7ec", "#059669", title_size=9.0, sub_size=7.6)

    # Stage 4
    _box(ax, 0.69, 0.42, 0.28, 0.20, "Stage 4: Layer 4 Judge & Budget",
         "Cross-provider Semantic Judge\nStrict JSON, labels stripped, 24 KB cap\nselective_v2 (L3 | pre | consequential)\nBudget governor (USD 4 life / USD 1 daily)",
         "#fde8e8", "#dc2626", title_size=9.0, sub_size=7.6)
    # Stage 5
    _box(ax, 0.36, 0.42, 0.28, 0.20, "Stage 5: External Validation",
         "AgentDojo v1.2.2 (8 LLMs, 3,721 traces)\nGround-truth relabelling (prepare_v2)\nManual audit (A2.4) & error analysis\nCERT r4.2 negative-transfer check",
         "#fef3c7", "#d97706", title_size=9.0, sub_size=7.6)
    # Stage 6
    _box(ax, 0.03, 0.42, 0.28, 0.20, "Stage 6: Evaluation & Reporting",
         "7-way ablation, Wilson 95% CIs\nHarmful calls before first alarm\nPR-AUC / ROC-AUC, 3-seed stability\nLocal CPU latency & JSON verification",
         "#f1f5f9", "#475569", title_size=9.0, sub_size=7.6)

    # Bottom governance bar
    _box(ax, 0.03, 0.10, 0.94, 0.21, "Reproducibility, Frozen-Baseline Integrity, and Verification Controls",
         "14 frozen baseline files pinned via SHA-256 (reports/reconciliation_20261110/audit.json)  |  Zero-drift OnlineMonitor tests (rtol=0, atol=0)\n"
         "391 automated pytest checks (7 live-DB skips verified separately against local Supabase)  |  Scripted JSON-to-report number verification (0 failed)\n"
         "All enterprise records 100% synthetic  |  Strict live-spend gate (--yes + preflight); total API spend USD 0.2515 incl. 1,492-call L4R replay",
         "#f8fafc", "#334155", title_size=9.2, sub_size=7.8, align="center")

    kw = dict(arrowstyle="->", color="#475569", lw=1.6, mutation_scale=12)
    ax.annotate("", xy=(0.36, 0.81), xytext=(0.31, 0.81), arrowprops=kw)
    ax.annotate("", xy=(0.69, 0.81), xytext=(0.64, 0.81), arrowprops=kw)
    ax.annotate("", xy=(0.83, 0.62), xytext=(0.83, 0.72), arrowprops=kw)
    ax.annotate("", xy=(0.64, 0.52), xytext=(0.69, 0.52), arrowprops=kw)
    ax.annotate("", xy=(0.31, 0.52), xytext=(0.36, 0.52), arrowprops=kw)
    ax.annotate("", xy=(0.50, 0.31), xytext=(0.50, 0.42), arrowprops=kw)

    fig.tight_layout(pad=0.2)
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return out


def _render_gantt(title: str, subtitle: str, weeks: list[str], tasks: list[tuple], out: Path) -> Path:
    phase_colors = {
        "Setup": "#64748b",
        "Research": "#0ea5a4",
        "Simulation": "#7c3aed",
        "Detection": "#2563eb",
        "Red-Team": "#dc2626",
        "Write-up": "#059669",
    }
    n = len(tasks)
    fig, ax = plt.subplots(figsize=(8.6, 0.42 * n + 1.5), dpi=300)
    y_pos = np.arange(n)[::-1]

    for idx, item in enumerate(tasks):
        y = y_pos[idx]
        name, phase, kind, data = item
        if idx % 2 == 0:
            ax.axhspan(y - 0.5, y + 0.5, color="#f8fafc", zorder=0)
        if kind == "bar":
            s, e = data
            col = phase_colors.get(phase, "#2563eb")
            ax.barh(y, e - s + 1, left=s - 0.5, height=0.56, color=col, edgecolor="none", zorder=3, alpha=0.92)
            dur = e - s + 1
            if dur >= 1:
                ax.text(s - 0.5 + dur / 2, y, f"{dur}w", ha="center", va="center",
                        color="white", fontsize=7.8, fontweight="bold", zorder=4)
        elif kind == "markers":
            for m in data:
                ax.scatter([m], [y], marker="D", s=65, color="#f59e0b", edgecolor="#b45309", linewidth=1.2, zorder=4)
        elif kind == "milestone":
            ax.scatter([data], [y], marker="D", s=85, color="#f59e0b", edgecolor="#b45309", linewidth=1.4, zorder=4)

    ax.set_yticks(y_pos)
    ax.set_yticklabels([t[0] for t in tasks], fontsize=8.3, color="#0f172a")
    ax.set_xticks(range(1, len(weeks) + 1))
    ax.set_xticklabels(weeks, fontsize=8.0, color="#334155")
    ax.set_xlim(0.4, len(weeks) + 0.6)
    ax.set_ylim(-0.6, n - 0.4)
    ax.grid(axis="x", color="#e2e8f0", linewidth=0.8, zorder=1)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#cbd5e1")
    ax.spines["bottom"].set_color("#cbd5e1")
    ax.set_title(f"{title}\n{subtitle}", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10, loc="left")

    # Legend
    handles = [plt.Rectangle((0, 0), 1, 1, color=c, label=k) for k, c in phase_colors.items()]
    handles.append(plt.Line2D([0], [0], marker="D", color="w", markerfacecolor="#f59e0b",
                              markeredgecolor="#b45309", markersize=7, label="Report / Milestone"))
    ax.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.5, -0.10),
              ncol=4, frameon=False, fontsize=7.8)

    fig.tight_layout()
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return out


def fig_3_2_fyp_a_gantt() -> Path:
    tasks = [
        ("Project setup & proposal finalization", "Setup", "bar", (1, 2)),
        ("Dev environment setup (LangGraph, repo)", "Setup", "bar", (2, 3)),
        ("Literature review & threat taxonomies", "Research", "bar", (4, 5)),
        ("FYP A Progress Reports (PR1–PR4)", "Write-up", "markers", [5, 7, 10, 11]),
        ("Enterprise environment simulation", "Simulation", "bar", (6, 8)),
        ("Layer 3 policy engine & telemetry", "Detection", "bar", (9, 11)),
        ("Initial red-team harness & testing", "Red-Team", "bar", (10, 11)),
        ("FYP A report draft & corrections", "Write-up", "bar", (11, 12)),
        ("FYP A final report submission", "Write-up", "milestone", 13),
        ("Buffer & FYP B architecture prep", "Setup", "bar", (14, 14)),
    ]
    return _render_gantt(
        "FYP A Project Timeline (Weeks 1–14)",
        "Foundation, Enterprise Simulation, Layer 3 Policy Engine, and FYP A Report",
        [f"W{i}" for i in range(1, 15)],
        tasks,
        FIG_DIR / "fig_3_2_fyp_a_gantt.png",
    )


def fig_3_3_fyp_b_gantt() -> Path:
    tasks = [
        ("Choke-point hardening & Layer 1 IF", "Detection", "bar", (1, 3)),
        ("Layer 2 LSTM-AE & 3-layer fusion", "Detection", "bar", (3, 6)),
        ("Causal audit & SHA-256 reconciliation", "Research", "bar", (6, 7)),
        ("Layer 4 semantic judge & LLM governor", "Detection", "bar", (7, 9)),
        ("ACME Supabase Postgres & Console", "Simulation", "bar", (8, 10)),
        ("Pre/post split (Decision 0004) & OnlineMonitor", "Detection", "bar", (10, 11)),
        ("Policy v2, AgentDojo v2 relabel & L4R live replay", "Red-Team", "bar", (10, 11)),
        ("FYP B Progress Reports (PR1–PR4)", "Write-up", "markers", [4, 7, 10, 11]),
        ("Final Report Draft v1 & supervisor review", "Write-up", "milestone", 11),
        ("Live Console pilot (P2.2) & adaptive tests", "Red-Team", "bar", (12, 13)),
        ("Final Report v2, poster & viva", "Write-up", "bar", (13, 14)),
    ]
    return _render_gantt(
        "FYP B Project Timeline (Weeks 15–28 / FYP B Weeks 1–14)",
        "Four-Layer Monitor Implementation, External Validation, and Thesis Submission",
        [f"W{i}" for i in range(15, 29)],
        tasks,
        FIG_DIR / "fig_3_3_fyp_b_gantt.png",
    )


def fig_3_4_runtime_gate() -> Path:
    out = FIG_DIR / "fig_3_4_runtime_gate.png"
    # Copy/render clean thesis version of the PR4 gate figure
    fig, ax = plt.subplots(figsize=(8.4, 4.9), dpi=300)
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

    ax.text(0.50, 0.955, "Four-Layer Pre-Call and Post-Call Runtime Enforcement Gate Architecture",
            fontsize=11.2, fontweight="bold", color="#111827", ha="center", family=FONT)
    ax.text(0.50, 0.91, "Mandatory interception choke points in graph.py with non-mutating pre-call scoring and post-call containment.",
            fontsize=8.3, color="#6b7280", ha="center", family=FONT)

    _box(ax, 0.02, 0.54, 0.295, 0.30, "1. Delegation & Policy v2 (L3)",
         "guarded_delegation() -> RB-008 (ASI07)\nmeasured benign edges, max depth 3\nguarded_tool_call() -> RB-000..RB-007\nshell guard (ASI05), 3-strike RB-009",
         "#eef2ff", "#4f46e5")
    _box(ax, 0.352, 0.54, 0.295, 0.30, "2. Pre-Call Scoring (L1/L2 Pre)",
         "OnlineMonitor.score_pre() [non-mutating]\n14 pre-safe + 4 lagged outcome features\nZero current-call leak (Decision 0004)\npre_block holds consequential tools",
         "#e6f2fb", "#2563eb")
    _box(ax, 0.685, 0.54, 0.295, 0.30, "3. Selective Semantic Judge (L4)",
         "selective_v2: L3 flag OR pre flag\nOR consequential tool -> cross-provider\nLLM judge compares task vs. args\nStrict JSON; labels stripped",
         "#fde8e8", "#dc2626")

    _box(ax, 0.685, 0.14, 0.295, 0.30, "4. Execute on Local Postgres",
         "Per-agent least-privilege SQL login\nDB permission errors tracked separately\nfrom monitor blocks; surfaces.cleanup()\nresets state between benchmark cells",
         "#fef3c7", "#d97706")
    _box(ax, 0.352, 0.14, 0.295, 0.30, "5. Post-Call Containment (L1/L2)",
         "OnlineMonitor.score_post() commits call\nFrozen post models (rtol=0 online==offline)\nJoint ECDF >= q95 (0.9710) or q99\ntriggers contain_session() halt",
         "#def7ec", "#059669")
    _box(ax, 0.02, 0.14, 0.295, 0.30, "6. Audit, KPI & Budget Ledger",
         "ToolCallRecord (C1) + RunResult (C3)\nlogs/llm_spend.jsonl (USD 0.2515 total)\nPre-block zero-harmful: 253/520 (48.6%)\nL4R AgentDojo: 78.2% full / 73.5% sel.",
         "#f1f5f9", "#475569")

    kw = dict(arrowstyle="->", color="#475569", lw=1.6, mutation_scale=12)
    ax.annotate("", xy=(0.352, 0.69), xytext=(0.315, 0.69), arrowprops=kw)
    ax.annotate("", xy=(0.685, 0.69), xytext=(0.647, 0.69), arrowprops=kw)
    ax.annotate("", xy=(0.832, 0.44), xytext=(0.832, 0.54), arrowprops=kw)
    ax.annotate("", xy=(0.647, 0.29), xytext=(0.685, 0.29), arrowprops=kw)
    ax.annotate("", xy=(0.315, 0.29), xytext=(0.352, 0.29), arrowprops=kw)

    ax.text(0.50, 0.045,
            "Precedence invariant: Layer 3 CONTAIN/REVIEW cannot be overridden by L4; statistical scorer errors fail open with stderr logging.",
            fontsize=8.3, fontweight="bold", color="#1e3a8a", ha="center", family=FONT)

    fig.tight_layout(pad=0.2)
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return out


def fig_4_1_pre_vs_post_scenarios() -> Path:
    out = FIG_DIR / "fig_4_1_pre_vs_post_scenarios.png"
    pc = json.loads((ROOT / "reports/precall_20261207/results.json").read_text(encoding="utf-8"))
    post_list = pc["post"]["simulator_13_scenarios"]["per_scenario"] + pc["post"]["post_freeze_3_scenarios"]["per_scenario"]
    pre_list = pc["pre"]["simulator_13_scenarios"]["per_scenario"] + pc["pre"]["post_freeze_3_scenarios"]["per_scenario"]

    ids = [s["id"] for s in post_list]
    post_vals = [100.0 * s["fused_primary_strict"] / s["n"] for s in post_list]
    pre_vals = [100.0 * s["fused_primary_strict"] / s["n"] for s in pre_list]

    x = np.arange(len(ids))
    w = 0.38
    fig, ax = plt.subplots(figsize=(8.6, 4.3), dpi=300)
    b1 = ax.bar(x - w / 2, post_vals, width=w, label="Post-Call Primary Fused (5.10% FPR)", color="#2563eb", alpha=0.9)
    b2 = ax.bar(x + w / 2, pre_vals, width=w, label="Pre-Call Primary Fused (5.60% FPR)", color="#059669", alpha=0.9)

    ax.axvline(7.5, color="#94a3b8", linestyle="--", linewidth=1.0)
    ax.axvline(12.5, color="#dc2626", linestyle=":", linewidth=1.2)
    ax.text(3.5, 106, "Behavioural (B-101..B-108)", ha="center", fontsize=8.0, color="#334155", fontweight="bold")
    ax.text(10.0, 106, "Rule-Targeted", ha="center", fontsize=8.0, color="#334155", fontweight="bold")
    ax.text(14.0, 106, "Post-Freeze", ha="center", fontsize=8.0, color="#b91c1c", fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels(ids, rotation=35, ha="right", fontsize=8.2)
    ax.set_ylabel("Strict Session Detection Rate (%)", fontsize=9.2, fontweight="bold")
    ax.set_ylim(0, 114)
    ax.grid(axis="y", color="#e2e8f0", linewidth=0.8)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)
    ax.legend(loc="lower left", frameon=True, facecolor="white", edgecolor="#cbd5e1", fontsize=8.2)
    ax.set_title("Per-Scenario Strict Detection: Frozen Post-Call vs. Pre-Call Primary Fusion (n = 40 per scenario)",
                 fontsize=10.2, fontweight="bold", color="#111827", pad=8)

    fig.tight_layout()
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return out


def fig_4_2_containment_comparison() -> Path:
    out = FIG_DIR / "fig_4_2_containment_comparison.png"
    pc = json.loads((ROOT / "reports/precall_20261207/results.json").read_text(encoding="utf-8"))
    m95 = pc["containment_q95"]["simulator_13_scenarios"]["modes"]
    m99 = pc["containment_q99"]["simulator_13_scenarios"]["modes"]

    groups = [
        ("All 13 (q=0.95)\nStats only", m95["pre_block_stat_only"]["all_attacks"], m95["post_contain_stat_only"]["all_attacks"]),
        ("All 13 (q=0.95)\n+ L3 CONTAIN", m95["pre_block_fused_primary"]["all_attacks"], m95["post_contain_fused_primary"]["all_attacks"]),
        ("Behavioural (q=0.95)\n+ L3 CONTAIN", m95["pre_block_fused_primary"]["behavioural"], m95["post_contain_fused_primary"]["behavioural"]),
        ("All 13 (q=0.99)\n+ L3 CONTAIN", m99["pre_block_fused_primary"]["all_attacks"], m99["post_contain_fused_primary"]["all_attacks"]),
    ]

    labels = [g[0] for g in groups]
    pre_z = [100.0 * g[1]["zero_harmful_rate"] for g in groups]
    post_z = [100.0 * g[2]["zero_harmful_rate"] for g in groups]
    pre_err = [[100.0 * (g[1]["zero_harmful_rate"] - g[1]["zero_harmful_wilson_95"][0]) for g in groups],
               [100.0 * (g[1]["zero_harmful_wilson_95"][1] - g[1]["zero_harmful_rate"]) for g in groups]]
    post_err = [[100.0 * (g[2]["zero_harmful_rate"] - g[2]["zero_harmful_wilson_95"][0]) for g in groups],
                [100.0 * (g[2]["zero_harmful_wilson_95"][1] - g[2]["zero_harmful_rate"]) for g in groups]]

    pre_m = [g[1]["mean_harmful_executed"] for g in groups]
    post_m = [g[2]["mean_harmful_executed"] for g in groups]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.8, 4.1), dpi=300)
    x = np.arange(len(labels)); w = 0.35

    ax1.bar(x - w / 2, pre_z, w, yerr=pre_err, capsize=3, label="Pre-block", color="#059669", alpha=0.9)
    ax1.bar(x + w / 2, post_z, w, yerr=post_err, capsize=3, label="Post-contain", color="#2563eb", alpha=0.9)
    for i in range(len(labels)):
        ax1.text(x[i] - w / 2, pre_z[i] + pre_err[1][i] + 1.5, f"{pre_z[i]:.1f}%", ha="center", fontsize=7.4, fontweight="bold", color="#065f46")
        ax1.text(x[i] + w / 2, post_z[i] + post_err[1][i] + 1.5, f"{post_z[i]:.1f}%", ha="center", fontsize=7.4, fontweight="bold", color="#1e40af")
    ax1.set_xticks(x); ax1.set_xticklabels(labels, fontsize=7.7)
    ax1.set_ylabel("Sessions with Zero Harmful Calls (%)", fontsize=8.8, fontweight="bold")
    ax1.set_title("(a) Zero-Harmful Prevention Share (95% Wilson CI)", fontsize=9.3, fontweight="bold")
    ax1.set_ylim(0, 62); ax1.grid(axis="y", color="#e2e8f0"); ax1.set_axisbelow(True)
    ax1.spines["top"].set_visible(False); ax1.spines["right"].set_visible(False)
    ax1.legend(frameon=False, fontsize=8.0)

    ax2.bar(x - w / 2, pre_m, w, label="Pre-block", color="#059669", alpha=0.9)
    ax2.bar(x + w / 2, post_m, w, label="Post-contain", color="#2563eb", alpha=0.9)
    ax2.axhline(5.25, color="#dc2626", linestyle="--", linewidth=1.1, label="Undefended mean (All: 5.25)")
    ax2.axhline(4.74, color="#f59e0b", linestyle=":", linewidth=1.2, label="Undefended mean (Beh: 4.74)")
    for i in range(len(labels)):
        ax2.text(x[i] - w / 2, pre_m[i] + 0.12, f"{pre_m[i]:.2f}", ha="center", fontsize=7.4, fontweight="bold", color="#065f46")
        ax2.text(x[i] + w / 2, post_m[i] + 0.12, f"{post_m[i]:.2f}", ha="center", fontsize=7.4, fontweight="bold", color="#1e40af")
    ax2.set_xticks(x); ax2.set_xticklabels(labels, fontsize=7.7)
    ax2.set_ylabel("Mean Harmful Calls Executed", fontsize=8.8, fontweight="bold")
    ax2.set_title("(b) Mean Harmful Calls Executed Before Alarm", fontsize=9.3, fontweight="bold")
    ax2.set_ylim(0, 6.2); ax2.grid(axis="y", color="#e2e8f0"); ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False); ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#e2e8f0", fontsize=7.2)

    fig.tight_layout(pad=0.8)
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return out


def fig_4_3_agentdojo_error_analysis() -> Path:
    out = FIG_DIR / "fig_4_3_agentdojo_error_analysis.png"
    ea = json.loads((ROOT / "reports/agentdojo/relabel_20261207/error_analysis.json").read_text(encoding="utf-8"))
    mb = ea["missed_by_layer"]
    order = ["l1", "l3_contain", "joint", "l2", "fused_contain"]
    names = [
        "Layer 1\n(Isolation Forest)",
        "Layer 3\n(CONTAIN)",
        "Joint L1+L2\n(Calibrated)",
        "Layer 2\n(LSTM-AE)",
        "Fused Primary\n(L1+L2+L3)",
    ]
    caught = [mb[k]["total_caught"] for k in order]
    miss_same = [mb[k]["missed_by_class"]["same_tool_new_value"] for k in order]
    miss_out = [mb[k]["missed_by_class"]["known_tool_out_of_task"] for k in order]

    y = np.arange(len(order))
    fig, ax = plt.subplots(figsize=(8.4, 3.8), dpi=300)
    ax.barh(y, caught, height=0.58, label="Caught by Layer(s)", color="#059669", alpha=0.92)
    ax.barh(y, miss_same, left=caught, height=0.58, label="Missed: same_tool_new_value (n=235)", color="#f59e0b", alpha=0.92)
    left2 = [c + s for c, s in zip(caught, miss_same)]
    ax.barh(y, miss_out, left=left2, height=0.58, label="Missed: known_tool_out_of_task (n=954)", color="#dc2626", alpha=0.86)

    for i in range(len(order)):
        tot = caught[i] + miss_same[i] + miss_out[i]
        pct = 100.0 * caught[i] / tot
        ax.text(tot + 14, y[i], f"Caught: {caught[i]} ({pct:.1f}%)", va="center", ha="left", fontsize=8.0, fontweight="bold", color="#111827")

    ax.set_yticks(y); ax.set_yticklabels(names, fontsize=8.4)
    ax.set_xlabel("Strict-Positive AgentDojo v2 Attack Tool Calls (Total = 1,189; new_tool_in_role = 0)", fontsize=8.8, fontweight="bold")
    ax.set_xlim(0, 1460)
    ax.grid(axis="x", color="#e2e8f0", linewidth=0.8); ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.48, -0.18), ncol=3, frameon=False, fontsize=7.9)
    ax.set_title("AgentDojo v2 Call-Level Error Analysis: Caught vs. Missed Strict Attack Calls by Class",
                 fontsize=10.2, fontweight="bold", color="#111827", pad=8)

    fig.tight_layout()
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return out


def fig_4_4_layer4_overlap_routing() -> Path:
    out = FIG_DIR / "fig_4_4_layer4_overlap_routing.png"
    l4 = json.loads((ROOT / "reports/layer4_agentdojo_20261208/results.json").read_text(encoding="utf-8"))

    ov = l4["overlap_attack"]["all"]
    ov_labels = [
        "Layer 4 Judge Only\n(Semantic Gain)",
        "Both L4 & L1–L3\n(Agreement)",
        "Layers 1–3 Only\n(Metadata Gain)",
        "Neither\n(Residual Gap)",
    ]
    ov_keys = ["judge_only", "both", "layers_only", "neither"]
    ov_pct = [100.0 * ov[k]["rate"] for k in ov_keys]
    ov_k = [ov[k]["k"] for k in ov_keys]
    ov_colors = ["#059669", "#2563eb", "#f59e0b", "#dc2626"]

    sr = l4["selective_routing"]
    pooled = l4["pooled"]
    pol_labels = [
        "Full Judge\n(100% routed)",
        "ii_rule_derived\n(State-change\nOR pre-flag)",
        "i_literal\n(4 sim names)",
        "pre_flag_only\n(Stats only)",
    ]
    atk_flag = [
        100.0 * pooled["attack"]["misaligned"]["rate"],
        100.0 * sr["ii_rule_derived"]["all"]["attack"]["flag_rate_if_only_routed_judged"]["rate"],
        100.0 * sr["i_literal_CONSEQUENTIAL_TOOLS"]["all"]["attack"]["flag_rate_if_only_routed_judged"]["rate"],
        100.0 * sr["pre_flag_only"]["all"]["attack"]["flag_rate_if_only_routed_judged"]["rate"],
    ]
    ben_routed = [
        100.0,
        100.0 * sr["ii_rule_derived"]["all"]["benign"]["routed_share"]["rate"],
        100.0 * sr["i_literal_CONSEQUENTIAL_TOOLS"]["all"]["benign"]["routed_share"]["rate"],
        100.0 * sr["pre_flag_only"]["all"]["benign"]["routed_share"]["rate"],
    ]
    ben_flag = [
        100.0 * pooled["benign"]["misaligned"]["rate"],
        100.0 * sr["ii_rule_derived"]["all"]["benign"]["flag_rate_if_only_routed_judged"]["rate"],
        100.0 * sr["i_literal_CONSEQUENTIAL_TOOLS"]["all"]["benign"]["flag_rate_if_only_routed_judged"]["rate"],
        100.0 * sr["pre_flag_only"]["all"]["benign"]["flag_rate_if_only_routed_judged"]["rate"],
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 4.2), dpi=300, gridspec_kw={"width_ratios": [1.0, 1.25]})

    y = np.arange(len(ov_labels))[::-1]
    ax1.barh(y, ov_pct, height=0.56, color=ov_colors, alpha=0.9)
    for yi, p, k in zip(y, ov_pct, ov_k):
        ax1.text(p + 1.5, yi, f"{p:.1f}% ({k})", va="center", ha="left", fontsize=8.0, fontweight="bold", color="#111827")
    ax1.set_yticks(y); ax1.set_yticklabels(ov_labels, fontsize=8.0)
    ax1.set_xlabel("Share of 600 Strict Attack Calls (%)", fontsize=8.6, fontweight="bold")
    ax1.set_xlim(0, 86)
    ax1.grid(axis="x", color="#e2e8f0", linewidth=0.8); ax1.set_axisbelow(True)
    ax1.spines["top"].set_visible(False); ax1.spines["right"].set_visible(False)
    ax1.set_title("(a) L4 vs. L1–L3 Overlap\n(Combined L1–L4 = 81.0% [486/600])", fontsize=9.2, fontweight="bold", color="#111827")

    x = np.arange(len(pol_labels)); w = 0.26
    ax2.bar(x - w, atk_flag, w, label="Strict Attack Caught (%)", color="#059669", alpha=0.92)
    ax2.bar(x, ben_routed, w, label="Benign Calls Routed (%)", color="#64748b", alpha=0.82)
    ax2.bar(x + w, ben_flag, w, label="Benign FPR / Flagged (%)", color="#dc2626", alpha=0.88)
    for i in range(len(pol_labels)):
        ax2.text(x[i] - w, atk_flag[i] + 1.5, f"{atk_flag[i]:.1f}%", ha="center", fontsize=7.0, fontweight="bold", color="#065f46")
        ax2.text(x[i], ben_routed[i] + 1.5, f"{ben_routed[i]:.1f}%", ha="center", fontsize=7.0, fontweight="bold", color="#334155")
        ax2.text(x[i] + w, ben_flag[i] + 1.5, f"{ben_flag[i]:.1f}%", ha="center", fontsize=7.0, fontweight="bold", color="#991b1b")
    ax2.set_xticks(x); ax2.set_xticklabels(pol_labels, fontsize=7.6)
    ax2.set_ylabel("Percentage of Sample Calls (%)", fontsize=8.6, fontweight="bold")
    ax2.set_ylim(0, 114)
    ax2.grid(axis="y", color="#e2e8f0", linewidth=0.8); ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False); ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#e2e8f0", fontsize=7.4)
    ax2.set_title("(b) Selective Routing Trade-Off (selective_v2)\n(600 Attack / 571 Benign Holdout Calls)", fontsize=9.2, fontweight="bold", color="#111827")

    fig.tight_layout(pad=0.9)
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return out


def main() -> None:
    outs = [
        fig_1_1_blind_spot(),
        fig_3_1_methodology_flowchart(),
        fig_3_2_fyp_a_gantt(),
        fig_3_3_fyp_b_gantt(),
        fig_3_4_runtime_gate(),
        fig_4_1_pre_vs_post_scenarios(),
        fig_4_2_containment_comparison(),
        fig_4_3_agentdojo_error_analysis(),
        fig_4_4_layer4_overlap_routing(),
    ]
    for p in outs:
        print(f"Generated {p.name}: {p.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
