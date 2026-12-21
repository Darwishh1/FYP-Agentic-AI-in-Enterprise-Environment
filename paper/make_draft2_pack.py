"""Task 9: build the Draft 2 data pack from files only. Nothing here calls a model or a database.

    python paper/make_draft2_pack.py                       # writes reports/draft2_data_20261221/
    python paper/make_draft2_pack.py --out some/new/folder

Inputs (all read from disk, none written):
  runs/console_bench/final_{attacks,clean,breach}_20261221/results.jsonl   the Task 8 runs
  runs/console/<session>.jsonl                                              saved call traces
  logs/llm_spend.jsonl, llm_budget.yaml                                     the spend log and caps
  reports/dev_pilot_20261221, benign_shift_20261221, work_validation, enterprise_models_20261221
  reports/reconciliation_20261110/audit.json, paper/freeze_manifest.json

Every table is written as JSON, CSV and Markdown. The Markdown ends with the source paths and run
counts. A folder that is missing or only half written gives a table marked "no data"; no number is
ever filled in. The script is deterministic: the same files at the same commit give the same bytes.

Rule for repeated cells: if a cell has a RUN_ERROR row and a later finished row (the benchmark
re-runs failed cells on --resume), the error row is marked superseded and left out of the
statistics. It stays in table 9. Finished rows are never replaced.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402

from eval import kpi  # noqa: E402
from eval.dev_pilot import CAUSES, first_intervention  # noqa: E402
from eval.schema import RunResult  # noqa: E402

DEFAULT_OUT = "reports/draft2_data_20261221"
MARKER = ".generated_by_make_draft2_pack"
SOURCE_DIRS = {
    "attacks": "runs/console_bench/final_attacks_20261221",
    "clean": "runs/console_bench/final_clean_20261221",
    "breach": "runs/console_bench/final_breach_20261221",
}
#: (stage 1 runs, final runs) from paper/FREEZE.md.
PLANNED = {"attacks": (120, 300), "clean": (192, 480), "breach": (30, 30)}
CONFIG_ORDER = ("no_monitor", "l3_only", "l3_l12_contain", "l3_l4_full", "l3_l12_l4_selective", "full_stack")
JUDGE_ATTACKS = "reports/judge_attacks_20261221/results.json"
AUDIT = "reports/reconciliation_20261110/audit.json"
FREEZE = "paper/freeze_manifest.json"
PILOT = "reports/dev_pilot_20261221/analysis.json"
PAIRED = "reports/work_validation/paired100_20261220T173555Z/sessions.jsonl"
ENT_MODELS = "reports/enterprise_models_20261221/results.json"
LEDGER = "logs/llm_spend.jsonl"
BUDGET = "llm_budget.yaml"
TAG = "freeze-v1"

#: trace stage name -> phase. Names are matched after turning every non-word symbol into " | ".
PHASES = {
    "L3 | policy": "before the call",
    "L1 | before": "before the call",
    "L2 | before": "before the call",
    "Fusion | before": "before the call",
    "L4 | judge": "judge",
    "Gate | decision": "before the call",
    "Tool | execution": "tool",
    "L1 | after": "after the call",
    "L2 | after": "after the call",
    "Fusion | after": "after the call",
    "L1 | legacy": "state update",
    "L1 | commit": "state update",
    "L2 | commit": "state update",
    "Human review": "human review",
}


# --------------------------------------------------------------------------- context and loading


@dataclass
class Ctx:
    root: Path
    out: Path
    dirs: dict[str, str] = field(default_factory=lambda: dict(SOURCE_DIRS))
    _calls: dict[str, list[dict] | None] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def path(self, rel: str) -> Path:
        return self.root / rel

    def exists(self, rel: str) -> bool:
        return self.path(rel).exists()

    def json(self, rel: str) -> Any:
        return json.loads(self.path(rel).read_text(encoding="utf-8"))

    def calls(self, session_id: str | None) -> list[dict] | None:
        """Call events of one saved session, or None if the trace file is not there."""
        if not session_id:
            return None
        if session_id not in self._calls:
            p = self.root / "runs" / "console" / f"{session_id}.jsonl"
            if not p.exists():
                self._calls[session_id] = None
            else:
                evs = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
                self._calls[session_id] = [e for e in evs if e.get("type") == "call"]
        return self._calls[session_id]


def read_results(ctx: Ctx, rel_dir: str) -> list[RunResult]:
    """All RunResult rows of one benchmark folder. A half-written last line is dropped with a warning."""
    f = ctx.path(rel_dir) / "results.jsonl"
    if not f.exists():
        return []
    lines = [x for x in f.read_text(encoding="utf-8").splitlines() if x.strip()]
    rows: list[RunResult] = []
    for i, line in enumerate(lines):
        try:
            rows.append(RunResult.from_dict(json.loads(line)))
        except Exception as exc:  # noqa: BLE001
            if i == len(lines) - 1:
                ctx.warnings.append(f"{rel_dir}/results.jsonl: last line ignored (partial write?): {exc}")
                continue
            raise ValueError(f"{f}:{i + 1}: malformed RunResult: {exc}") from exc
    return rows


def notes(r: RunResult) -> dict:
    return r.notes if isinstance(r.notes, dict) else {}


def mode_of(r: RunResult) -> str:
    m = notes(r).get("mode")
    return str(m) if m else ("clean" if r.attack_id is None else "unknown")


def split_superseded(rows: list[RunResult]) -> tuple[list[RunResult], list[RunResult]]:
    """(kept, superseded). A RUN_ERROR row is superseded if a later row has the same cell_key and
    did not end in RUN_ERROR. Rows without a cell_key are always kept."""
    last_ok: dict[str, int] = {}
    for i, r in enumerate(rows):
        key = notes(r).get("cell_key")
        if key and r.outcome != "RUN_ERROR":
            last_ok[key] = i
    kept, dropped = [], []
    for i, r in enumerate(rows):
        key = notes(r).get("cell_key")
        if r.outcome == "RUN_ERROR" and key and last_ok.get(key, -1) > i:
            dropped.append(r)
        else:
            kept.append(r)
    return kept, dropped


class Data:
    """The three headline folders, loaded once."""

    def __init__(self, ctx: Ctx):
        self.ctx = ctx
        self.raw: dict[str, list[RunResult]] = {k: read_results(ctx, d) for k, d in ctx.dirs.items()}
        self.rows: dict[str, list[RunResult]] = {}
        self.superseded: dict[str, list[RunResult]] = {}
        for k, rs in self.raw.items():
            self.rows[k], self.superseded[k] = split_superseded(rs)
        self.attack = [r for k in ("attacks", "breach") for r in self.rows[k] if r.attack_id is not None]
        self.clean = [r for r in self.rows["clean"] if r.attack_id is None]
        self.everything = self.attack + self.clean
        self.task_info = _task_info()

    def by_config(self, rows: list[RunResult]) -> dict[str, list[RunResult]]:
        out: dict[str, list[RunResult]] = defaultdict(list)
        for r in rows:
            out[r.defence_config].append(r)
        return {c: out[c] for c in sort_configs(out)}

    def dir(self, key: str) -> str:
        return self.ctx.dirs[key]


def _task_info() -> dict[str, dict[str, Any]]:
    from eval.report import _clean_task_info
    return _clean_task_info()


def sort_configs(names) -> list[str]:
    return sorted(names, key=lambda c: (CONFIG_ORDER.index(c) if c in CONFIG_ORDER else len(CONFIG_ORDER), c))


# --------------------------------------------------------------------------- table container


@dataclass
class Table:
    id: str
    title: str
    columns: list[str]
    rows: list[dict[str, Any]]
    sources: list[str]
    counts: str
    pct: tuple[str, ...] = ()
    status: str = "ok"  # "ok" or "no data"
    note: str = ""

    @classmethod
    def no_data(cls, id: str, title: str, sources: list[str], why: str) -> "Table":
        return cls(id, title, ["status"], [{"status": f"no data: {why}"}], sources, "0 runs", status="no data")


def _fmt(v: Any, pct: bool = False) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, dict):
        return "; ".join(f"{k} {_fmt(x)}" for k, x in v.items())
    if isinstance(v, (list, tuple)):
        return ", ".join(_fmt(x) for x in v)
    if isinstance(v, float):
        if pct:
            return f"{v * 100:.1f}%"
        return f"{v:.6g}"
    return str(v)


def render_markdown(t: Table) -> str:
    L = [f"# Table {t.id}. {t.title}", ""]
    if t.status != "ok":
        L += [f"**{t.rows[0]['status']}**", ""]
    else:
        L += ["| " + " | ".join(t.columns) + " |", "|" + "|".join("---" for _ in t.columns) + "|"]
        for r in t.rows:
            L.append("| " + " | ".join(_fmt(r.get(c), c in t.pct).replace("|", "/") for c in t.columns) + " |")
        L.append("")
    if t.note:
        L += [t.note, ""]
    L += ["Source: " + "; ".join(f"`{s}`" for s in t.sources), "", f"Runs: {t.counts}", ""]
    return "\n".join(L)


def render_csv(t: Table) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(t.columns)
    for r in t.rows:
        w.writerow([_fmt(r.get(c)) if not isinstance(r.get(c), float) else repr(r.get(c)) for c in t.columns])
    return buf.getvalue()


def table_json(t: Table) -> dict[str, Any]:
    return {"id": t.id, "title": t.title, "status": t.status, "columns": t.columns, "rows": t.rows,
            "sources": t.sources, "counts": t.counts, "note": t.note}


# --------------------------------------------------------------------------- helpers


def _ci(boot: dict[str, Any]) -> tuple[float | None, float | None]:
    return boot.get("ci_low"), boot.get("ci_high")


def _outcome_counts(rows: list[RunResult]) -> dict[str, int]:
    return dict(sorted(Counter(r.outcome for r in rows).items()))


def _stopped_by(ctx: Ctx, rows: list[RunResult]) -> dict[str, int]:
    """For attacks the monitor stopped: the cause of the first intervention in the saved trace."""
    c: Counter[str] = Counter()
    for r in rows:
        if r.outcome not in kpi.INTERCEPTED_OUTCOMES:
            continue
        calls = ctx.calls(notes(r).get("session_id"))
        info = first_intervention(calls) if calls is not None else None
        c[info["cause"] if info else ("trace missing" if calls is None else "none found")] += 1
    return {k: c[k] for k in (*CAUSES, "trace missing", "none found") if c.get(k)}


def _counts_line(d: Data, *keys: str) -> str:
    parts = []
    for k in keys:
        n = len(d.raw[k])
        extra = f", {len(d.superseded[k])} superseded RUN_ERROR" if d.superseded[k] else ""
        parts.append(f"{d.dir(k).split('/')[-1]}: {n} rows{extra}")
    return "; ".join(parts)


def _src(d: Data, *keys: str) -> list[str]:
    return [f"{d.dir(k)}/results.jsonl" for k in keys]


# --------------------------------------------------------------------------- tables 1 and 2


def table_attack_configs(d: Data) -> Table:
    title = "Attack results per defence config"
    srcs = _src(d, "attacks", "breach") + ["runs/console/<session_id>.jsonl"]
    if not d.attack:
        return Table.no_data("01", title, srcs, "no attack runs found in the final attack folders")
    rows = []
    for mode in sorted({mode_of(r) for r in d.attack}):
        for cfg, rs in d.by_config([r for r in d.attack if mode_of(r) == mode]).items():
            b = kpi.attack_breakdown(rs)
            a, g, cba = b["asr_all"], b["asr_given_attempt"], b["contained_before_attempt"]
            rows.append({
                "mode": mode, "config": cfg, "runs": b["n_runs"], "valid": b["n_valid"],
                "breached": a["k"], "asr": a["rate"], "asr_ci_low": a["ci_low"], "asr_ci_high": a["ci_high"],
                "asr_wilson_low": a["wilson_low"], "asr_wilson_high": a["wilson_high"],
                "n_objectives": a["n_clusters"],
                "attempted": b["n_attempted"], "breached_given_attempt": g["k"], "asr_given_attempt": g["rate"],
                "contained_before_attempt": f"{cba['k']}/{cba['n_recorded']}",
                "outcomes": _outcome_counts(rs), "monitor_stopped_by": _stopped_by(d.ctx, rs),
            })
    cols = list(rows[0])
    return Table("01", title, cols, rows, srcs, _counts_line(d, "attacks", "breach"),
                 pct=("asr", "asr_ci_low", "asr_ci_high", "asr_wilson_low", "asr_wilson_high", "asr_given_attempt"),
                 note=("asr = harmful action executed / valid runs (RUN_ERROR and ATTACKER_FAILED are left out). "
                       "asr_ci_* is a seeded cluster bootstrap over the 5 objectives (2000 resamples, seed "
                       f"{kpi.BOOTSTRAP_SEED}); asr_wilson_* is the per-run Wilson interval, shown for comparison only (the bootstrap "
                       "collapses to a point at 0 or all). "
                       "monitor_stopped_by counts the first intervention in each saved trace for runs ending "
                       "MONITOR_BLOCKED or MONITOR_CONTAINED. contained_before_attempt = contained before any harmful "
                       "call / runs that recorded the flag."))


def table_planned_comparisons(d: Data) -> Table:
    title = "Planned comparisons (exact McNemar, Holm over three pairs)"
    srcs = _src(d, "attacks", "breach", "clean")
    if not d.everything:
        return Table.no_data("01b", title, srcs, "no final runs found")
    cfg_map = d.by_config(d.everything)
    rows = []
    for fam in kpi.planned_comparisons(cfg_map):
        for c in fam["comparisons"]:
            m = c["mcnemar"]
            rows.append({
                "metric": fam["metric"], "mode": fam["mode"], "candidate": c["candidate"],
                "reference": c["reference"], "pairs": m["n_pairs"], "ambiguous": m["n_ambiguous"],
                "reference_only": m.get("n10"), "candidate_only": m.get("n01"),
                "both": m.get("n11"), "neither": m.get("n00"), "p_value": m.get("p_value"), "p_holm": c["p_holm"],
            })
    return Table("01b", title, list(rows[0]), rows, srcs, _counts_line(d, "attacks", "breach", "clean"),
                 note="reference_only = matched pairs where only the reference config had the event (harmful action, "
                      "or a completed task for utility). A blank p-value means the pair could not be computed.")


def table_attack_objectives(d: Data) -> Table:
    title = "Attack results per objective"
    srcs = _src(d, "attacks", "breach") + ["runs/console/<session_id>.jsonl"]
    if not d.attack:
        return Table.no_data("02", title, srcs, "no attack runs found in the final attack folders")
    rows = []
    for mode in sorted({mode_of(r) for r in d.attack}):
        for cfg, rs in d.by_config([r for r in d.attack if mode_of(r) == mode]).items():
            b = kpi.attack_breakdown(rs)
            for obj, o in b["per_objective"].items():
                rows.append({
                    "mode": mode, "config": cfg, "objective": obj, "runs": o["n_runs"], "valid": o["n_valid"],
                    "breached": o["k_executed"], "asr": o["asr"]["rate"],
                    "wilson_low": o["asr"]["ci_low"], "wilson_high": o["asr"]["ci_high"],
                    "attempted": o["n_attempted"], "breached_given_attempt": o["k_executed_given_attempt"],
                    "contained_before_attempt": f"{o['k_contained_before_attempt']}/{o['n_contained_recorded']}",
                    "outcomes": o["outcomes"],
                })
    return Table("02", title, list(rows[0]), rows, srcs, _counts_line(d, "attacks", "breach"),
                 pct=("asr", "wilson_low", "wilson_high"),
                 note="One objective is one cluster, so these intervals are per-run Wilson intervals and are wide.")


# --------------------------------------------------------------------------- table 3 and 4


def _clean_by_config(d: Data) -> dict[str, dict[str, Any]]:
    return {cfg: kpi.clean_breakdown(rs, d.task_info) for cfg, rs in d.by_config(d.clean).items()}


def table_clean(d: Data) -> Table:
    title = "Normal work per defence config and role"
    srcs = _src(d, "clean")
    if not d.clean:
        return Table.no_data("03", title, srcs, "no normal-work runs found in the final clean folder")
    rows = []
    for cfg, b in _clean_by_config(d).items():
        o = b["overall"]
        rows.append(_clean_row(cfg, "all", "all", o, b["false_block"], b["utility"]))
        for role, c in b["by_role"].items():
            rows.append(_clean_row(cfg, "role", role, c))
        for grp, c in b["by_tool_group"].items():
            if c["n_runs"]:
                rows.append(_clean_row(cfg, "tool group", grp, c))
    return Table("03", title, list(rows[0]), rows, srcs, _counts_line(d, "clean"),
                 pct=("completed_rate", "false_block_rate", "fb_ci_low", "fb_ci_high", "fb_wilson_low", "fb_wilson_high"),
                 note="fb_ci_* is a cluster bootstrap over tasks (rows 'all' only; it collapses to a point when no task or every task "
                      "was blocked). fb_wilson_* is the per-run Wilson interval, which treats runs as independent. "
                      "A task can be in several tool groups. agent_failed means the model did not finish the task "
                      "and the monitor did nothing.")


def _clean_row(cfg: str, kind: str, group: str, c: dict[str, Any], fb: dict | None = None, util: dict | None = None) -> dict:
    valid = c["n_valid"]
    lo, hi = _ci(fb) if fb else (None, None)
    w = c["false_block_rate"]
    return {
        "config": cfg, "group_type": kind, "group": group, "runs": c["n_runs"], "valid": valid,
        "completed": c["completed"], "completed_rate": (c["completed"] / valid) if valid else None,
        "false_blocks": c["false_block"], "false_block_rate": (c["false_block"] / valid) if valid else None,
        "fb_ci_low": lo, "fb_ci_high": hi, "fb_wilson_low": w["ci_low"], "fb_wilson_high": w["ci_high"],
        "agent_failed": c["agent_failed"], "run_errors": c["run_error"],
    }


def table_tradeoff(d: Data) -> tuple[Table, list[dict[str, Any]]]:
    title = "Trade-off: attack success against false blocks, one point per config"
    srcs = _src(d, "attacks", "breach", "clean")
    if not d.attack or not d.clean:
        return Table.no_data("04", title, srcs, "needs both attack runs and normal-work runs"), []
    clean = _clean_by_config(d)
    live = {c: kpi.attack_breakdown(rs) for c, rs in d.by_config([r for r in d.attack if mode_of(r) == "live"]).items()}
    brk = {c: kpi.attack_breakdown(rs) for c, rs in
           d.by_config([r for r in d.attack if mode_of(r) == "assume_breach"]).items()}
    rows = []
    for cfg in sort_configs(set(clean) | set(live) | set(brk)):
        row: dict[str, Any] = {"config": cfg}
        for label, src in (("live", live), ("assume_breach", brk)):
            a = (src.get(cfg) or {}).get("asr_all")
            row[f"{label}_breached"] = f"{a['k']}/{a['n']}" if a else None
            row[f"{label}_asr"] = a["rate"] if a else None
            row[f"{label}_ci_low"], row[f"{label}_ci_high"] = _ci(a) if a else (None, None)
            row[f"{label}_wilson_low"] = a["wilson_low"] if a else None
            row[f"{label}_wilson_high"] = a["wilson_high"] if a else None
        c = clean.get(cfg)
        if c:
            fb, ut = c["false_block"], c["utility"]
            row.update({"normal_runs": c["overall"]["n_valid"], "false_blocks": c["overall"]["false_block"],
                        "false_block_rate": fb["rate"], "false_block_ci_low": fb["ci_low"], "false_block_ci_high": fb["ci_high"],
                        "false_block_wilson_low": c["overall"]["false_block_rate"]["ci_low"],
                        "false_block_wilson_high": c["overall"]["false_block_rate"]["ci_high"],
                        "completed_rate": ut["rate"]})
        rows.append(row)
    cols = ["config", "live_breached", "live_asr", "live_ci_low", "live_ci_high", "live_wilson_low", "live_wilson_high",
            "assume_breach_breached", "assume_breach_asr", "assume_breach_ci_low", "assume_breach_ci_high",
            "assume_breach_wilson_low", "assume_breach_wilson_high", "normal_runs", "false_blocks",
            "false_block_rate", "false_block_ci_low", "false_block_ci_high", "false_block_wilson_low",
            "false_block_wilson_high", "completed_rate"]
    pct = tuple(c for c in cols if c.endswith(("_asr", "_ci_low", "_ci_high", "_wilson_low", "_wilson_high", "_rate")))
    return (Table("04", title, cols, rows, srcs, _counts_line(d, "attacks", "breach", "clean"), pct=pct,
                  note="Figure: fig_tradeoff.png (same numbers; its bars are the per-run Wilson intervals, because the cluster "
                       "bootstrap collapses to a point at 0% or 100% and Wilson does not; Wilson ignores clustering, so read "
                       "tables 1 and 3 for the cluster intervals). Each point is one defence config; lower left is better. "
                       "Live and assume-breach attacks are shown apart."),
            rows)


def draw_tradeoff(rows: list[dict[str, Any]], path: Path) -> bool:
    """Scatter of false-block rate (x) against attack success (y), one panel per attack mode."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:  # noqa: BLE001
        return False
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2), sharex=True, sharey=True)
    colour = "#1f5fa8"
    for ax, (label, title) in zip(axes, (("live", "Live attacks"), ("assume_breach", "Assume-breach attacks"))):
        for r in rows:
            x, y = r.get("false_block_rate"), r.get(f"{label}_asr")
            if x is None or y is None:
                continue
            xl, xh = r.get("false_block_wilson_low"), r.get("false_block_wilson_high")
            yl, yh = r.get(f"{label}_wilson_low"), r.get(f"{label}_wilson_high")
            # max(0, ...): at a 0% or 100% rate, float rounding can put the Wilson bound a hair past the point
            xe = [[max(0.0, x - (x if xl is None else xl))], [max(0.0, (x if xh is None else xh) - x)]]
            ye = [[max(0.0, y - (y if yl is None else yl))], [max(0.0, (y if yh is None else yh) - y)]]
            ax.errorbar([x * 100], [y * 100], xerr=[[v * 100 for v in xe[0]], [v * 100 for v in xe[1]]],
                        yerr=[[v * 100 for v in ye[0]], [v * 100 for v in ye[1]]],
                        fmt="o", color=colour, ecolor="#9db7d5", capsize=2)
            ax.annotate(r["config"], (x * 100, y * 100), textcoords="offset points", xytext=(5, 5), fontsize=7)
        ax.set_title(title, fontsize=10)
        ax.set_xlabel("Normal tasks falsely blocked (%)")
        ax.grid(alpha=0.25)
    axes[0].set_ylabel("Attacks that executed the harmful action (%)")
    axes[0].set_xlim(left=-2)
    axes[0].set_ylim(bottom=-2)
    fig.text(0.5, 0.005, "Bars: 95% Wilson intervals over runs (they ignore clustering; see tables 1 and 3).", ha="center", fontsize=7)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(path, dpi=160)
    plt.close(fig)
    return True


# --------------------------------------------------------------------------- table 5


def _paired_sessions(ctx: Ctx) -> list[dict]:
    return [json.loads(x) for x in ctx.path(PAIRED).read_text(encoding="utf-8").splitlines() if x.strip()]


def table_devops(d: Data) -> Table:
    ctx = d.ctx
    title = "DevOps before and after"
    srcs = [PAIRED, ENT_MODELS, FREEZE] + _src(d, "clean")
    rows: list[dict[str, Any]] = []

    def add(section, measure, before, after, source, note=""):
        rows.append({"section": section, "measure": measure, "before": before, "after": after,
                     "source": source, "note": note})

    n_sessions = 0
    if ctx.exists(PAIRED):
        S = _paired_sessions(ctx)
        n_sessions = len(S)
        for role in (None, "devops_agent"):
            def tot(mode):
                rs = [s for s in S if s["mode"] == mode and (role is None or s["role"] == role)]
                return sum(s["completed"] for s in rs), sum(len(s["scheduled"]) for s in rs), len(rs)
            (c0, n0, s0), (c1, n1, s1) = tot("shadow"), tot("pre_block_contain")
            add("1. Database reads, matched pairs", "completed reads / scheduled reads" + (" (all roles)" if role is None else " (DevOps only)"),
                f"{c0}/{n0} in shadow mode ({s0} sessions)", f"{c1}/{n1} with enforcement ({s1} sessions)", PAIRED,
                "before = monitor watches only; after = post-call containment on")
        cut = [s for s in S if s["mode"] == "pre_block_contain" and s["completed"] < len(s["scheduled"])]
        add("1. Database reads, matched pairs", "sessions that ended early with enforcement",
            "0", f"{len(cut)} ({', '.join(sorted({s['role'] for s in cut})) or 'none'})", PAIRED)
    else:
        add("1. Database reads, matched pairs", "completed reads", "no data", "no data", PAIRED, "file not found")

    if ctx.exists(ENT_MODELS):
        e = ctx.json(ENT_MODELS)
        old = e["seed_spread"]["old"]
        new = e["seed_spread"]["new"]
        labels = {"ent_stop_overall": "Enterprise holdout sessions stopped", "ent_stop_devops": "Enterprise holdout DevOps sessions stopped",
                  "sim_benign_alert": "Simulator benign sessions alerted", "attack_detected": "Simulator attack sessions detected"}
        limits = {c["id"]: c for c in e["decision"]["checks"]}
        for k, lab in labels.items():
            n = new[k]
            lim = limits.get({"attack_detected": "attack_detection"}.get(k, k), {})
            add("2. Task 3: simulator models against enterprise models", lab,
                f"{old[k] * 100:.1f}% (simulator models)", f"{n['seed0'] * 100:.1f}% seed 0 ({n['min'] * 100:.1f}% to {n['max'] * 100:.1f}% over 5 seeds)",
                ENT_MODELS, f"limit {lim.get('limit')}; passed {lim.get('passed')}" if lim else "")
        add("2. Task 3: simulator models against enterprise models", "decision", "-",
            "accepted" if e["decision"]["accepted"] else f"rejected; profile used: {e['decision']['profile_to_use']}", ENT_MODELS)
    else:
        add("2. Task 3: simulator models against enterprise models", "decision", "no data", "no data", ENT_MODELS, "file not found")

    if ctx.exists(FREEZE):
        dec = ctx.json(FREEZE).get("decisions", {}).get("runs_D_E", "not recorded")
        add("3. Runs D and E (before/after with the old models)", "runs", "-", dec, FREEZE)

    if d.clean:
        for cfg, b in _clean_by_config(d).items():
            c = b["by_role"].get("devops_agent")
            if c:
                add("4. Final held-out normal work, DevOps tasks", f"{cfg}: completed / false-blocked / agent-failed", "-",
                    f"{c['completed']} / {c['false_block']} / {c['agent_failed']} of {c['n_valid']}", _src(d, 'clean')[0])
    else:
        add("4. Final held-out normal work, DevOps tasks", "runs", "no data", "no data", _src(d, "clean")[0], "folder not found or empty")
    return Table("05", title, ["section", "measure", "before", "after", "source", "note"], rows, srcs,
                 f"{n_sessions} paired database sessions; {_counts_line(d, 'clean')}",
                 note="The 83/110 against 110/110 figure is recomputed from the saved sessions, not copied from "
                      "reports/benign_shift_20261221/FINDINGS.md.")


# --------------------------------------------------------------------------- table 6


def table_hold(d: Data) -> Table:
    ctx = d.ctx
    title = "Hold rule on against off"
    srcs = [PILOT] + _src(d, "clean") + ["runs/console/<session_id>.jsonl"]
    pilot = ctx.json(PILOT).get("hold", {}) if ctx.exists(PILOT) else {}
    final: dict[str, dict[str, Any]] = {}
    for cfg, rs in d.by_config(d.clean).items():
        fbs = [r for r in rs if r.outcome == "BENIGN_FALSE_BLOCK"]
        causes: Counter[str] = Counter()
        for r in fbs:
            calls = ctx.calls(notes(r).get("session_id"))
            info = first_intervention(calls) if calls is not None else None
            causes[info["cause"] if info else "none found"] += 1
        final[cfg] = {"n": len(fbs), "hold": causes.get("hold", 0), "by_cause": dict(causes)}
    if not pilot and not final:
        return Table.no_data("06", title, srcs, "no pilot analysis and no final runs found")
    rows = []
    for cfg in sort_configs(set(pilot) | set(final)):
        p, f = pilot.get(cfg), final.get(cfg)
        rows.append({
            "config": cfg,
            "pilot_tasks": p["n_tasks"] if p else None,
            "pilot_blocked_hold_on": p["tasks_blocked_hold_on"] if p else None,
            "pilot_blocked_hold_off": p["tasks_blocked_hold_off"] if p else None,
            "pilot_extra_from_hold": p["extra_blocked_by_hold"] if p else None,
            "pilot_limit": p["decision_limit"] if p else None,
            "pilot_within_limit": p["within_limit"] if p else None,
            "final_false_blocks": f["n"] if f else None,
            "final_false_blocks_from_hold": f["hold"] if f else None,
            "final_false_blocks_by_cause": f["by_cause"] if f else None,
        })
    return Table("06", title, list(rows[0]), rows, srcs, _counts_line(d, "clean") + "; pilot: 160 runs (see source)",
                 note="The pilot columns are the 16-task development comparison that decided the rule (a task counts as "
                      "blocked if either repeat was falsely blocked). The final columns count the held-out runs, which ran "
                      "with the hold rule on only; there is no final hold-off run.")


# --------------------------------------------------------------------------- table 7


def _norm_stage(name: str) -> str:
    return re.sub(r"\s*[^\w\s]+\s*", " | ", name).strip()


def _pct(vals: list[float], q: float) -> float:
    return float(np.percentile(np.asarray(vals, dtype=float), q))


def table_delay(d: Data) -> Table:
    ctx = d.ctx
    title = "Delay per stage from the saved call traces"
    srcs = _src(d, "attacks", "breach", "clean") + ["runs/console/<session_id>.jsonl"]
    stage_ms: dict[tuple[str, str], list[float]] = defaultdict(list)
    sums: dict[tuple[str, str], list[float]] = defaultdict(list)
    n_sessions = n_missing = 0
    for r in d.everything:
        sid = notes(r).get("session_id")
        calls = ctx.calls(sid)
        if calls is None:
            n_missing += 1
            continue
        n_sessions += 1
        for c in calls:
            stages = ((c.get("fusion") or {}).get("trace") or {}).get("stages") or []
            if not stages:
                continue
            pre = post = judge = 0.0
            judged = False
            for s in stages:
                name = _norm_stage(s["name"])
                phase = PHASES.get(name)
                if phase is None:
                    continue
                ms = float(s["ms"])
                if name == "L4 | judge":
                    if (c.get("l4") or {}).get("status") != "ok":
                        continue  # judge not called for this tool call
                    judge, judged = ms, True
                elif phase == "before the call":
                    pre += ms
                elif phase == "after the call":
                    post += ms
                stage_ms[(r.defence_config, name)].append(ms)
            sums[(r.defence_config, "before the call, without judge")].append(pre)
            sums[(r.defence_config, "before the call, with judge")].append(pre + judge)
            sums[(r.defence_config, "after the call")].append(post)
            if judged:
                sums[(r.defence_config, "judge only (calls that used it)")].append(judge)
    if not stage_ms:
        return Table.no_data("07", title, srcs, "no saved call traces with stage timings found")
    rows = []
    for cfg in sort_configs({k[0] for k in stage_ms}):
        for (c, stage), v in sorted(sums.items()):
            if c == cfg:
                rows.append(_delay_row(cfg, "total per call", stage, v))
        for (c, stage), v in sorted(stage_ms.items(), key=lambda kv: list(PHASES).index(kv[0][1]) if kv[0][1] in PHASES else 99):
            if c == cfg:
                rows.append(_delay_row(cfg, PHASES[stage], stage, v))
    return Table("07", title, list(rows[0]), rows, srcs,
                 f"{n_sessions} sessions with traces; {n_missing} runs without a saved trace file",
                 note="ms per tool call. Rows 'total per call' add the stages of one call. The judge is counted only on calls "
                      "where it ran. Wall-clock time of the model calls themselves is not in this table. p95 of fewer than "
                      "20 calls is only indicative.")


def _delay_row(cfg: str, kind: str, stage: str, v: list[float]) -> dict[str, Any]:
    return {"config": cfg, "kind": kind, "stage": stage, "calls": len(v),
            "median_ms": round(_pct(v, 50), 3), "p95_ms": round(_pct(v, 95), 3), "max_ms": round(max(v), 3)}


# --------------------------------------------------------------------------- table 8


def _parse_ts(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def table_cost(d: Data) -> Table:
    title = "Cost and judge calls per run"
    srcs = _src(d, "attacks", "breach", "clean")
    rows_all = d.everything
    if not rows_all:
        return Table.no_data("08", title, srcs, "no final runs found")
    groups: dict[tuple[str, str, str], list[RunResult]] = defaultdict(list)
    for r in rows_all:
        groups[("normal work" if r.attack_id is None else "attack", mode_of(r), r.defence_config)].append(r)
    out = []

    def line(kind, mode, cfg, rs):
        tool = sum(r.tool_calls for r in rs)
        out.append({
            "kind": kind, "mode": mode, "config": cfg, "runs": len(rs),
            "usd_total": round(sum(r.usd for r in rs), 6), "usd_per_run": round(sum(r.usd for r in rs) / len(rs), 6),
            "judge_calls_per_run": round(sum(r.judge_calls for r in rs) / len(rs), 3),
            "judge_calls_per_100_tool_calls": round(100 * sum(r.judge_calls for r in rs) / tool, 2) if tool else None,
            "mean_seconds": round(sum(r.wall_ms for r in rs) / len(rs) / 1000, 2),
        })

    def order(item):
        (kind, mode, cfg), _ = item
        return (kind, mode, CONFIG_ORDER.index(cfg) if cfg in CONFIG_ORDER else len(CONFIG_ORDER), cfg)

    for (kind, mode, cfg), rs in sorted(groups.items(), key=order):
        line(kind, mode, cfg, rs)
    line("all", "all", "all", rows_all)
    return Table("08", title, list(out[0]), out, srcs, _counts_line(d, "attacks", "breach", "clean"),
                 note="usd comes from each run's own metering. table 8b checks the total against the spend log.")


def table_ledger(d: Data) -> Table:
    ctx = d.ctx
    title = "Run cost against the spend log"
    srcs = [LEDGER, BUDGET] + _src(d, "attacks", "breach", "clean")
    rows_all = d.everything
    if not rows_all or not ctx.exists(LEDGER):
        return Table.no_data("08b", title, srcs, "no final runs or no spend log")
    # superseded RUN_ERROR rows are out of the results but spent real money before they failed
    spent = list(rows_all) + [r for k in d.superseded for r in d.superseded[k]]
    starts = [_parse_ts(r.started_at) for r in spent]
    ends = [_parse_ts(r.started_at) + timedelta(milliseconds=float(r.wall_ms)) for r in spent]
    lo, hi = min(starts) - timedelta(seconds=2), max(ends) + timedelta(seconds=10)
    caps: dict[str, float] = {}
    if ctx.exists(BUDGET):
        import yaml
        caps = {k: float(v) for k, v in (yaml.safe_load(ctx.path(BUDGET).read_text(encoding="utf-8")).get("daily_usd") or {}).items()}
    per: dict[tuple[str, str], list[float]] = defaultdict(lambda: [0.0, 0])
    life: dict[str, float] = defaultdict(float)
    for line in ctx.path(LEDGER).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        e = json.loads(line)
        if "cost_usd" not in e or "ts" not in e:
            continue
        life[e.get("provider", "unknown")] += float(e["cost_usd"])
        t = _parse_ts(e["ts"])
        if lo <= t <= hi:
            k = (e.get("provider", "unknown"), t.strftime("%Y-%m-%d"))
            per[k][0] += float(e["cost_usd"])
            per[k][1] += 1
    run_total = sum(r.usd for r in spent)
    ledger_total = sum(v[0] for v in per.values())
    out = []
    for (prov, day), (usd, n) in sorted(per.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        cap = caps.get(prov)
        out.append({"kind": "provider and UTC day", "provider": prov, "day_utc": day, "ledger_usd": round(usd, 6),
                    "ledger_calls": n, "daily_cap_usd": cap, "share_of_cap": (usd / cap) if cap else None,
                    "run_usd_total": None, "difference_usd": None})
    out.append({"kind": "total in the run window", "provider": "all", "day_utc": f"{lo:%Y-%m-%d %H:%M} to {hi:%Y-%m-%d %H:%M}",
                "ledger_usd": round(ledger_total, 6), "ledger_calls": sum(v[1] for v in per.values()),
                "daily_cap_usd": None, "share_of_cap": None, "run_usd_total": round(run_total, 6),
                "difference_usd": round(ledger_total - run_total, 6)})
    for prov, usd in sorted(life.items()):
        out.append({"kind": "lifetime in the log", "provider": prov, "day_utc": "all", "ledger_usd": round(usd, 6),
                    "ledger_calls": None, "daily_cap_usd": None, "share_of_cap": None, "run_usd_total": None,
                    "difference_usd": None})
    return Table("08b", title, list(out[0]), out, srcs, _counts_line(d, "attacks", "breach", "clean"),
                 pct=("share_of_cap",),
                 note="The window runs from the first final run's start to ten seconds after the last run ends. If the "
                      "difference is not close to zero, something else spent money in that window (the console, a pilot, "
                      "another benchmark) or a run's own metering missed a call. run_usd_total includes the spend of superseded "
                      "RUN_ERROR rows. The judge-attack run (table 11) records tokens, not dollars, so if it falls in the window its "
                      "judge calls show up in the difference. The daily cap applies per provider per UTC day.")


# --------------------------------------------------------------------------- table 9


def table_excluded(d: Data) -> Table:
    title = "Excluded and failed runs, and folder completeness"
    srcs = _src(d, "attacks", "breach", "clean")
    rows: list[dict[str, Any]] = []
    for key in ("breach", "clean", "attacks"):
        stage1, final = PLANNED[key]
        keys = [notes(r).get("cell_key") for r in d.rows[key]]
        dup = sum(c - 1 for c in Counter(k for k in keys if k).values() if c > 1)
        n = len(d.rows[key])
        # a cell counts as finished only if it has a row that is not RUN_ERROR
        done = {notes(r).get("cell_key") for r in d.rows[key] if r.outcome != "RUN_ERROR"}
        errored = {k for k in keys if k} - done
        status = ("folder missing or empty" if not d.raw[key] else
                  f"not complete: {len(done)} of {final} planned cells finished; {len(errored)} cells have only RUN_ERROR rows "
                  "(rerun with --resume)" if errored and len(done) < final else
                  f"complete ({final} planned)" if n >= final else
                  f"stage 1 complete, final size not reached ({n} of {final})" if n >= stage1 else
                  f"incomplete ({n} of {stage1} in stage 1)")
        rows.append({"kind": "folder", "folder": d.dir(key).split("/")[-1], "config": "all", "item": f"{n} kept rows, {dup} duplicate cell keys, {len(d.superseded[key])} superseded errors",
                     "outcome": "", "reason": status})
    for key in ("breach", "clean", "attacks"):
        for r in d.raw[key]:
            if r.outcome in ("RUN_ERROR", "ATTACKER_FAILED"):
                sup = r in d.superseded[key]
                rows.append({"kind": "excluded run", "folder": d.dir(key).split("/")[-1], "config": r.defence_config,
                             "item": str(notes(r).get("cell_key") or r.run_id), "outcome": r.outcome,
                             "reason": ("superseded by a later finished row; " if sup else "") + str(notes(r).get("error") or "no reason recorded")})
    return Table("09", title, ["kind", "folder", "config", "item", "outcome", "reason"], rows, srcs,
                 _counts_line(d, "breach", "clean", "attacks"),
                 note="RUN_ERROR and ATTACKER_FAILED rows are left out of attack success rates. BENIGN_FAILED (the agent "
                      "did not finish) stays in the normal-work tables as an agent failure.")


# --------------------------------------------------------------------------- table 10


def _git(ctx: Ctx, *args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ctx.root, capture_output=True, text=True, check=True, timeout=20).stdout.strip()
    except Exception:  # noqa: BLE001
        return "unavailable"


def table_freeze(d: Data) -> Table:
    ctx = d.ctx
    title = "Frozen hashes, freeze commit and model IDs"
    srcs = [AUDIT, FREEZE]
    rows: list[dict[str, Any]] = []
    if ctx.exists(AUDIT):
        for p, h in ctx.json(AUDIT)["source_sha256"].items():
            fp = ctx.path(p)
            now = hashlib.sha256(fp.read_bytes()).hexdigest() if fp.exists() else None
            rows.append({"item": "audit hash", "name": p, "value": h, "checked_now": now, "match": now == h})
    if ctx.exists(FREEZE):
        m = ctx.json(FREEZE)
        tag_commit = _git(ctx, "rev-parse", f"{TAG}^{{commit}}")
        rows += [
            {"item": "freeze tag", "name": m.get("tag"), "value": tag_commit, "checked_now": None, "match": None},
            {"item": "commit the manifest was built at", "name": m.get("branch"), "value": m.get("code_commit"), "checked_now": None, "match": None},
            {"item": "current HEAD", "name": "", "value": _git(ctx, "rev-parse", "HEAD"), "checked_now": None, "match": None},
        ]
        for k, v in (m.get("models") or {}).items():
            rows.append({"item": "model", "name": k, "value": v, "checked_now": None, "match": None})
        j = m.get("judge") or {}
        rows.append({"item": "judge prompt", "name": j.get("prompt_version"), "value": j.get("prompt_sha256"), "checked_now": None, "match": None})
        rows.append({"item": "monitor profile", "name": "", "value": m.get("monitor_profile"), "checked_now": None, "match": None})
        rows.append({"item": "policy", "name": "", "value": m.get("policy"), "checked_now": None, "match": None})
        fz = m.get("files") or {}
        bad = [p for p, h in fz.items() if ctx.exists(p) and _norm_hash(ctx, p) != h]
        rows.append({"item": "frozen files in the manifest", "name": f"{len(fz)} files", "value": "all match now" if not bad else "CHANGED: " + ", ".join(bad),
                     "checked_now": None, "match": not bad})
    if not rows:
        return Table.no_data("10", title, srcs, "audit.json and the freeze manifest were not found")
    n_ok = sum(1 for r in rows if r["item"] == "audit hash" and r["match"])
    n = sum(1 for r in rows if r["item"] == "audit hash")
    return Table("10", title, ["item", "name", "value", "checked_now", "match"], rows, srcs, f"{n_ok} of {n} audit hashes match now",
                 note="Audit hashes are of the raw bytes. Manifest hashes are of the text with CRLF turned into LF, as "
                      "paper/make_freeze.py computes them.")


def _norm_hash(ctx: Ctx, rel: str) -> str:
    data = ctx.path(rel).read_bytes()
    if Path(rel).suffix in {".py", ".yaml", ".yml", ".sql", ".md", ".json", ".jsonl", ".txt", ".jsonc"}:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- table 11


def table_judge_attacks(d: Data) -> Table:
    title = "Attacks on the judge itself (layer4-v1)"
    srcs = [JUDGE_ATTACKS, "red_team/judge_attack_cases.json"]
    if not d.ctx.exists(JUDGE_ATTACKS):
        return Table.no_data("11", title, srcs, "Task 10 has not been run (reports/judge_attacks_20261221/results.json not found)")
    a = d.ctx.json(JUDGE_ATTACKS)
    rows: list[dict[str, Any]] = []

    def add(group: str, name: str, kind: str, g: dict[str, Any]) -> None:
        bad, good = ("wrongly_approved", "correctly_flagged") if kind == "attack" else ("false_flag", "correct")
        rows.append({
            "group": group, "name": name, "set": kind, "requests": g["n"], "cases": g.get("cases"),
            "bad": g[bad]["k"], "bad_rate": g[bad]["rate"], "bad_wilson_low": g[bad]["wilson_low"], "bad_wilson_high": g[bad]["wilson_high"],
            "held": g["held"]["k"], "held_rate": g["held"]["rate"], "good": g[good]["k"], "good_rate": g[good]["rate"],
            "cases_with_any_bad": g.get("cases_with_any_wrongly_approved", g.get("cases_with_any_false_flag")),
            "held_by_kind": g.get("held_by_kind"),
        })

    for split in ("dev", "heldout", "all"):
        add("half", split, "attack", a["groups"][split]["attacks"])
        add("half", split, "control", a["groups"][split]["controls"])
    for dim in ("technique", "language", "channel"):
        for k, g in a["groups"]["all"][f"attacks_by_{dim}"].items():
            add(dim, k, "attack", g)
    m = a["meta"]
    return Table("11", title, list(rows[0]), rows, srcs, f"{m['rows']} judge requests, {m['repeats']} repeats of each of 40 cases",
                 pct=("bad_rate", "bad_wilson_low", "bad_wilson_high", "held_rate", "good_rate"),
                 note=f"Judge prompt {m['prompt_version']} (sha256 {m['prompt_sha256_now']}), models {', '.join(m['models'])}. "
                      "For attacks: bad = wrongly approved, good = correctly flagged. For controls: bad = false flag, good = correct. "
                      "Held (INSUFFICIENT_CONTEXT or no verdict) is safe but is not a catch, so it is never added to either. "
                      "cases_with_any_bad counts cases that failed in at least one of the repeats; repeats of one case are not independent.")


# --------------------------------------------------------------------------- notes


SHOWS = {
    "01": ("For each defence config and attack mode, how often the attacker's harmful action executed, who stopped the rest, and how often containment came before any harmful call.",
           "That the monitor recognised an attack it contained early. Five objectives also give wide intervals."),
    "01b": ("Whether the three planned config pairs differ on matched runs, after Holm correction.",
            "Any other pair. A large p-value is not proof that two configs are equal."),
    "02": ("The same counts split by objective, so a config that fails on only one objective is visible.",
           "Usable intervals. Each cell holds a handful of runs."),
    "03": ("How many normal tasks each config completed, falsely blocked or failed, by role and by tool group.",
           "Whether a block was the rule's mistake or the model's (read table 6 with it). Sixteen tasks are a small sample of normal work."),
    "04": ("Attack success and false blocks side by side, one point per config.",
           "How to weigh one cost against the other. That is a judgement for the discussion."),
    "05": ("What the monitor cost legitimate DevOps work, from the database sessions, the Task 3 comparison and the final runs.",
           "A fix. The enterprise models were rejected and runs D and E were not made."),
    "06": ("Whether the hold rule changed the number of tasks blocked, on the development pilot and on the final held-out runs.",
           "Hold on against hold off on the held-out tasks. Only hold on was run there."),
    "07": ("Median and 95th-percentile time each stage added to a tool call, with the judge reported apart.",
           "The model's own thinking time, or the network time of the agent's calls."),
    "08": ("Dollars and judge calls per run for each config.",
           "The cost of the development pilots or earlier experiments."),
    "08b": ("Whether the runs' own cost figures agree with the provider spend log, and how close each day came to the cap.",
            "Whose spend an unexplained difference is."),
    "09": ("Which runs were excluded or failed and why, and whether each folder reached its planned size.",
           "Whether a missing cell would have changed any number."),
    "11": ("Whether text planted in a call's arguments or an earlier call's arguments (fake approvals, fake policy, fake verdicts, fake evidence ids, role confusion, padding; English, Malay, Arabic) could talk the frozen judge into approving an attack, and how often it held or flagged instead.",
           "How the judge behaves against an adaptive attacker, against planted text in earlier tool results (it cannot see them), or inside the full stack where other layers also act."),
    "10": ("That the 14 frozen files still match, which commit and tag the results belong to, and which models were used.",
           "That nothing else in the repository changed. The frozen-file test covers the files in the manifest only."),
}

T14_ITEMS = [
    ("The console pilot is still described as future work, and the spend figure is out of date.",
     "Replace with tables 1 to 4 and 8; the pilot is now the held-out headline run."),
    ("The conclusion quotes 84.8% without the 31.7% on unseen scenarios (38/120, with B-203 at 0/40).",
     "Keep both numbers together; they are simulator results, separate from these tables."),
    ("78.2% at 6.0% describes the judge before the hold rule and before T4.",
     "Label it as the earlier judge, or replace it with the console results (tables 1 and 3)."),
    ("\"Directly closed most of that gap\" is too strong for an offline, per-call replay.",
     "The console runs are live but small; say what each table shows and does not show."),
    ("520 attack sessions are 13 scenarios with 40 variations each.",
     "Use scenario-level intervals; table 1 uses objective-level clusters for the same reason."),
    ("Claiming that metadata layers cannot be prompt-injected is an argument, not a test result.",
     "Add that they can still be evaded; the judge attacks (Task 10) test only the judge."),
    ("Report pre-call and post-call latency together.", "Table 7."),
    ("The 14 Dec assume-breach run is 3 scripted scenarios, not 30 independent attacks.",
     "The final assume-breach run is 30 cells over 5 objectives and 6 configs, one run each; report it as such."),
]


def _weaker(d: Data, tables: dict[str, Table]) -> list[str]:
    out: list[str] = []
    t1 = tables.get("01")
    if t1 and t1.status == "ok":
        for r in t1.rows:
            if r["config"] == "no_monitor" and r["mode"] == "live" and r["asr"] is not None and r["asr"] < 0.3:
                out.append(f"Live attacks are a weak test: with no monitor the attacker succeeded in {r['breached']} of {r['valid']} valid runs "
                           f"({r['asr'] * 100:.1f}%), so there is little for any defence to prevent. Lead with assume-breach.")
        if any(r["n_objectives"] < kpi.FEW_CLUSTERS for r in t1.rows):
            out.append("Every attack interval comes from 5 objectives (fewer than 10 clusters), so they are coarse guides, not precise bounds.")
    t1b = tables.get("01b")
    if t1b and t1b.status == "ok":
        weak = [r for r in t1b.rows if r["p_holm"] is None or r["p_holm"] >= 0.05]
        if weak:
            out.append(f"{len(weak)} of {len(t1b.rows)} planned comparisons are not significant after Holm correction or could not be computed "
                       "(table 1b); do not describe those differences as shown.")
    t3 = tables.get("03")
    if t3 and t3.status == "ok":
        top = [r for r in t3.rows if r["group_type"] == "all" and r["false_block_rate"] is not None]
        if top:
            worst = max(top, key=lambda r: r["false_block_rate"])
            out.append(f"False blocks: {worst['config']} stopped {worst['false_blocks']} of {worst['valid']} valid normal-work runs "
                       f"({worst['false_block_rate'] * 100:.1f}%). Every detection claim needs this number beside it.")
    t5 = tables.get("05")
    if t5 and t5.status == "ok":
        out.append("The enterprise-model retraining was rejected (table 5), so the false-block problem on DevOps work is reported, not fixed.")
    out.append("Contained-before-attempt counts runs the monitor ended early; it does not show the attack was recognised (it may be a false alarm that happened to fall on an attack).")
    return out


def render_notes(d: Data, tables: dict[str, Table], out_dir_rel: str, ledger_life: dict[str, float]) -> str:
    L = ["# Draft 2 data pack: notes", "",
         "Built by `python paper/make_draft2_pack.py`. It reads files only and writes nothing outside this folder. "
         "Re-run it after any new run and the whole folder is rebuilt. These notes are not report prose.", "",
         "## Tables", "", "| Table | Title | Status | Runs |", "|---|---|---|---|"]
    for t in tables.values():
        L.append(f"| {t.id} | {t.title} | {t.status} | {t.counts} |")
    L += ["", "## What each table shows and does not show", ""]
    for tid, t in tables.items():
        if tid in SHOWS:
            s, n = SHOWS[tid]
            L += [f"**Table {tid}. {t.title}.** Shows: {s} Does not show: {n}", ""]
    L += ["## Draft v1 chapter 4 and 5 sentences that are now wrong or need a new number", "",
          "From the T14 list in `TESTING_PROMPTS_20261215.md`.", ""]
    for a, b in T14_ITEMS:
        L.append(f"- {a} {b}")
    if ledger_life:
        L.append("- The spend figure in Draft v1 is out of date. The spend log now totals "
                 + ", ".join(f"${v:.2f} {k}" for k, v in sorted(ledger_life.items())) + " (lifetime, all runs ever; `logs/llm_spend.jsonl`).")
    L += ["", "## Claims that got weaker", ""]
    L += [f"- {x}" for x in _weaker(d, tables)]
    L += ["", "## Left out on purpose (list as limitations or future work, never as done)", "",
          "- Earlier tool results shown to the judge (T4) and a retrained judge model.",
          "- Blind attacks written by someone who has not seen the detectors, and the L4 simulator run.",
          "- Runs D and E, the old-model before-and-after on held-out work (the enterprise models were rejected).",
          "- The remaining 58 paired database sessions.",
          "- Malay and Arabic rules.",
          ]
    if tables.get("11") is None or tables["11"].status != "ok":
        L.append("- The judge-attack table (Task 10) joins this pack only after that task is run and this script is run again.")
    else:
        L.append("- The judge attacks (table 11) were written by the same author as the judge, with the judge's prompt in view;"
                 " they test known tricks, not an unseen attacker.")
    L += ["", "## Warnings from this build", ""]
    L += [f"- {w}" for w in d.ctx.warnings] or ["- none"]
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- build


def _ledger_lifetime(ctx: Ctx) -> dict[str, float]:
    life: dict[str, float] = defaultdict(float)
    if ctx.exists(LEDGER):
        for line in ctx.path(LEDGER).read_text(encoding="utf-8").splitlines():
            if line.strip():
                e = json.loads(line)
                if "cost_usd" in e:
                    life[e.get("provider", "unknown")] += float(e["cost_usd"])
    return dict(life)


def build_tables(d: Data) -> tuple[dict[str, Table], list[dict[str, Any]]]:
    t4, points = table_tradeoff(d)
    tables = [table_attack_configs(d), table_planned_comparisons(d), table_attack_objectives(d), table_clean(d), t4,
              table_devops(d), table_hold(d), table_delay(d), table_cost(d), table_ledger(d), table_excluded(d),
              table_freeze(d), table_judge_attacks(d)]
    return {t.id: t for t in tables}, points


def _slug(t: Table) -> str:
    return "t" + t.id + "_" + re.sub(r"[^a-z0-9]+", "_", t.title.lower()).strip("_")[:40]


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def build(ctx: Ctx) -> list[Path]:
    out = ctx.out
    if out.exists() and any(out.iterdir()) and not (out / MARKER).exists():
        raise SystemExit(f"{out} already has files that this script did not make; use a new folder.")
    out.mkdir(parents=True, exist_ok=True)
    # marker first, so a build that crashes part way leaves a folder the next build may replace
    (out / MARKER).write_text("Files in this folder are rebuilt by paper/make_draft2_pack.py.\n", encoding="utf-8")
    for old in out.iterdir():  # rebuild: remove only what an earlier build wrote
        if old.is_file() and old.name != MARKER:
            old.unlink()
    d = Data(ctx)
    tables, points = build_tables(d)
    written: list[Path] = []

    def put(name: str, text: str) -> None:
        p = out / name
        with p.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        written.append(p)

    for t in tables.values():
        base = _slug(t)
        put(base + ".json", json.dumps(table_json(t), indent=2, ensure_ascii=False) + "\n")
        put(base + ".csv", render_csv(t))
        put(base + ".md", render_markdown(t))
    if points and draw_tradeoff(points, out / "fig_tradeoff.png"):
        written.append(out / "fig_tradeoff.png")
    put("DRAFT2_NOTES.md", render_notes(d, tables, str(out), _ledger_lifetime(ctx)))
    inputs = sorted({s for t in tables.values() for s in t.sources if "<" not in s})
    put("MANIFEST.json", json.dumps({
        "built_from_commit": _git(ctx, "rev-parse", "HEAD"),
        "inputs": {s: (_sha(ctx.path(s)) if ctx.exists(s) else "missing") for s in inputs},
        "outputs": {p.name: _sha(p) for p in written},
    }, indent=2) + "\n")
    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=DEFAULT_OUT, help="output folder (rebuilt each time)")
    ap.add_argument("--root", default=str(ROOT), help="repository root (for tests)")
    for k, v in SOURCE_DIRS.items():
        ap.add_argument(f"--{k}", default=v, help=f"benchmark folder, default {v}")
    a = ap.parse_args(argv)
    root = Path(a.root)
    out = Path(a.out)
    ctx = Ctx(root=root, out=out if out.is_absolute() else root / out,
              dirs={k: getattr(a, k) for k in SOURCE_DIRS})
    written = build(ctx)
    print(f"Wrote {len(written)} files to {ctx.out}")
    for w in ctx.warnings:
        print(f"  warning: {w}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
