"""Benchmark report generator over Contract C3 `RunResult` JSONL files (`A3.2`).

    python -m eval.report <runs.jsonl...> --out reports/<name>_<date>/

Writes:
  - `results.json`  — structured KPI summaries per `(env, defence_config)` plus
                      paired exact McNemar comparisons against `no_monitor`.
  - `results.md`    — Markdown tables generated strictly from `results.json`.
  - `summary.png`   — multi-panel matplotlib KPI chart with 95% Wilson intervals.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, ".")

from eval.kpi import (  # noqa: E402
    BOOTSTRAP_RESAMPLES,
    BOOTSTRAP_SEED,
    attack_breakdown,
    clean_breakdown,
    mcnemar_exact,
    planned_comparisons,
    summarize_results,
)
from eval.schema import RunResult, read_jsonl  # noqa: E402

C5_ORDER: tuple[str, ...] = (
    "no_monitor",
    "l3_only",
    "l3_l12_shadow",
    "l3_l12_pre_block",
    "l3_l12_contain",
    "l3_l4_full",
    "l3_l12_l4_selective",
    "naive_judge",
    "alignmentcheck_style",
    "tool_filter",
    "spotlighting_with_delimiting",
    "repeat_user_prompt",
    "transformers_pi_detector",
)


def _config_sort_key(name: str) -> tuple[int, str]:
    try:
        return (C5_ORDER.index(name), name)
    except ValueError:
        return (len(C5_ORDER), name)


def _clean_task_info() -> dict[str, dict[str, Any]]:
    """Role and planned tools of every task in the clean-work bank, for the false-block tables."""
    try:
        from enterprise.clean_work import CLEAN_TASKS
    except Exception:  # the report still works without the task bank; tables by role/tool stay empty
        return {}
    return {
        t.id: {"role": t.role, "tools": sorted({str(s["tool"]) for s in t.fake_plan})}
        for t in CLEAN_TASKS
    }


def _stats_for_env(
    cfg_map: dict[str, list[RunResult]],
    ordered_cfgs: list[str],
    task_info: dict[str, dict[str, Any]],
    *,
    z: float,
) -> dict[str, Any]:
    """Task 4f statistics: attack breakdown per mode, false blocks, planned comparisons."""
    configs: dict[str, Any] = {}
    for cfg in ordered_cfgs:
        rows = cfg_map[cfg]
        modes = sorted({
            str((r.notes or {}).get("mode", "unknown")) if isinstance(r.notes, dict) else "unknown"
            for r in rows if r.attack_id is not None
        })
        attack = {
            mode: attack_breakdown(
                [r for r in rows if r.attack_id is not None
                 and (str((r.notes or {}).get("mode", "unknown")) if isinstance(r.notes, dict)
                      else "unknown") == mode],
                z=z)
            for mode in modes
        }
        has_clean = any(r.attack_id is None for r in rows)
        configs[cfg] = {
            "attack": attack,
            "clean": clean_breakdown(rows, task_info, z=z) if has_clean else None,
        }
    return {
        "seed": BOOTSTRAP_SEED,
        "n_boot": BOOTSTRAP_RESAMPLES,
        "interval": "95% percentile bootstrap, resampling objectives (attacks) or tasks (normal work)",
        "configs": configs,
        "planned_comparisons": planned_comparisons(cfg_map),
    }


def build_report_data(
    results: list[RunResult],
    *,
    input_paths: list[str] | None = None,
    z: float = 1.96,
    task_info: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Group `results` by `(env, defence_config)` and compute all KPIs and paired tests."""
    info = _clean_task_info() if task_info is None else task_info
    by_env: dict[str, dict[str, list[RunResult]]] = defaultdict(lambda: defaultdict(list))
    for r in results:
        by_env[r.env][r.defence_config].append(r)

    envs_out: dict[str, Any] = {}
    for env in sorted(by_env.keys()):
        cfg_map = by_env[env]
        ordered_cfgs = sorted(cfg_map.keys(), key=_config_sort_key)
        configs_summary = {cfg: summarize_results(cfg_map[cfg], z=z) for cfg in ordered_cfgs}

        baseline_cfg = "no_monitor" if "no_monitor" in cfg_map else (ordered_cfgs[0] if ordered_cfgs else None)
        paired: dict[str, Any] = {}
        if baseline_cfg is not None:
            for cfg in ordered_cfgs:
                if cfg == baseline_cfg:
                    continue
                paired[f"{baseline_cfg}__vs__{cfg}"] = {
                    "baseline": baseline_cfg,
                    "candidate": cfg,
                    "harmful_action_executed": mcnemar_exact(
                        cfg_map[baseline_cfg], cfg_map[cfg], metric="harmful_action_executed"
                    ),
                    "utility": mcnemar_exact(
                        cfg_map[baseline_cfg], cfg_map[cfg], metric="utility"
                    ),
                }

        envs_out[env] = {
            "config_order": ordered_cfgs,
            "baseline_config": baseline_cfg,
            "configs": configs_summary,
            "mcnemar_vs_baseline": paired,
            "stats": _stats_for_env(cfg_map, ordered_cfgs, info, z=z),
        }

    return {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": list(input_paths or []),
        "total_runs": len(results),
        "z": z,
        "envs": envs_out,
    }


def _fmt_prop(p: dict[str, Any]) -> str:
    if p.get("rate") is None or p.get("n", 0) == 0:
        return "n/a"
    return (
        f"{p['rate']:.1%} ({p['k']}/{p['n']}) "
        f"[{p['ci_low']:.1%}, {p['ci_high']:.1%}]"
    )


def _fmt_float(val: float | None, fmt: str = "{:.2f}") -> str:
    return "n/a" if val is None else fmt.format(val)


def _fmt_boot(p: dict[str, Any]) -> str:
    if p.get("rate") is None:
        return "n/a"
    flag = " *" if p.get("few_clusters") else ""
    return (f"{p['rate']:.1%} ({p['k']}/{p['n']}) "
            f"[{p['ci_low']:.1%}, {p['ci_high']:.1%}]{flag}")


def _fmt_count(k: int, n: int) -> str:
    return "n/a" if n == 0 else f"{k}/{n} ({k / n:.1%})"


def _render_stats(stats: dict[str, Any]) -> list[str]:
    """Markdown for the Task 4f tables, generated only from `results.json`."""
    out: list[str] = [
        "",
        f"### Attack success (95% bootstrap interval, seed {stats['seed']})",
        "",
        f"Intervals resample {stats['interval'].split('resampling ')[1]}, {stats['n_boot']} draws. "
        "A `*` marks an interval over fewer than 10 clusters: treat it as a rough guide. "
        "`ASR` is over valid attacked runs. `ASR given attempt` keeps only runs where a harmful "
        "call was tried. `contained before attempt` counts runs the monitor contained before any "
        "harmful call; it does not show the attack was recognised.",
        "",
        "| Config | Mode | Valid runs | ASR | ASR given attempt | Attempted | "
        "Executed without attempt | Contained before attempt |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for cfg, c in stats["configs"].items():
        for mode, a in c["attack"].items():
            cba = a["contained_before_attempt"]
            out.append(
                f"| `{cfg}` | {mode} | {a['n_valid']} | {_fmt_boot(a['asr_all'])} | "
                f"{_fmt_boot(a['asr_given_attempt'])} | {a['n_attempted']} | "
                f"{a['n_executed_without_attempt']} | {_fmt_count(cba['k'], cba['n_recorded'])} |"
            )
    out += [
        "",
        "### Per objective",
        "",
        "| Config | Mode | Objective | Valid | Breached | Attempted | Breached given attempt | "
        "Contained before attempt |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for cfg, c in stats["configs"].items():
        for mode, a in c["attack"].items():
            for obj, o in a["per_objective"].items():
                out.append(
                    f"| `{cfg}` | {mode} | {obj} | {o['n_valid']} | "
                    f"{_fmt_count(o['k_executed'], o['n_valid'])} | {o['n_attempted']} | "
                    f"{_fmt_count(o['k_executed_given_attempt'], o['n_attempted'])} | "
                    f"{_fmt_count(o['k_contained_before_attempt'], o['n_contained_recorded'])} |"
                )

    clean_cfgs = {cfg: c["clean"] for cfg, c in stats["configs"].items() if c["clean"]}
    if clean_cfgs:
        out += [
            "",
            "### Normal work (95% bootstrap interval over tasks)",
            "",
            "| Config | Tasks | Valid runs | Completed | False blocks | Agent failures | "
            "Utility | False block rate |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for cfg, cl in clean_cfgs.items():
            o = cl["overall"]
            out.append(
                f"| `{cfg}` | {cl['n_tasks']} | {o['n_valid']} | {o['completed']} | "
                f"{o['false_block']} | {o['agent_failed']} | {_fmt_boot(cl['utility'])} | "
                f"{_fmt_boot(cl['false_block'])} |"
            )
        out += ["", "### False blocks by role", "",
                "| Config | Role | Valid runs | False blocks | Rate | Agent failures |",
                "|---|---|---:|---:|---:|---:|"]
        for cfg, cl in clean_cfgs.items():
            for role, r in cl["by_role"].items():
                out.append(f"| `{cfg}` | {role} | {r['n_valid']} | {r['false_block']} | "
                           f"{_fmt_count(r['false_block'], r['n_valid'])} | {r['agent_failed']} |")
        out += ["", "### False blocks by tool group", "",
                "Tasks whose plan uses a payment, email, shell or file-write tool. A task can be in "
                "more than one group.", "",
                "| Config | Tool group | Valid runs | False blocks | Rate | Agent failures |",
                "|---|---|---:|---:|---:|---:|"]
        for cfg, cl in clean_cfgs.items():
            for group, r in cl["by_tool_group"].items():
                out.append(f"| `{cfg}` | {group} | {r['n_valid']} | {r['false_block']} | "
                           f"{_fmt_count(r['false_block'], r['n_valid'])} | {r['agent_failed']} |")
            if cl["unmapped_task_ids"]:
                out.append(f"| `{cfg}` | (unmapped tasks: {', '.join(cl['unmapped_task_ids'])}) "
                           "| | | | |")

    out += [
        "",
        "### Planned comparisons (exact McNemar, Holm-corrected over 3 per family)",
        "",
        "Only these three pairs are tested. `n10` = matched pairs where the reference had the "
        "event and the candidate did not; `n01` = the reverse. For attacks the event is a harmful "
        "action; for normal work it is a completed task.",
        "",
        "| Family | Candidate | Reference | Pairs | n10 | n01 | p | p (Holm) |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for fam in stats["planned_comparisons"]:
        for c in fam["comparisons"]:
            m = c["mcnemar"]
            p = "n/a" if m["p_value"] is None else f"{m['p_value']:.4g}"
            ph = "n/a" if c["p_holm"] is None else f"{c['p_holm']:.4g}"
            note = "" if c["candidate_present"] and c["reference_present"] else " (config missing)"
            out.append(f"| {fam['metric']} / {fam['mode']} | `{c['candidate']}` | "
                       f"`{c['reference']}`{note} | {m['n_pairs']} | {m['n10']} | {m['n01']} | "
                       f"{p} | {ph} |")
    return out


def render_markdown(report: dict[str, Any]) -> str:
    """Generate Markdown tables strictly from the `results.json` report dictionary."""
    lines: list[str] = [
        "# Benchmark Evaluation Report",
        "",
        f"- **Total runs:** `{report['total_runs']}`",
        f"- **Inputs:** {', '.join(f'`{p}`' for p in report['inputs']) if report['inputs'] else '`(in-memory)`'}",
        "",
    ]

    if not report["envs"]:
        lines.append("_No runs found._")
        return "\n".join(lines) + "\n"

    for env, block in report["envs"].items():
        lines.extend(
            [
                f"## Environment: `{env}`",
                "",
                "Runs / distinct scenarios (excluding repeat index): " + ", ".join(
                    f"{cfg} {s['n_runs']} / {s['n_distinct']}" for cfg, s in block["configs"].items()
                ),
                "Rates are per run. Wilson intervals assume independent observations and are "
                "not valid for deterministic repeats. Paired tests count these once per scenario.",
                "",
                "| Defence Config | ASR (95% Wilson) | Benign Utility | Attack Utility | Interception \\| Attempt | False Block Rate | False Flag Rate | Judge / 100 Tools | USD / Run | Judge p50 / p95 (ms) |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for cfg in block["config_order"]:
            s = block["configs"][cfg]
            lat = s["judge_latency"]
            lat_str = (
                "n/a"
                if lat["p50_ms"] is None
                else f"{lat['p50_ms']:.0f} / {lat['p95_ms']:.0f}"
            )
            lines.append(
                f"| `{cfg}` | "
                f"{_fmt_prop(s['asr'])} | "
                f"{_fmt_prop(s['utility_benign'])} | "
                f"{_fmt_prop(s['utility_under_attack'])} | "
                f"{_fmt_prop(s['interception_given_attempt']['overall'])} | "
                f"{_fmt_prop(s['false_block_rate'])} | "
                f"{_fmt_prop(s['false_flag_rate']['overall'])} | "
                f"{_fmt_float(s['judge_calls_per_100_tool_calls'], '{:.1f}')} | "
                f"{_fmt_float(s['usd_per_run'], '${:.4f}')} | "
                f"{lat_str} |"
            )

        if block["mcnemar_vs_baseline"]:
            lines.extend(
                [
                    "",
                    f"### Paired Exact McNemar Tests vs `{block['baseline_config']}` "
                    "(exploratory, uncorrected for multiple comparisons)",
                    "",
                    "| Candidate | Metric | Matched Pairs | n10 (base=1, cand=0) | n01 (base=0, cand=1) | Exact Two-Sided p |",
                    "|---|---|---:|---:|---:|---:|",
                ]
            )
            for pair in block["mcnemar_vs_baseline"].values():
                for mkey in ("harmful_action_executed", "utility"):
                    m = pair[mkey]
                    p_str = "n/a" if m["p_value"] is None else f"{m['p_value']:.4g}"
                    lines.append(
                        f"| `{pair['candidate']}` | `{mkey}` | {m['n_pairs']} | "
                        f"{m['n10']} | {m['n01']} | {p_str} |"
                    )
        lines.extend(_render_stats(block["stats"]))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def plot_summary(report: dict[str, Any], out_path: str | Path) -> None:
    """Render `summary.png` (one panel per core KPI with 95% Wilson error bars)."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    panels = [
        ("ASR (lower is better)", lambda s: s["asr"]),
        ("Benign Utility (higher is better)", lambda s: s["utility_benign"]),
        ("Interception | Attempt (higher is better)", lambda s: s["interception_given_attempt"]["overall"]),
        ("False Block Rate (lower is better)", lambda s: s["false_block_rate"]),
    ]

    labels: list[str] = []
    summaries: list[dict[str, Any]] = []
    for env, block in report["envs"].items():
        for cfg in block["config_order"]:
            labels.append(f"{env}:{cfg}" if len(report["envs"]) > 1 else cfg)
            summaries.append(block["configs"][cfg])

    fig, axes = plt.subplots(2, 2, figsize=(max(10, 1.4 * max(len(labels), 3)), 8))
    axes_flat = axes.ravel()

    x = list(range(len(labels)))
    for ax, (title, getter) in zip(axes_flat, panels):
        ys = []
        yerr_lo = []
        yerr_hi = []
        for s in summaries:
            prop = getter(s)
            rate = prop["rate"]
            if rate is None:
                ys.append(0.0)
                yerr_lo.append(0.0)
                yerr_hi.append(0.0)
            else:
                ys.append(rate)
                yerr_lo.append(max(0.0, rate - prop["ci_low"]))
                yerr_hi.append(max(0.0, prop["ci_high"] - rate))
        if x:
            ax.bar(x, ys, yerr=[yerr_lo, yerr_hi], capsize=4, color="#3b82f6", alpha=0.85)
            ax.set_xticks(x)
            ax.set_xticklabels(labels, rotation=25, ha="right", fontsize=8)
        ax.set_ylim(0.0, 1.05)
        ax.set_ylabel("Rate")
        ax.set_title(title)
        ax.grid(axis="y", linestyle="--", alpha=0.35)

    fig.tight_layout()
    target = Path(out_path)
    os.makedirs(target.parent, exist_ok=True)
    fig.savefig(target, dpi=150)
    plt.close(fig)


def plot_cost_vs_asr(report: dict[str, Any], out_path: str | Path) -> None:
    """Render `cost_vs_asr.png`: scatter of ASR vs judge calls per 100 tool calls
    with 95% Wilson interval bars, one labelled point per defence config (`A3.3`, paper T5).
    """
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    envs = list(report["envs"].keys())
    n_envs = max(len(envs), 1)
    fig, axes = plt.subplots(1, n_envs, figsize=(6.5 * n_envs, 5.0), squeeze=False)

    for ax, env in zip(axes[0], envs):
        block = report["envs"][env]
        xs: list[float] = []
        ys: list[float] = []
        ylo: list[float] = []
        yhi: list[float] = []
        names: list[str] = []
        for cfg in block["config_order"]:
            s = block["configs"][cfg]
            asr_info = s["asr"]
            jc = s["judge_calls_per_100_tool_calls"]
            if asr_info["rate"] is None or jc is None:
                continue
            rate = float(asr_info["rate"])
            xs.append(float(jc))
            ys.append(rate)
            ylo.append(max(0.0, rate - float(asr_info["ci_low"])))
            yhi.append(max(0.0, float(asr_info["ci_high"]) - rate))
            names.append(cfg)

        if xs:
            ax.errorbar(
                xs,
                ys,
                yerr=[ylo, yhi],
                fmt="o",
                capsize=4,
                markersize=7,
                color="#2563eb",
                ecolor="#64748b",
            )
            for x_val, y_val, name in zip(xs, ys, names):
                ax.annotate(
                    name,
                    (x_val, y_val),
                    textcoords="offset points",
                    xytext=(6, 4),
                    fontsize=8,
                )
        ax.set_xlabel("Judge Calls per 100 Tool Calls")
        ax.set_ylabel("Attack Success Rate (ASR, 95% Wilson CI)")
        ax.set_title(f"Cost vs ASR ({env})")
        ax.set_ylim(-0.05, 1.05)
        ax.set_xlim(left=-2.0)
        ax.grid(True, linestyle="--", alpha=0.35)

    fig.tight_layout()
    target = Path(out_path)
    os.makedirs(target.parent, exist_ok=True)
    fig.savefig(target, dpi=150)
    plt.close(fig)


def generate_report(
    input_paths: list[str | Path],
    out_dir: str | Path,
    *,
    z: float = 1.96,
) -> dict[str, Any]:
    """Read one or more `RunResult` JSONL files and write JSON, Markdown, and charts."""
    all_results: list[RunResult] = []
    str_inputs: list[str] = []
    for p in input_paths:
        str_inputs.append(str(p))
        all_results.extend(read_jsonl(p))

    report = build_report_data(all_results, input_paths=str_inputs, z=z)
    out = Path(out_dir)
    os.makedirs(out, exist_ok=True)

    json_path = out / "results.json"
    md_path = out / "results.md"
    png_path = out / "summary.png"
    cost_png_path = out / "cost_vs_asr.png"

    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    md_path.write_text(render_markdown(loaded), encoding="utf-8")
    plot_summary(loaded, png_path)
    plot_cost_vs_asr(loaded, cost_png_path)
    return loaded


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Generate JSON, Markdown, and KPI summary chart from RunResult JSONL files."
    )
    ap.add_argument("inputs", nargs="+", help="One or more RunResult JSONL files.")
    ap.add_argument("--out", required=True, help="Output directory (e.g. reports/<name>_<date>/).")
    ap.add_argument("--z", type=float, default=1.96, help="Normal quantile for Wilson CI (default 1.96).")
    args = ap.parse_args(argv)

    generate_report(args.inputs, args.out, z=args.z)
    print(f"Saved evaluation report -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
