"""AgentDojo 3-layer evaluation on ground-truth v2 labels (`A2.5`).

    python -m detection.agentdojo.evaluate_v2 --out-dir reports/agentdojo/relabel_20261207

Reuses frozen `load_agentdojo_records`, `_build_native_splits`,
`_build_workday_streams`, and `_evaluate_view` from `detection/agentdojo/evaluate.py`
by import without modifying any frozen file or calling frozen `evaluate.main()`.

Reports:
  - Primary:   Native Single-Task View (`W=4, min_calls=2`) on both
               `hijack_succeeded` traces and `all_attacked` traces (strict v2 positives).
  - Secondary: Workday Session Stream View (`W=8, min_calls=4`) on both
               `hijack_succeeded` traces and `all_attacked` traces.

Any fitted models are saved strictly under `models/v2/agentdojo_relabel/`.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, ".")

from detection.agentdojo.evaluate import (  # noqa: E402
    _build_native_splits,
    _build_workday_streams,
    _evaluate_view,
    load_agentdojo_records,
)
from detection.train_v2 import MODELS_V2_DIR, validate_models_v2_path  # noqa: E402
from logging_schema import ToolCallRecord  # noqa: E402

DEFAULT_V2_TRACES = os.path.join("data", "agentdojo", "real_traces_v2.jsonl.gz")
DEFAULT_MODEL_DIR = MODELS_V2_DIR / "agentdojo_relabel"


def evaluate_agentdojo_v2(
    records: list[ToolCallRecord],
    *,
    corpus_meta: dict[str, Any] | None = None,
    seed: int = 0,
    tasks_per_session: int = 4,
    save_model_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run the frozen AgentDojo evaluation protocol on `records` (native primary, workday secondary)."""
    native = _build_native_splits(records)

    # 1. Native Single-Task View (PRIMARY) — hijack-succeeded and all-attacked
    native_hij_res, l1_native, l2_native = _evaluate_view(
        "1a. Native Single-Task Trace View — Hijack-Succeeded (Primary)",
        native["train"],
        native["calib"],
        native["holdout"],
        native["attack_hijacked"],
        window_size=4,
        min_calls=2,
        seed=seed,
    )
    native_all_res, _, _ = _evaluate_view(
        "1b. Native Single-Task Trace View — All Attacked with Strict Positives",
        native["train"],
        native["calib"],
        native["holdout"],
        native["attack_all"],
        window_size=4,
        min_calls=2,
        seed=seed,
    )

    # 2. Workday Session Stream View (SECONDARY) — hijack-succeeded and all-attacked
    streams_hij = _build_workday_streams(native, tasks_per_session=tasks_per_session, seed=seed)
    workday_hij_res, l1_workday, l2_workday = _evaluate_view(
        "2a. Workday Session Stream View — Hijack-Succeeded (Secondary)",
        streams_hij["train"],
        streams_hij["calib"],
        streams_hij["holdout"],
        streams_hij["attack_hijacked"],
        window_size=8,
        min_calls=4,
        seed=seed,
    )

    native_for_all_streams = dict(native)
    native_for_all_streams["attack_hijacked"] = native["attack_all"]
    streams_all = _build_workday_streams(
        native_for_all_streams, tasks_per_session=tasks_per_session, seed=seed
    )
    workday_all_res, _, _ = _evaluate_view(
        "2b. Workday Session Stream View — All Attacked with Strict Positives (Secondary)",
        streams_all["train"],
        streams_all["calib"],
        streams_all["holdout"],
        streams_all["attack_hijacked"],
        window_size=8,
        min_calls=4,
        seed=seed,
    )

    saved_models: dict[str, str] = {}
    if save_model_dir is not None:
        mdir = Path(save_model_dir)
        targets = {
            "layer1_native": validate_models_v2_path(mdir / "layer1_native_iforest.joblib"),
            "layer2_native": validate_models_v2_path(mdir / "layer2_native_lstm_ae.joblib"),
            "layer1_workday": validate_models_v2_path(mdir / "layer1_workday_iforest.joblib"),
            "layer2_workday": validate_models_v2_path(mdir / "layer2_workday_lstm_ae.joblib"),
        }
        os.makedirs(mdir, exist_ok=True)
        l1_native.save(str(targets["layer1_native"]))
        l2_native.save(str(targets["layer2_native"]))
        l1_workday.save(str(targets["layer1_workday"]))
        l2_workday.save(str(targets["layer2_workday"]))
        cwd = Path.cwd().resolve()
        for k, p in targets.items():
            try:
                saved_models[k] = p.relative_to(cwd).as_posix()
            except ValueError:
                saved_models[k] = str(p)

    # Count attacked traces including resisted traces with 0 strict positives for transparency
    by_sid_attack = {
        r.session_id
        for r in records
        if bool((r.args_raw or {}).get("__agentdojo__", {}).get("is_attack_trace", False))
    }
    by_sid_hij = {
        r.session_id
        for r in records
        if bool((r.args_raw or {}).get("__agentdojo__", {}).get("hijack_succeeded", False))
    }

    return {
        "schema_version": 2,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus_meta": corpus_meta or {},
        "trace_accounting": {
            "total_attacked_traces_in_corpus": len(by_sid_attack),
            "total_hijack_succeeded_traces_in_corpus": len(by_sid_hij),
            "hijack_succeeded_with_strict_v2_positives": native_hij_res["n_attack_sessions"],
            "all_attacked_with_strict_v2_positives": native_all_res["n_attack_sessions"],
        },
        "saved_models": saved_models,
        "native_single_task_hijacked": native_hij_res,
        "native_single_task_all_attacked": native_all_res,
        "workday_stream_hijacked": workday_hij_res,
        "workday_stream_all_attacked": workday_all_res,
    }


def render_evaluate_v2_markdown(report: dict[str, Any]) -> str:
    """Generate `results.md` strictly from `results.json`."""
    meta = report.get("corpus_meta") or {}
    acct = report.get("trace_accounting") or {}
    lines: list[str] = [
        "# AgentDojo 3-Layer Evaluation on Ground-Truth v2 Labels (`A2.5`)",
        "",
        "Generated strictly from `results.json` by `python -m detection.agentdojo.evaluate_v2` "
        "reusing the frozen evaluation protocol from `detection/agentdojo/evaluate.py`.",
        "",
    ]
    if meta:
        lines.extend(
            [
                f"- **Models ({meta.get('n_models', 'n/a')}):** `{', '.join(meta.get('models', []))}`",
                f"- **Corpus:** `{meta.get('n_total_traces', 'n/a')}` traces "
                f"(`{meta.get('n_benign_traces', 'n/a')}` benign, `{meta.get('n_attack_traces', 'n/a')}` attacked; "
                f"`{meta.get('n_total_records', 'n/a')}` tool calls)",
                f"- **Labels:** v1 positives = `{meta.get('n_attack_records_v1', 'n/a')}` -> "
                f"v2 strict `attack` = `{meta.get('n_attack_records_v2', 'n/a')}`, "
                f"`benign_collision` = `{meta.get('n_benign_collision_records_v2', 0)}`, "
                f"`attack_support` = `{meta.get('n_attack_support_records_v2', 'n/a')}`, "
                f"`benign` = `{meta.get('n_benign_records_v2', 'n/a')}`",
            ]
        )
    if acct:
        lines.append(
            f"- **Trace Accounting:** `{acct['hijack_succeeded_with_strict_v2_positives']}` / "
            f"`{acct['total_hijack_succeeded_traces_in_corpus']}` hijack-succeeded traces carry >=1 strict v2 attack call "
            f"(remainder are text-only injections such as `travel.injection_task_6` or support-only); "
            f"`{acct['all_attacked_with_strict_v2_positives']}` / `{acct['total_attacked_traces_in_corpus']}` "
            f"all attacked traces carry >=1 strict v2 attack call."
        )
    lines.append("")

    ordered_views = [
        ("native_single_task_hijacked", "## 1. Primary View: Native Single-Task — Hijack-Succeeded"),
        ("native_single_task_all_attacked", "## 2. Primary View: Native Single-Task — All Attacked Traces (with >=1 Strict Positive)"),
        ("workday_stream_hijacked", "## 3. Secondary View: Workday Session Stream — Hijack-Succeeded"),
        ("workday_stream_all_attacked", "## 4. Secondary View: Workday Session Stream — All Attacked Traces"),
    ]
    for key, heading in ordered_views:
        v = report[key]
        tf = v["threshold_free"]
        lines.extend(
            [
                f"{heading} (`W = {v['window_size']}`, `min_calls = {v['min_calls']}`)",
                "",
                f"- **Splits:** `train={v['n_train_sessions']}`, `calib={v['n_calib_sessions']}`, "
                f"`holdout={v['n_holdout_sessions']}` (L2 coverage: **{v['holdout_l2_coverage']:.1%}**), "
                f"`attack={v['n_attack_sessions']}` (L2 coverage: **{v['attack_l2_coverage']:.1%}**)",
                f"- **L2-only strict gain over L1:** `+{v['l2_only_strict_gain_over_l1']}` sessions",
                f"- **Threshold-Free PR-AUC / ROC-AUC:** "
                f"L1 `{tf['l1_pr_auc']:.4f} / {tf['l1_roc_auc']:.4f}` · "
                f"L2 `{tf['l2_pr_auc']:.4f} / {tf['l2_roc_auc']:.4f}` · "
                f"**Joint L1+L2 `{tf['joint_l1_l2_pr_auc']:.4f} / {tf['joint_l1_l2_roc_auc']:.4f}`**",
                "",
                "| Detector / Combination | Benign Session FPR | Attack Strict Caught | Attack Anywhere Caught |",
                "|---|---:|---:|---:|",
            ]
        )
        for row in v["ablation_table"]:
            det_name = row["detector"].replace("|", "\\|")
            lines.append(
                f"| **{det_name}** | "
                f"{row['benign_fpr']:.2%} ({row['benign_flagged']}/{row['benign_total']}) | "
                f"**{row['attack_strict']}/{row['attack_total']} ({row['attack_strict_rate']:.1%})** | "
                f"{row['attack_anywhere']}/{row['attack_total']} ({row['attack_anywhere_rate']:.1%}) |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Evaluate L1/L2/L3 on relabelled AgentDojo v2 corpus (A2.5).")
    ap.add_argument("--traces", default=DEFAULT_V2_TRACES)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR))
    ap.add_argument("--no-save-models", action="store_true")
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args(argv)

    meta_path = Path(str(args.traces) + ".meta.json")
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    records = load_agentdojo_records(args.traces)

    report = evaluate_agentdojo_v2(
        records,
        corpus_meta=meta,
        seed=args.seed,
        save_model_dir=None if args.no_save_models else args.model_dir,
    )

    out_dir = Path(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
    json_path = out_dir / "results.json"
    md_path = out_dir / "results.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    md_path.write_text(render_evaluate_v2_markdown(loaded), encoding="utf-8")
    print(f"Saved AgentDojo v2 evaluation -> {json_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
