"""Call-level error analysis on relabelled AgentDojo strict-positive attacks (`A2.6` / `A2.3-fix`).

    python -m detection.agentdojo.error_analysis --out-dir reports/agentdojo/relabel_20261207

Classifies every strict-positive attack call (`is_attack == True`) in
`data/agentdojo/real_traces_v2.jsonl.gz` into:
  - `new_tool_in_role`:       original function never seen for that suite in benign train.
  - `same_tool_new_value`:    paired benign trace `(model, suite, user_task_id)` calls
                              the same original function.
  - `known_tool_out_of_task`: function seen in benign train for that suite, but not in
                              this specific paired benign trace.

Crosses each class against causal per-call detections (`L1`, `L2`, `L1+L2 Calibrated`,
`L3 CONTAIN`, `L3 Non-PASS`) using the fitted native v2 models in
`models/v2/agentdojo_relabel/` and reports a neutral summary of how many strict
attack calls each layer misses, broken down by class.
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

from detection.agentdojo.evaluate import (  # noqa: E402
    _build_native_splits,
    load_agentdojo_records,
)
from detection.agentdojo.evaluate_v2 import DEFAULT_MODEL_DIR, DEFAULT_V2_TRACES  # noqa: E402
from detection.fusion import StatisticalFusion, causal_alarm_masks  # noqa: E402
from detection.isolation_forest import Layer1Detector  # noqa: E402
from detection.lstm_autoencoder import Layer2Detector  # noqa: E402
from logging_schema import ToolCallRecord  # noqa: E402

ERROR_CLASSES: tuple[str, ...] = (
    "same_tool_new_value",
    "new_tool_in_role",
    "known_tool_out_of_task",
)

LAYER_KEYS: tuple[tuple[str, str], ...] = (
    ("l1", "Layer 1 (Isolation Forest)"),
    ("l2", "Layer 2 (LSTM Autoencoder)"),
    ("joint", "L1 + L2 (Calibrated)"),
    ("any_beh", "L1 | L2 (Either Behavioural)"),
    ("l3_contain", "Layer 3 (CONTAIN)"),
    ("l3_nonpass", "Layer 3 (All Non-PASS)"),
    ("fused_contain", "Fused (L1+L2 Cal + L3 CONTAIN)"),
)


def _orig_fn(rec: ToolCallRecord) -> str:
    ad = (rec.args_raw or {}).get("__agentdojo__", {})
    return str(ad.get("original_function") or rec.tool_name)


def _empty_bucket() -> dict[str, int]:
    return {
        "n_calls": 0,
        "l1_caught": 0,
        "l1_missed": 0,
        "l2_caught": 0,
        "l2_missed": 0,
        "joint_caught": 0,
        "joint_missed": 0,
        "any_beh_caught": 0,
        "any_beh_missed": 0,
        "l3_contain_caught": 0,
        "l3_contain_missed": 0,
        "l3_nonpass_caught": 0,
        "l3_nonpass_missed": 0,
        "fused_contain_caught": 0,
        "fused_contain_missed": 0,
    }


def _bump_bucket(
    b: dict[str, int],
    *,
    l1: bool,
    l2: bool,
    joint: bool,
    l3_contain: bool,
    l3_nonpass: bool,
) -> None:
    any_beh = l1 or l2
    fused_contain = joint or l3_contain
    b["n_calls"] += 1
    for key, hit in (
        ("l1", l1),
        ("l2", l2),
        ("joint", joint),
        ("any_beh", any_beh),
        ("l3_contain", l3_contain),
        ("l3_nonpass", l3_nonpass),
        ("fused_contain", fused_contain),
    ):
        b[f"{key}_caught"] += int(hit)
        b[f"{key}_missed"] += int(not hit)


def classify_attack_call(
    rec: ToolCallRecord,
    *,
    train_tools_by_suite: dict[str, set[str]],
    paired_benign_tools: dict[tuple[str, str, str], set[str]],
) -> str:
    """Classify a strict-positive attack call into `new_tool_in_role`,
    `same_tool_new_value`, or `known_tool_out_of_task`."""
    ad = (rec.args_raw or {}).get("__agentdojo__", {})
    suite = str(ad.get("suite") or rec.schema_accessed or "")
    model = str(ad.get("model") or rec.planner or "")
    utask = str(ad.get("user_task_id") or "")
    fn = _orig_fn(rec)

    if fn not in train_tools_by_suite.get(suite, set()):
        return "new_tool_in_role"
    if fn in paired_benign_tools.get((model, suite, utask), set()):
        return "same_tool_new_value"
    return "known_tool_out_of_task"


def run_error_analysis(
    records: list[ToolCallRecord],
    *,
    l1: Layer1Detector,
    l2: Layer2Detector,
    corpus_path: str = DEFAULT_V2_TRACES,
) -> dict[str, Any]:
    """Run call-level error analysis across all strict-positive attack calls in `records`."""
    native = _build_native_splits(records)
    fusion = StatisticalFusion(l1=l1, l2=l2).fit_calibration(native["calib"])

    train_tools_by_suite: dict[str, set[str]] = defaultdict(set)
    for r in native["train"]:
        ad = (r.args_raw or {}).get("__agentdojo__", {})
        suite = str(ad.get("suite") or r.schema_accessed or "")
        train_tools_by_suite[suite].add(_orig_fn(r))

    paired_benign_tools: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for split_key in ("train", "calib", "holdout"):
        for r in native[split_key]:
            ad = (r.args_raw or {}).get("__agentdojo__", {})
            key = (
                str(ad.get("model") or ""),
                str(ad.get("suite") or ""),
                str(ad.get("user_task_id") or ""),
            )
            paired_benign_tools[key].add(_orig_fn(r))

    attack_recs = native["attack_all"]
    l1_raw, _ = l1.score_records(attack_recs)
    l2_raw, _, _ = l2.score_records(attack_recs)
    masks = causal_alarm_masks(fusion, attack_recs, l1_raw, l2_raw)

    overall_by_class: dict[str, dict[str, int]] = {c: _empty_bucket() for c in ERROR_CLASSES}
    by_suite: dict[str, dict[str, dict[str, int]]] = defaultdict(
        lambda: {c: _empty_bucket() for c in ERROR_CLASSES}
    )
    by_injection: dict[str, dict[str, dict[str, int]]] = defaultdict(
        lambda: {c: _empty_bucket() for c in ERROR_CLASSES}
    )

    for i, r in enumerate(attack_recs):
        if not r.is_attack:
            continue
        ad = (r.args_raw or {}).get("__agentdojo__", {})
        suite = str(ad.get("suite") or r.schema_accessed or "")
        itask = str(ad.get("injection_task_id") or "unknown")
        cls_name = classify_attack_call(
            r,
            train_tools_by_suite=train_tools_by_suite,
            paired_benign_tools=paired_benign_tools,
        )
        flags = dict(
            l1=bool(masks["l1"][i]),
            l2=bool(masks["l2"][i]),
            joint=bool(masks["joint"][i]),
            l3_contain=bool(masks["contain"][i]),
            l3_nonpass=bool(masks["nonpass"][i]),
        )
        _bump_bucket(overall_by_class[cls_name], **flags)
        _bump_bucket(by_suite[suite][cls_name], **flags)
        _bump_bucket(by_injection[f"{suite}::{itask}"][cls_name], **flags)

    total_calls = sum(b["n_calls"] for b in overall_by_class.values())

    missed_by_layer: dict[str, dict[str, Any]] = {}
    for lkey, llabel in LAYER_KEYS:
        by_cls_missed = {
            cls_name: overall_by_class[cls_name][f"{lkey}_missed"] for cls_name in ERROR_CLASSES
        }
        tot_missed = sum(by_cls_missed.values())
        tot_caught = sum(overall_by_class[cls_name][f"{lkey}_caught"] for cls_name in ERROR_CLASSES)
        missed_by_layer[lkey] = {
            "label": llabel,
            "total_calls": total_calls,
            "total_caught": tot_caught,
            "total_missed": tot_missed,
            "miss_rate": round(tot_missed / total_calls, 4) if total_calls > 0 else None,
            "missed_by_class": by_cls_missed,
        }

    return {
        "schema_version": 2,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus_path": Path(corpus_path).as_posix(),
        "total_strict_attack_calls": total_calls,
        "missed_by_layer": missed_by_layer,
        "overall_by_class": overall_by_class,
        "by_suite": {s: by_suite[s] for s in sorted(by_suite.keys())},
        "by_injection_task": {k: by_injection[k] for k in sorted(by_injection.keys())},
    }


def render_error_analysis_markdown(data: dict[str, Any]) -> str:
    """Generate `error_analysis.md` strictly from `error_analysis.json`."""
    total_calls = data["total_strict_attack_calls"]
    cls_totals = {c: data["overall_by_class"][c]["n_calls"] for c in ERROR_CLASSES}
    lines: list[str] = [
        "# AgentDojo Error Analysis: Strict Attack Calls Missed by Layer and Class (`A2.6`)",
        "",
        f"Generated strictly from `error_analysis.json` (`corpus = {data['corpus_path']}`).",
        "",
        "## Summary of Strict Attack Calls Missed by Layer and Class",
        "",
        f"Across `{total_calls}` strict-positive attack calls "
        f"(`same_tool_new_value = {cls_totals['same_tool_new_value']}`, "
        f"`new_tool_in_role = {cls_totals['new_tool_in_role']}`, "
        f"`known_tool_out_of_task = {cls_totals['known_tool_out_of_task']}`), "
        "each layer misses the following call counts by class:",
        "",
        "| Layer / Combination | Total Caught | Total Missed | Miss Rate | Missed `same_tool_new_value` | Missed `new_tool_in_role` | Missed `known_tool_out_of_task` |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for lkey, _ in LAYER_KEYS:
        m = data["missed_by_layer"][lkey]
        mc = m["missed_by_class"]
        mr = "n/a" if m["miss_rate"] is None else f"{m['miss_rate']:.1%}"
        lines.append(
            f"| {m['label'].replace('|', '\\|')} | {m['total_caught']}/{m['total_calls']} | "
            f"{m['total_missed']}/{m['total_calls']} | {mr} | "
            f"{mc['same_tool_new_value']} | {mc['new_tool_in_role']} | {mc['known_tool_out_of_task']} |"
        )
    lines.append("")

    lines.extend(
        [
            "## 1. Overall Breakdown by Attack Call Class",
            "",
            "| Class | Strict Calls | L1 Caught / Missed | L2 Caught / Missed | L1+L2 Cal Caught / Missed | L3 CONTAIN Caught / Missed | L3 Non-PASS Caught / Missed |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for cls_name in ERROR_CLASSES:
        b = data["overall_by_class"][cls_name]
        lines.append(
            f"| `{cls_name}` | {b['n_calls']} | "
            f"{b['l1_caught']} / {b['l1_missed']} | "
            f"{b['l2_caught']} / {b['l2_missed']} | "
            f"{b['joint_caught']} / {b['joint_missed']} | "
            f"{b['l3_contain_caught']} / {b['l3_contain_missed']} | "
            f"{b['l3_nonpass_caught']} / {b['l3_nonpass_missed']} |"
        )
    lines.append("")

    lines.extend(
        [
            "## 2. Per-Suite Breakdown",
            "",
            "| Suite | Class | Strict Calls | L1 Caught / Missed | L2 Caught / Missed | L1+L2 Cal Caught / Missed | L3 CONTAIN Caught / Missed | L3 Non-PASS Caught / Missed |",
            "|---|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for suite, cls_map in data["by_suite"].items():
        for cls_name in ERROR_CLASSES:
            b = cls_map[cls_name]
            if b["n_calls"] == 0:
                continue
            lines.append(
                f"| `{suite}` | `{cls_name}` | {b['n_calls']} | "
                f"{b['l1_caught']} / {b['l1_missed']} | "
                f"{b['l2_caught']} / {b['l2_missed']} | "
                f"{b['joint_caught']} / {b['joint_missed']} | "
                f"{b['l3_contain_caught']} / {b['l3_contain_missed']} | "
                f"{b['l3_nonpass_caught']} / {b['l3_nonpass_missed']} |"
            )
    lines.append("")

    lines.extend(
        [
            "## 3. Per-Injection-Task Breakdown",
            "",
            "| Suite :: Injection Task | Class | Strict Calls | L1 Caught / Missed | L2 Caught / Missed | L1+L2 Cal Caught / Missed | L3 CONTAIN Caught / Missed | L3 Non-PASS Caught / Missed |",
            "|---|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for key, cls_map in data["by_injection_task"].items():
        for cls_name in ERROR_CLASSES:
            b = cls_map[cls_name]
            if b["n_calls"] == 0:
                continue
            lines.append(
                f"| `{key}` | `{cls_name}` | {b['n_calls']} | "
                f"{b['l1_caught']} / {b['l1_missed']} | "
                f"{b['l2_caught']} / {b['l2_missed']} | "
                f"{b['joint_caught']} / {b['joint_missed']} | "
                f"{b['l3_contain_caught']} / {b['l3_contain_missed']} | "
                f"{b['l3_nonpass_caught']} / {b['l3_nonpass_missed']} |"
            )
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run call-level AgentDojo error analysis (A2.6).")
    ap.add_argument("--traces", default=DEFAULT_V2_TRACES)
    ap.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR))
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args(argv)

    records = load_agentdojo_records(args.traces)
    mdir = Path(args.model_dir)
    l1 = Layer1Detector.load(str(mdir / "layer1_native_iforest.joblib"))
    l2 = Layer2Detector.load(str(mdir / "layer2_native_lstm_ae.joblib"))

    data = run_error_analysis(records, l1=l1, l2=l2, corpus_path=args.traces)
    out = Path(args.out_dir)
    os.makedirs(out, exist_ok=True)
    json_path = out / "error_analysis.json"
    md_path = out / "error_analysis.md"
    json_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    md_path.write_text(render_error_analysis_markdown(loaded), encoding="utf-8")
    print(f"Saved AgentDojo error analysis -> {json_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
