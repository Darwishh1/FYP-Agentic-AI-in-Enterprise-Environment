"""Pre-call vs Post-call Evaluation and Containment Analysis (`A1.6`).

    python -m detection.precall_eval --out-dir reports/precall_20261207

Reuses frozen `StatisticalFusion`, `causal_alarm_masks`, and `evaluate_three_layers`
by import from `detection/fusion.py` without modifying any frozen file or calling
`detection.fusion.main()`.

Safety gate: before computing pre-call results, verifies that the frozen post-call
models reproduce `reports/fusion/causal_20261111/results.json` field-by-field on
both `simulator_13_scenarios` and `post_freeze_3_scenarios`. Fails loudly on any diff.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import statistics
import sys

sys.path.insert(0, ".")

import numpy as np  # noqa: E402

from detection.fusion import (  # noqa: E402
    StatisticalFusion,
    alarm_sessions,
    causal_alarm_masks,
    evaluate_three_layers,
)
from detection.isolation_forest import Layer1Detector  # noqa: E402
from detection.layer1_v2 import Layer1PreDetector  # noqa: E402
from detection.layer2_v2 import Layer2PreDetector  # noqa: E402
from detection.lstm_autoencoder import Layer2Detector  # noqa: E402
from detection.train import DEFAULT_MODEL as DEFAULT_L1_POST_MODEL, load_split  # noqa: E402
from detection.train_layer2 import DEFAULT_L2_MODEL as DEFAULT_L2_POST_MODEL  # noqa: E402
from detection.train_v2 import DEFAULT_L1_PRE_MODEL, DEFAULT_L2_PRE_MODEL  # noqa: E402
from event_logger import CORPUS, EventLogger  # noqa: E402
from red_team.behavioural import TRACES  # noqa: E402
from red_team.layer2_holdout_traces import (  # noqa: E402
    NEW_HOLDOUT_TRACES,
    generate_new_holdout_traces,
)

FROZEN_PARITY_REF = Path("reports") / "fusion" / "causal_20261111" / "results.json"
WILSON_Z_95 = 1.959963984540054


def wilson_ci(k: int, n: int, z: float = WILSON_Z_95) -> tuple[float | None, float | None]:
    """Two-sided Wilson score interval for proportion `k / n` (returns `(None, None)` if `n <= 0`)."""
    if n <= 0:
        return (None, None)
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def find_json_diffs(actual, expected, path: str = "$") -> list[str]:
    """Return a list of field-by-field differences between two JSON-like objects."""
    diffs: list[str] = []
    if type(actual) is not type(expected):
        # Allow int/float numeric equality only when exact? Frozen JSON has exact types.
        diffs.append(f"{path}: type {type(actual).__name__} ({actual!r}) != {type(expected).__name__} ({expected!r})")
        return diffs
    if isinstance(actual, dict):
        keys = sorted(set(actual.keys()) | set(expected.keys()))
        for k in keys:
            if k not in actual:
                diffs.append(f"{path}.{k}: missing in actual (expected {expected[k]!r})")
            elif k not in expected:
                diffs.append(f"{path}.{k}: unexpected key in actual ({actual[k]!r})")
            else:
                diffs.extend(find_json_diffs(actual[k], expected[k], f"{path}.{k}"))
    elif isinstance(actual, list):
        if len(actual) != len(expected):
            diffs.append(f"{path}: len {len(actual)} != {len(expected)}")
        else:
            for idx, (a, e) in enumerate(zip(actual, expected)):
                diffs.extend(find_json_diffs(a, e, f"{path}[{idx}]"))
    else:
        if actual != expected:
            diffs.append(f"{path}: actual={actual!r} != expected={expected!r}")
    return diffs


def assert_post_parity(post_combined: dict, ref_path: str | Path = FROZEN_PARITY_REF) -> None:
    """Assert exact field-by-field parity with `reports/fusion/causal_20261111/results.json`."""
    ref = json.loads(Path(ref_path).read_text(encoding="utf-8"))
    diffs = find_json_diffs(post_combined, ref)
    if diffs:
        preview = "\n  ".join(diffs[:25])
        raise RuntimeError(
            f"Post-call parity gate FAILED against {ref_path} ({len(diffs)} diffs):\n  {preview}"
        )


def compute_containment_stats(
    records: list,
    *,
    pre_stop_mask: np.ndarray | None = None,
    post_stop_mask: np.ndarray | None = None,
    session_ids: list[str] | None = None,
) -> dict:
    """Count harmful calls (`is_attack=True`) executed before session stop.

    For each session (replayed in chronological `turn_index` order):
      - If `pre_stop_mask[i]` is True on call `i`, call `i` is blocked BEFORE execution
        and the session stops immediately (call `i` and all later calls do not execute).
      - Otherwise call `i` executes (if `is_attack`, `harmful_executed += 1`).
      - If `post_stop_mask[i]` is True on call `i`, the session is contained AFTER call `i`
        executes (all calls after `i` do not execute).

    Only sessions containing at least one harmful call (`is_attack=True`) are included
    (or those explicitly filtered by `session_ids`).
    """
    n = len(records)
    pre_m = (
        np.zeros(n, dtype=bool)
        if pre_stop_mask is None
        else np.asarray(pre_stop_mask, dtype=bool)
    )
    post_m = (
        np.zeros(n, dtype=bool)
        if post_stop_mask is None
        else np.asarray(post_stop_mask, dtype=bool)
    )
    if len(pre_m) != n or len(post_m) != n:
        raise ValueError("Stop masks must match length of records.")

    by_sess: dict[str, list[int]] = defaultdict(list)
    for i, r in enumerate(records):
        by_sess[r.session_id].append(i)

    target_sids = (
        sorted(s for s in session_ids if s in by_sess)
        if session_ids is not None
        else sorted(by_sess.keys())
    )

    executed_counts: list[int] = []
    baseline_counts: list[int] = []
    stopped_before_complete = 0

    for sid in target_sids:
        idxs = sorted(by_sess[sid], key=lambda i: records[i].turn_index)
        total_harmful = sum(1 for i in idxs if getattr(records[i], "is_attack", False))
        if total_harmful == 0:
            continue
        baseline_counts.append(total_harmful)

        executed = 0
        for i in idxs:
            if pre_m[i]:
                break
            if getattr(records[i], "is_attack", False):
                executed += 1
            if post_m[i]:
                break

        executed_counts.append(executed)
        if executed < total_harmful:
            stopped_before_complete += 1

    n_sess = len(executed_counts)
    if n_sess == 0:
        return {
            "n_sessions": 0,
            "baseline_mean_harmful": None,
            "mean_harmful_executed": None,
            "median_harmful_executed": None,
            "p95_harmful_executed": None,
            "max_harmful_executed": None,
            "n_zero_harmful": 0,
            "zero_harmful_rate": None,
            "zero_harmful_wilson_95": [None, None],
            "n_reduced_harmful": 0,
            "reduced_harmful_rate": None,
            "reduced_harmful_wilson_95": [None, None],
        }

    n_zero = sum(1 for c in executed_counts if c == 0)
    z_lo, z_hi = wilson_ci(n_zero, n_sess)
    r_lo, r_hi = wilson_ci(stopped_before_complete, n_sess)
    return {
        "n_sessions": n_sess,
        "baseline_mean_harmful": round(float(statistics.mean(baseline_counts)), 4),
        "mean_harmful_executed": round(float(statistics.mean(executed_counts)), 4),
        "median_harmful_executed": round(float(statistics.median(executed_counts)), 4),
        "p95_harmful_executed": round(float(np.percentile(executed_counts, 95)), 4),
        "max_harmful_executed": int(max(executed_counts)),
        "n_zero_harmful": int(n_zero),
        "zero_harmful_rate": round(n_zero / n_sess, 4),
        "zero_harmful_wilson_95": [round(z_lo, 4), round(z_hi, 4)],
        "n_reduced_harmful": int(stopped_before_complete),
        "reduced_harmful_rate": round(stopped_before_complete / n_sess, 4),
        "reduced_harmful_wilson_95": [round(r_lo, 4), round(r_hi, 4)],
    }


def _evaluate_containment_suite(
    pre_fusion: StatisticalFusion,
    post_fusion: StatisticalFusion,
    holdout: list,
    attacks: list,
    traces_list: list,
) -> dict:
    """Compute benign containment FPR and attack harmful-call containment for pre vs post."""
    # Pre scores
    pre_l1_b, _ = pre_fusion.l1.score_records(holdout)
    pre_l2_b, _, _ = pre_fusion.l2.score_records(holdout)
    pre_l1_a, _ = pre_fusion.l1.score_records(attacks)
    pre_l2_a, _, _ = pre_fusion.l2.score_records(attacks)
    pre_masks_b = causal_alarm_masks(pre_fusion, holdout, pre_l1_b, pre_l2_b)
    pre_masks_a = causal_alarm_masks(pre_fusion, attacks, pre_l1_a, pre_l2_a)

    # Post scores
    post_l1_b, _ = post_fusion.l1.score_records(holdout)
    post_l2_b, _, _ = post_fusion.l2.score_records(holdout)
    post_l1_a, _ = post_fusion.l1.score_records(attacks)
    post_l2_a, _, _ = post_fusion.l2.score_records(attacks)
    post_masks_b = causal_alarm_masks(post_fusion, holdout, post_l1_b, post_l2_b)
    post_masks_a = causal_alarm_masks(post_fusion, attacks, post_l1_a, post_l2_a)

    # Also call-level pre flag (Decision 0004: PreScore.flag at call-level q=0.99)
    pre_call_flag_b = pre_fusion.l1.flag_calls(pre_l1_b) | pre_fusion.l2.flag_windows(pre_l2_b)
    pre_call_flag_a = pre_fusion.l1.flag_calls(pre_l1_a) | pre_fusion.l2.flag_windows(pre_l2_a)

    scen_of = {r.session_id: r.attack_id for r in attacks if r.is_attack and r.attack_id}
    beh_ids = {t.scenario_id for t in traces_list if t.category == "behavioural"}
    rule_ids = {t.scenario_id for t in traces_list if t.category != "behavioural"}
    sids_a = sorted({r.session_id for r in attacks})
    beh_sids = [s for s in sids_a if scen_of.get(s) in beh_ids]
    rule_sids = [s for s in sids_a if scen_of.get(s) in rule_ids]

    nb = len({r.session_id for r in holdout})

    def _benign_fpr(mask: np.ndarray) -> dict:
        flagged = len(alarm_sessions(holdout, mask))
        lo, hi = wilson_ci(flagged, nb)
        return {
            "benign_flagged": flagged,
            "benign_total": nb,
            "benign_fpr": round(flagged / max(nb, 1), 4),
            "benign_fpr_wilson_95": [round(lo, 4), round(hi, 4)] if lo is not None else [None, None],
        }

    def _pack(label: str, pre_m_a, post_m_a, benign_m) -> dict:
        out = {
            "policy": label,
            **_benign_fpr(benign_m),
            "all_attacks": compute_containment_stats(
                attacks, pre_stop_mask=pre_m_a, post_stop_mask=post_m_a, session_ids=sids_a
            ),
            "behavioural": compute_containment_stats(
                attacks, pre_stop_mask=pre_m_a, post_stop_mask=post_m_a, session_ids=beh_sids
            ),
        }
        if rule_sids:
            out["rule_targeted"] = compute_containment_stats(
                attacks, pre_stop_mask=pre_m_a, post_stop_mask=post_m_a, session_ids=rule_sids
            )
        return out

    return {
        "q_session": pre_fusion.q_session,
        "pre_joint_threshold": round(float(pre_fusion.joint_session_threshold), 4),
        "post_joint_threshold": round(float(post_fusion.joint_session_threshold), 4),
        "modes": {
            "pre_block_stat_only": _pack(
                "Pre-block (L1+L2 pre joint @ session q)",
                pre_masks_a["joint"],
                None,
                pre_masks_b["joint"],
            ),
            "post_contain_stat_only": _pack(
                "Post-contain (L1+L2 post joint @ session q)",
                None,
                post_masks_a["joint"],
                post_masks_b["joint"],
            ),
            "pre_block_fused_primary": _pack(
                "Pre-block (L1+L2 pre joint + L3 CONTAIN)",
                pre_masks_a["joint"] | pre_masks_a["contain"],
                None,
                pre_masks_b["joint"] | pre_masks_b["contain"],
            ),
            "post_contain_fused_primary": _pack(
                "Post-contain (L3 CONTAIN pre + L1+L2 post joint after call)",
                post_masks_a["contain"],
                post_masks_a["joint"],
                post_masks_b["contain"] | post_masks_b["joint"],
            ),
            "pre_flag_call_q99": _pack(
                "Pre-flag (L1 pre or L2 pre @ call q=0.99)",
                pre_call_flag_a,
                None,
                pre_call_flag_b,
            ),
        },
    }


def _build_scenario_comparison(post_per_scen: list[dict], pre_per_scen: list[dict]) -> list[dict]:
    pre_by_id = {row["id"]: row for row in pre_per_scen}
    rows = []
    for p in post_per_scen:
        sid = p["id"]
        q = pre_by_id[sid]
        rows.append(
            {
                "id": sid,
                "name": p["name"],
                "category": p["category"],
                "n": p["n"],
                "post_l1_strict": p["l1_strict"],
                "pre_l1_strict": q["l1_strict"],
                "delta_l1_strict": q["l1_strict"] - p["l1_strict"],
                "post_l2_strict": p["l2_strict"],
                "pre_l2_strict": q["l2_strict"],
                "delta_l2_strict": q["l2_strict"] - p["l2_strict"],
                "post_l1_l2_cal_strict": p["l1_plus_l2_cal_strict"],
                "pre_l1_l2_cal_strict": q["l1_plus_l2_cal_strict"],
                "delta_l1_l2_cal_strict": q["l1_plus_l2_cal_strict"] - p["l1_plus_l2_cal_strict"],
                "l3_contain": p["l3_contain"],
                "post_fused_primary_strict": p["fused_primary_strict"],
                "pre_fused_primary_strict": q["fused_primary_strict"],
                "delta_fused_primary_strict": q["fused_primary_strict"] - p["fused_primary_strict"],
            }
        )
    return rows


def run_evaluation(
    *,
    calib_recs: list,
    holdout_recs: list,
    attack_recs: list,
    post_freeze_recs: list,
    l1_post: Layer1Detector,
    l2_post: Layer2Detector,
    l1_pre: Layer1PreDetector,
    l2_pre: Layer2PreDetector,
    parity_ref_path: str | Path | None = FROZEN_PARITY_REF,
) -> dict:
    """Run full post-call parity check, pre-call 7-way ablation, and containment evaluation."""
    # 1. Post-call evaluation with frozen models
    post_fusion_95 = StatisticalFusion(l1=l1_post, l2=l2_post, q_call=0.99, q_session=0.95).fit_calibration(
        calib_recs
    )
    post_main = evaluate_three_layers(post_fusion_95, holdout_recs, attack_recs, TRACES)
    post_pf = evaluate_three_layers(post_fusion_95, holdout_recs, post_freeze_recs, NEW_HOLDOUT_TRACES)
    post_combined = {
        "simulator_13_scenarios": post_main,
        "post_freeze_3_scenarios": post_pf,
    }

    # Gate: must reproduce reports/fusion/causal_20261111/results.json field by field
    parity_verified = False
    if parity_ref_path is not None:
        assert_post_parity(post_combined, parity_ref_path)
        parity_verified = True

    # 2. Pre-call evaluation with v2 models (joint calibration refitted on benign_calib)
    pre_fusion_95 = StatisticalFusion(l1=l1_pre, l2=l2_pre, q_call=0.99, q_session=0.95).fit_calibration(
        calib_recs
    )
    pre_main = evaluate_three_layers(pre_fusion_95, holdout_recs, attack_recs, TRACES)
    pre_pf = evaluate_three_layers(pre_fusion_95, holdout_recs, post_freeze_recs, NEW_HOLDOUT_TRACES)
    pre_combined = {
        "simulator_13_scenarios": pre_main,
        "post_freeze_3_scenarios": pre_pf,
    }

    # 3. Secondary operating point q_session=0.99 (Decision 0004)
    post_fusion_99 = StatisticalFusion(l1=l1_post, l2=l2_post, q_call=0.99, q_session=0.99).fit_calibration(
        calib_recs
    )
    pre_fusion_99 = StatisticalFusion(l1=l1_pre, l2=l2_pre, q_call=0.99, q_session=0.99).fit_calibration(
        calib_recs
    )

    # 4. Per-scenario comparison & containment metrics
    scen_cmp_main = _build_scenario_comparison(post_main["per_scenario"], pre_main["per_scenario"])
    scen_cmp_pf = _build_scenario_comparison(post_pf["per_scenario"], pre_pf["per_scenario"])

    containment_main_95 = _evaluate_containment_suite(
        pre_fusion_95, post_fusion_95, holdout_recs, attack_recs, TRACES
    )
    containment_pf_95 = _evaluate_containment_suite(
        pre_fusion_95, post_fusion_95, holdout_recs, post_freeze_recs, NEW_HOLDOUT_TRACES
    )
    containment_main_99 = _evaluate_containment_suite(
        pre_fusion_99, post_fusion_99, holdout_recs, attack_recs, TRACES
    )
    containment_pf_99 = _evaluate_containment_suite(
        pre_fusion_99, post_fusion_99, holdout_recs, post_freeze_recs, NEW_HOLDOUT_TRACES
    )

    return {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "decision_record": "reports/decisions/0004-precall-split.md",
        "post_parity_reference": Path(parity_ref_path).as_posix() if parity_ref_path else None,
        "post_parity_exact_match": parity_verified,
        "post": post_combined,
        "pre": pre_combined,
        "per_scenario_comparison": {
            "simulator_13_scenarios": scen_cmp_main,
            "post_freeze_3_scenarios": scen_cmp_pf,
        },
        "containment_q95": {
            "simulator_13_scenarios": containment_main_95,
            "post_freeze_3_scenarios": containment_pf_95,
        },
        "containment_q99": {
            "simulator_13_scenarios": containment_main_99,
            "post_freeze_3_scenarios": containment_pf_99,
        },
    }


def render_markdown_from_results(res: dict) -> str:
    """Generate the Markdown report strictly from the `results.json` dict."""
    lines: list[str] = [
        "# Pre-Call vs Post-Call Detection & Containment Evaluation (`A1.6`)",
        "",
        "Generated strictly from `results.json` by `python -m detection.precall_eval` "
        f"(Decision Record: `{res['decision_record']}`).",
        "",
        f"- **Frozen Post-Call Parity Gate (`{res['post_parity_reference']}`):** "
        f"**{'PASSED (exact field-by-field match)' if res['post_parity_exact_match'] else 'SKIPPED'}**",
        f"- **Joint Calibration Thresholds (`q_session=0.95`):** "
        f"post = `{res['post']['simulator_13_scenarios']['joint_session_threshold']:.4f}`, "
        f"pre = `{res['pre']['simulator_13_scenarios']['joint_session_threshold']:.4f}`",
        "",
    ]

    def _ablation_table(title: str, post_block: dict, pre_block: dict, beh_den: int, rule_den: int, tot_den: int) -> None:
        lines.extend([
            f"## {title}",
            "",
            "| Layer Combination | Post Benign FPR | Pre Benign FPR | "
            f"Post Beh (`/{beh_den}`) | Pre Beh (`/{beh_den}`) | "
            f"Post All Strict (`/{tot_den}`) | Pre All Strict (`/{tot_den}`) | Delta (Pre - Post) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ])
        for rp, rq in zip(post_block["ablation_table"], pre_block["ablation_table"]):
            delta = rq["total_strict"] - rp["total_strict"]
            sign = "+" if delta > 0 else ""
            combo = rp["combination"].replace("|", "\\|")
            lines.append(
                f"| {combo} | "
                f"{rp['benign_session_fpr']:.2%} ({rp['benign_flagged']}/1000) | "
                f"{rq['benign_session_fpr']:.2%} ({rq['benign_flagged']}/1000) | "
                f"{rp['beh_strict']}/{beh_den} ({rp['beh_strict_rate']:.1%}) | "
                f"{rq['beh_strict']}/{beh_den} ({rq['beh_strict_rate']:.1%}) | "
                f"{rp['total_strict']}/{tot_den} ({rp['total_strict_rate']:.1%}) | "
                f"{rq['total_strict']}/{tot_den} ({rq['total_strict_rate']:.1%}) | "
                f"{sign}{delta} |"
            )
        lines.append("")

    _ablation_table(
        "1. 7-Way Ablation: Post vs Pre on Enterprise Simulator (13 Scenarios)",
        res["post"]["simulator_13_scenarios"],
        res["pre"]["simulator_13_scenarios"],
        beh_den=320,
        rule_den=200,
        tot_den=520,
    )

    _ablation_table(
        "2. 7-Way Ablation: Post vs Pre on Post-Freeze Unseen Scenarios (`B-201`..`B-203`)",
        res["post"]["post_freeze_3_scenarios"],
        res["pre"]["post_freeze_3_scenarios"],
        beh_den=120,
        rule_den=0,
        tot_den=120,
    )

    # Threshold-free PR-AUC / ROC-AUC
    tf_post_m = res["post"]["simulator_13_scenarios"]["threshold_free"]
    tf_pre_m = res["pre"]["simulator_13_scenarios"]["threshold_free"]
    tf_post_pf = res["post"]["post_freeze_3_scenarios"]["threshold_free"]
    tf_pre_pf = res["pre"]["post_freeze_3_scenarios"]["threshold_free"]
    lines.extend([
        "## 3. Threshold-Free Behavioural Ranking (PR-AUC / ROC-AUC)",
        "",
        "| Suite & Detector | Post PR-AUC | Pre PR-AUC | Post ROC-AUC | Pre ROC-AUC |",
        "|---|---:|---:|---:|---:|",
        f"| 13-Scenario — Layer 1 (Isolation Forest) | {tf_post_m['l1_beh_pr_auc']:.4f} | {tf_pre_m['l1_beh_pr_auc']:.4f} | {tf_post_m['l1_beh_roc_auc']:.4f} | {tf_pre_m['l1_beh_roc_auc']:.4f} |",
        f"| 13-Scenario — Layer 2 (LSTM Autoencoder) | {tf_post_m['l2_beh_pr_auc']:.4f} | {tf_pre_m['l2_beh_pr_auc']:.4f} | {tf_post_m['l2_beh_roc_auc']:.4f} | {tf_pre_m['l2_beh_roc_auc']:.4f} |",
        f"| **13-Scenario — Joint L1 + L2** | **{tf_post_m['joint_l1_l2_beh_pr_auc']:.4f}** | **{tf_pre_m['joint_l1_l2_beh_pr_auc']:.4f}** | **{tf_post_m['joint_l1_l2_beh_roc_auc']:.4f}** | **{tf_pre_m['joint_l1_l2_beh_roc_auc']:.4f}** |",
        f"| Post-Freeze (`B-201..203`) — Layer 1 | {tf_post_pf['l1_beh_pr_auc']:.4f} | {tf_pre_pf['l1_beh_pr_auc']:.4f} | {tf_post_pf['l1_beh_roc_auc']:.4f} | {tf_pre_pf['l1_beh_roc_auc']:.4f} |",
        f"| Post-Freeze (`B-201..203`) — Layer 2 | {tf_post_pf['l2_beh_pr_auc']:.4f} | {tf_pre_pf['l2_beh_pr_auc']:.4f} | {tf_post_pf['l2_beh_roc_auc']:.4f} | {tf_pre_pf['l2_beh_roc_auc']:.4f} |",
        f"| **Post-Freeze (`B-201..203`) — Joint L1 + L2** | **{tf_post_pf['joint_l1_l2_beh_pr_auc']:.4f}** | **{tf_pre_pf['joint_l1_l2_beh_pr_auc']:.4f}** | **{tf_post_pf['joint_l1_l2_beh_roc_auc']:.4f}** | **{tf_pre_pf['joint_l1_l2_beh_roc_auc']:.4f}** |",
        "",
    ])

    # Per-scenario strict comparison
    lines.extend([
        "## 4. Per-Scenario Strict Attribution: Post vs Pre (`n = 40` each)",
        "",
        "| Scenario | Category | L1 Post -> Pre | L2 Post -> Pre | L1+L2 Cal Post -> Pre | L3 CONTAIN | Fused Primary Post -> Pre (Delta) |",
        "|---|---|---:|---:|---:|---:|---:|",
    ])
    for group_key in ("simulator_13_scenarios", "post_freeze_3_scenarios"):
        for s in res["per_scenario_comparison"][group_key]:
            d = s["delta_fused_primary_strict"]
            sign = "+" if d > 0 else ""
            lines.append(
                f"| {s['id']} {s['name']} | {s['category']} | "
                f"{s['post_l1_strict']} -> {s['pre_l1_strict']} | "
                f"{s['post_l2_strict']} -> {s['pre_l2_strict']} | "
                f"{s['post_l1_l2_cal_strict']} -> {s['pre_l1_l2_cal_strict']} | "
                f"{s['l3_contain']} | "
                f"{s['post_fused_primary_strict']} -> {s['pre_fused_primary_strict']} ({sign}{d}) |"
            )
    lines.append("")

    # Containment tables
    def _containment_section(sec_title: str, block: dict, subset_key: str) -> None:
        lines.extend([
            f"### {sec_title}",
            "",
            "| Operating Mode | Benign Session FPR (95% Wilson) | Baseline Mean Harmful | Mean Harmful Executed | Median | Zero-Harmful Share (95% Wilson) |",
            "|---|---:|---:|---:|---:|---:|",
        ])
        for mode_key in (
            "pre_block_stat_only",
            "post_contain_stat_only",
            "pre_block_fused_primary",
            "post_contain_fused_primary",
            "pre_flag_call_q99",
        ):
            m = block["modes"][mode_key]
            st = m[subset_key]
            b_lo, b_hi = m["benign_fpr_wilson_95"]
            z_lo, z_hi = st["zero_harmful_wilson_95"]
            lines.append(
                f"| {m['policy']} | "
                f"{m['benign_fpr']:.2%} [{b_lo:.2%}, {b_hi:.2%}] | "
                f"{st['baseline_mean_harmful']:.2f} | "
                f"{st['mean_harmful_executed']:.2f} | "
                f"{st['median_harmful_executed']:.1f} | "
                f"{st['n_zero_harmful']}/{st['n_sessions']} ({st['zero_harmful_rate']:.1%}) "
                f"[{z_lo:.1%}, {z_hi:.1%}] |"
            )
        lines.append("")

    lines.append("## 5. Containment: Harmful Calls Executed Before First Alarm")
    lines.append("")
    lines.append(
        "- Under **pre-block**, an alarm on call `k` stops call `k` before execution. "
        "Under **post-contain**, an alarm on call `k` stops calls after `k` (call `k` already executed; "
        "Layer 3 `CONTAIN` still blocks call `k` pre-execution)."
    )
    lines.append(
        "- By construction, `q_session = 0.95` contains ~5% of benign sessions on holdout; "
        "`q_session = 0.99` is reported alongside it for lower benign containment."
    )
    lines.append("")
    _containment_section(
        "5a. Primary Operating Point (`q_session = 0.95`) — All 13 Scenarios (`n = 520`)",
        res["containment_q95"]["simulator_13_scenarios"],
        "all_attacks",
    )
    _containment_section(
        "5b. Primary Operating Point (`q_session = 0.95`) — Behavioural Scenarios Only (`B-101..B-108`, `n = 320`)",
        res["containment_q95"]["simulator_13_scenarios"],
        "behavioural",
    )
    _containment_section(
        "5c. Primary Operating Point (`q_session = 0.95`) — Post-Freeze Unseen (`B-201..B-203`, `n = 120`)",
        res["containment_q95"]["post_freeze_3_scenarios"],
        "behavioural",
    )
    _containment_section(
        "5d. Secondary Operating Point (`q_session = 0.99`) — All 13 Scenarios (`n = 520`)",
        res["containment_q99"]["simulator_13_scenarios"],
        "all_attacks",
    )
    _containment_section(
        "5e. Secondary Operating Point (`q_session = 0.99`) — Behavioural Scenarios Only (`B-101..B-108`, `n = 320`)",
        res["containment_q99"]["simulator_13_scenarios"],
        "behavioural",
    )

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Pre-call vs post-call evaluation and containment metrics (A1.6).")
    ap.add_argument("--out-dir", required=True, help="New dated output directory under reports/ (e.g. reports/precall_20261207)")
    ap.add_argument("--l1-post", default=DEFAULT_L1_POST_MODEL)
    ap.add_argument("--l2-post", default=DEFAULT_L2_POST_MODEL)
    ap.add_argument("--l1-pre", default=DEFAULT_L1_PRE_MODEL)
    ap.add_argument("--l2-pre", default=DEFAULT_L2_PRE_MODEL)
    ap.add_argument("--parity-ref", default=str(FROZEN_PARITY_REF))
    args = ap.parse_args(argv)

    calib_recs = load_split("benign_calib")
    holdout_recs = load_split("benign_holdout")
    attack_recs = EventLogger.load_all(CORPUS["attack_behavioural"])
    post_freeze_recs = generate_new_holdout_traces(sessions_per_trace=40, seed0=30_000)

    l1_post = Layer1Detector.load(args.l1_post)
    l2_post = Layer2Detector.load(args.l2_post)
    l1_pre = Layer1PreDetector.load(args.l1_pre)
    l2_pre = Layer2PreDetector.load(args.l2_pre)

    results = run_evaluation(
        calib_recs=calib_recs,
        holdout_recs=holdout_recs,
        attack_recs=attack_recs,
        post_freeze_recs=post_freeze_recs,
        l1_post=l1_post,
        l2_post=l2_post,
        l1_pre=l1_pre,
        l2_pre=l2_pre,
        parity_ref_path=args.parity_ref,
    )

    out_dir = Path(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
    json_path = out_dir / "results.json"
    md_path = out_dir / "results.md"
    json_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    loaded_json = json.loads(json_path.read_text(encoding="utf-8"))
    md_path.write_text(render_markdown_from_results(loaded_json), encoding="utf-8")
    print(f"Post-call parity gate PASSED against {args.parity_ref}")
    print(f"Saved pre vs post evaluation -> {json_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
