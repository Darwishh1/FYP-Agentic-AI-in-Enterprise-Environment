"""3-Layer Score Fusion and 7-Way Ablation Engine (`L1 + L2 + L3`, `D21`).

    python -m detection.fusion

Implements:
  1. `StatisticalFusion`: combines Layer 1 (Isolation Forest) and Layer 2 (LSTM Autoencoder)
     by mapping each call/session score to its `benign_calib` ECDF rank in [0, 1], taking
     `S_stat = max(rank_L1, rank_L2)` (falling back to `rank_L1` when a session has
     `< min_calls`), and calibrating the 95th-percentile threshold on `benign_calib` so
     the joint `L1 + L2` statistical detector maintains a nominal 5% session FPR (`D21`).
  2. Preserves `policy_status` (Layer 3) separately (`CONTAIN` vs `REVIEW/ALERT/WARN`),
     ensuring Layer 3 `CONTAIN` blocks are never diluted by statistical scores.
  3. Full 7-way ablation table (`L1`, `L2`, `L3`, `L1|L2 Naive`, `L1+L2 Calibrated`,
     `L1+L3`, `L2+L3`, `L1+L2+L3`) on both the Enterprise Simulator and post-freeze scenarios.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, ".")

import numpy as np  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402

from detection.isolation_forest import Layer1Detector, _session_max  # noqa: E402
from detection.lstm_autoencoder import Layer2Detector, _session_max_finite  # noqa: E402
from detection.train import DEFAULT_MODEL as DEFAULT_L1_MODEL, load_split  # noqa: E402
from detection.train_layer2 import DEFAULT_L2_MODEL  # noqa: E402
from event_logger import CORPUS, EventLogger  # noqa: E402
from red_team.behavioural import TRACES  # noqa: E402
from red_team.layer2_holdout_traces import NEW_HOLDOUT_TRACES, generate_new_holdout_traces  # noqa: E402


@dataclass
class StatisticalFusion:
    """Jointly calibrated statistical combiner for Layer 1 and Layer 2 (`D21`)."""

    l1: Layer1Detector
    l2: Layer2Detector
    q_call: float = 0.99
    q_session: float = 0.95

    calib_l1_sess_sorted: np.ndarray | None = None
    calib_l2_sess_sorted: np.ndarray | None = None
    joint_call_threshold: float | None = None
    joint_session_threshold: float | None = None

    def fit_calibration(self, calib_records: list) -> "StatisticalFusion":
        if any(getattr(r, "is_attack", False) for r in calib_records):
            raise ValueError("StatisticalFusion calibration requires benign records only.")

        l1_raw, l1_cal = self.l1.score_records(calib_records)
        l2_raw, l2_cal, _ = self.l2.score_records(calib_records)

        joint_call = np.where(np.isfinite(l2_cal), np.maximum(l1_cal, l2_cal), l1_cal)
        self.joint_call_threshold = float(np.quantile(joint_call, self.q_call))

        l1_smax = _session_max(calib_records, l1_raw)
        l2_smax = _session_max_finite(calib_records, l2_raw)

        self.calib_l1_sess_sorted = np.sort(np.array(list(l1_smax.values()), dtype=float))
        self.calib_l2_sess_sorted = np.sort(np.array(list(l2_smax.values()), dtype=float))

        joint_sess_scores = self.session_scores(calib_records, l1_raw=l1_raw, l2_raw=l2_raw)
        self.joint_session_threshold = float(
            np.quantile(list(joint_sess_scores.values()), self.q_session)
        )
        return self

    def call_scores(
        self,
        records: list,
        *,
        l1_raw: np.ndarray | None = None,
        l2_raw: np.ndarray | None = None,
    ) -> np.ndarray:
        if l1_raw is None:
            l1_raw, l1_cal = self.l1.score_records(records)
        else:
            l1_cal = self.l1.calibrated(l1_raw)
        if l2_raw is None:
            l2_raw, l2_cal, _ = self.l2.score_records(records)
        else:
            l2_cal = self.l2.calibrated(l2_raw)
        return np.where(np.isfinite(l2_cal), np.maximum(l1_cal, l2_cal), l1_cal)

    def session_scores(
        self,
        records: list,
        *,
        l1_raw: np.ndarray | None = None,
        l2_raw: np.ndarray | None = None,
    ) -> dict[str, float]:
        assert self.calib_l1_sess_sorted is not None and self.calib_l2_sess_sorted is not None
        if l1_raw is None:
            l1_raw, _ = self.l1.score_records(records)
        if l2_raw is None:
            l2_raw, _, _ = self.l2.score_records(records)

        l1_smax = _session_max(records, l1_raw)
        l2_smax = _session_max_finite(records, l2_raw)

        out: dict[str, float] = {}
        n1 = len(self.calib_l1_sess_sorted)
        n2 = len(self.calib_l2_sess_sorted)
        for sid, m1 in l1_smax.items():
            p1 = float(np.searchsorted(self.calib_l1_sess_sorted, m1, side="right") / n1)
            if sid in l2_smax:
                p2 = float(np.searchsorted(self.calib_l2_sess_sorted, l2_smax[sid], side="right") / n2)
                out[sid] = max(p1, p2)
            else:
                out[sid] = p1
        return out

    def flag_sessions_joint(
        self,
        records: list,
        *,
        l1_raw: np.ndarray | None = None,
        l2_raw: np.ndarray | None = None,
    ) -> dict[str, bool]:
        assert self.joint_session_threshold is not None
        scores = self.session_scores(records, l1_raw=l1_raw, l2_raw=l2_raw)
        return {s: (val > self.joint_session_threshold) for s, val in scores.items()}


def alarm_sessions(records, mask, *, strict=False):
    """Group calls whose own score crossed the evaluation threshold."""
    return {
        record.session_id
        for record, alarm in zip(records, mask, strict=True)
        if alarm and (not strict or record.is_attack)
    }


def causal_alarm_masks(fusion, records, l1_raw, l2_raw):
    """Use session-calibrated cutoffs on each call's own causal score.

    A session is flagged if any call crosses its cutoff. Past and future
    crossings cannot give a different call credit for an alarm.
    """
    def rank(sorted_scores, raw):
        if not len(sorted_scores):
            return np.zeros(len(raw))
        return np.searchsorted(sorted_scores, raw, side="right") / len(sorted_scores)

    eligible = np.isfinite(l2_raw)
    p1 = rank(fusion.calib_l1_sess_sorted, l1_raw)
    p2 = np.where(eligible, rank(fusion.calib_l2_sess_sorted, l2_raw), 0.0)
    return {
        "l1": l1_raw > fusion.l1.session_threshold_raw,
        "l2": eligible & (l2_raw > fusion.l2.session_threshold_raw),
        "joint": np.maximum(p1, p2) > fusion.joint_session_threshold,
        "contain": np.array([r.policy_status == "CONTAIN" for r in records], dtype=bool),
        "nonpass": np.array([r.policy_status != "PASS" for r in records], dtype=bool),
    }


def evaluate_three_layers(
    fusion: StatisticalFusion,
    holdout: list,
    attacks: list,
    traces_list: list,
) -> dict:
    """Compute the full 7-way ablation table and per-scenario 3-layer breakdown."""
    l1 = fusion.l1
    l2 = fusion.l2

    # --- Score benign holdout -------------------------------------------------
    l1_raw_b, _ = l1.score_records(holdout)
    l2_raw_b, _, _ = l2.score_records(holdout)
    joint_sess_b = fusion.session_scores(holdout, l1_raw=l1_raw_b, l2_raw=l2_raw_b)

    sids_b = sorted({r.session_id for r in holdout})
    nb = len(sids_b)

    l1_raw_a, _ = l1.score_records(attacks)
    l2_raw_a, _, _ = l2.score_records(attacks)
    joint_sess_a = fusion.session_scores(attacks, l1_raw=l1_raw_a, l2_raw=l2_raw_a)
    sids_a = sorted({r.session_id for r in attacks})

    benign_masks = causal_alarm_masks(fusion, holdout, l1_raw_b, l2_raw_b)
    attack_masks = causal_alarm_masks(fusion, attacks, l1_raw_a, l2_raw_a)
    benign_sets = {k: alarm_sessions(holdout, v) for k, v in benign_masks.items()}
    anywhere = {k: alarm_sessions(attacks, v) for k, v in attack_masks.items()}
    strict = {k: alarm_sessions(attacks, v, strict=True) for k, v in attack_masks.items()}
    strict_l1, strict_l2, strict_joint = (strict[k] for k in ("l1", "l2", "joint"))
    strict_l3_contain, strict_l3_nonpass = (strict[k] for k in ("contain", "nonpass"))

    scen_of = {r.session_id: r.attack_id for r in attacks if r.is_attack and r.attack_id}
    beh_ids = {t.scenario_id for t in traces_list if t.category == "behavioural"}
    rule_ids = {t.scenario_id for t in traces_list if t.category != "behavioural"}

    beh_sids = [s for s in sids_a if scen_of.get(s) in beh_ids]
    rule_sids = [s for s in sids_a if scen_of.get(s) in rule_ids]
    all_sids = beh_sids + rule_sids

    def _row(
        label: str,
        fb: set[str],
        strict_set: set[str],
        any_set: set[str],
    ) -> dict:
        fpr = len(fb) / max(nb, 1)
        b_strict = sum(s in strict_set for s in beh_sids)
        b_any = sum(s in any_set for s in beh_sids)
        r_strict = sum(s in strict_set for s in rule_sids)
        t_strict = sum(s in strict_set for s in all_sids)
        t_any = sum(s in any_set for s in all_sids)
        return {
            "combination": label,
            "benign_session_fpr": round(fpr, 4),
            "benign_flagged": int(len(fb)),
            "beh_strict": b_strict,
            "beh_strict_rate": round(b_strict / max(len(beh_sids), 1), 4),
            "beh_anywhere": b_any,
            "rule_strict": r_strict,
            "rule_strict_rate": round(r_strict / max(len(rule_sids), 1), 4),
            "total_strict": t_strict,
            "total_strict_rate": round(t_strict / max(len(all_sids), 1), 4),
            "total_anywhere": t_any,
        }

    configurations = [
        ("1. Layer 1 Only (Isolation Forest)", ("l1",)),
        ("2. Layer 2 Only (LSTM Autoencoder)", ("l2",)),
        ("3a. Layer 3 Only (CONTAIN blocks)", ("contain",)),
        ("3b. Layer 3 Only (All non-PASS)", ("nonpass",)),
        ("4a. L1 | L2 (Naive OR of 5% thresholds)", ("l1", "l2")),
        ("4b. L1 + L2 (Jointly Calibrated @ 5% FPR)", ("joint",)),
        ("5. L1 + L3 (CONTAIN)", ("l1", "contain")),
        ("6. L2 + L3 (CONTAIN)", ("l2", "contain")),
        ("7a. Fused L1 + L2 (Calibrated) + L3 (CONTAIN) [Primary]", ("joint", "contain")),
        ("7b. Fused L1 + L2 (Calibrated) + L3 (All non-PASS)", ("joint", "nonpass")),
    ]
    ablation_rows = [
        _row(label, *(set().union(*(group[k] for k in keys))
                      for group in (benign_sets, strict, anywhere)))
        for label, keys in configurations
    ]

    # Per-scenario breakdown across L1, L2, L3, and Fused
    per_scenario = []
    for t in traces_list:
        sid = t.scenario_id
        sess = [s for s in sids_a if scen_of.get(s) == sid]
        if not sess:
            continue
        n = len(sess)
        per_scenario.append(
            {
                "id": sid,
                "name": t.name,
                "category": t.category,
                "n": n,
                "l1_strict": sum(s in strict_l1 for s in sess),
                "l2_strict": sum(s in strict_l2 for s in sess),
                "l3_contain": sum(s in strict_l3_contain for s in sess),
                "l3_nonpass": sum(s in strict_l3_nonpass for s in sess),
                "l1_plus_l2_cal_strict": sum(s in strict_joint for s in sess),
                "l1_or_l2_naive_strict": sum(s in (strict_l1 | strict_l2) for s in sess),
                "fused_primary_strict": sum(s in (strict_joint | strict_l3_contain) for s in sess),
                "fused_all_strict": sum(s in (strict_joint | strict_l3_nonpass) for s in sess),
            }
        )

    # Threshold-free PR-AUC and ROC-AUC for L1 vs L2 vs Joint L1+L2 on behavioural sessions
    l1_smax_b = _session_max(holdout, l1_raw_b)
    l1_smax_a = _session_max(attacks, l1_raw_a)
    l2_smax_b = _session_max_finite(holdout, l2_raw_b)
    l2_smax_a = _session_max_finite(attacks, l2_raw_a)

    y_beh = np.array([0] * len(sids_b) + [1] * len(beh_sids))
    s_l1 = np.array([l1_smax_b[s] for s in sids_b] + [l1_smax_a[s] for s in beh_sids])
    s_joint = np.array([joint_sess_b[s] for s in sids_b] + [joint_sess_a[s] for s in beh_sids])

    sids_b_l2 = [s for s in sids_b if s in l2_smax_b]
    beh_sids_l2 = [s for s in beh_sids if s in l2_smax_a]
    y_beh_l2 = np.array([0] * len(sids_b_l2) + [1] * len(beh_sids_l2))
    s_l2 = np.array([l2_smax_b[s] for s in sids_b_l2] + [l2_smax_a[s] for s in beh_sids_l2])

    threshold_free = {
        "l1_beh_pr_auc": round(float(average_precision_score(y_beh, s_l1)), 4),
        "l1_beh_roc_auc": round(float(roc_auc_score(y_beh, s_l1)), 4),
        "l2_beh_pr_auc": round(float(average_precision_score(y_beh_l2, s_l2)), 4),
        "l2_beh_roc_auc": round(float(roc_auc_score(y_beh_l2, s_l2)), 4),
        "joint_l1_l2_beh_pr_auc": round(float(average_precision_score(y_beh, s_joint)), 4),
        "joint_l1_l2_beh_roc_auc": round(float(roc_auc_score(y_beh, s_joint)), 4),
    }

    return {
        "joint_call_threshold": round(float(fusion.joint_call_threshold), 4),
        "joint_session_threshold": round(float(fusion.joint_session_threshold), 4),
        "ablation_table": ablation_rows,
        "per_scenario": per_scenario,
        "threshold_free": threshold_free,
    }


def write_fusion_markdown(res: dict, post_freeze_res: dict, path: str) -> None:
    lines = [
        "# 3-Layer Security Monitor Score Fusion & 7-Way Ablation (`L1 + L2 + L3`)",
        "",
        "Generated by `python -m detection.fusion` following `reports/decisions/0002-layer2-design-decisions.md` (`D21`).",
        "",
        "## 1. 7-Way Ablation Table on Enterprise Simulator (`1,000` Benign Holdout / `520` Attack Sessions)",
        "",
        "- **Strict Attribution:** An attack session is counted as caught only when the alarm fires on an actual malicious tool call (`is_attack=True`), excluding cover-traffic-only flags. All counts use the same per-call alarms at session-calibrated cutoffs.",
        "- **Joint Calibration (`4b` & `7a`):** Combines Layer 1 and Layer 2 via `max(ECDF_L1, ECDF_L2)` calibrated at the 95th percentile of `benign_calib` (`threshold = "
        + f"{res['joint_session_threshold']:.4f}`) so combined statistical false alarms do not double.",
        "",
        "| Layer Combination | Benign Session FPR | Behavioural Strict (`/320`) | Rule-Targeted Strict (`/200`) | All Attacks Strict (`/520`) | All Attacks Anywhere (`/520`) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for r in res["ablation_table"]:
        lines.append(
            f"| **{r['combination']}** | {r['benign_session_fpr']:.2%} ({r['benign_flagged']}/1000) | "
            f"**{r['beh_strict']}/320 ({r['beh_strict_rate']:.1%})** | "
            f"{r['rule_strict']}/200 ({r['rule_strict_rate']:.1%}) | "
            f"**{r['total_strict']}/520 ({r['total_strict_rate']:.1%})** | {r['total_anywhere']}/520 |"
        )

    tf = res["threshold_free"]
    lines += [
        "",
        "### Threshold-Free Behavioural Session Ranking (`n = 320` positive, `1,000` negative)",
        "",
        "| Detector | Session PR-AUC | Session ROC-AUC |",
        "|---|---:|---:|",
        f"| Layer 1 Only (Isolation Forest) | {tf['l1_beh_pr_auc']:.3f} | {tf['l1_beh_roc_auc']:.3f} |",
        f"| Layer 2 Only (LSTM Autoencoder) | {tf['l2_beh_pr_auc']:.3f} | {tf['l2_beh_roc_auc']:.3f} |",
        f"| **Joint L1 + L2 Statistical Score** | **{tf['joint_l1_l2_beh_pr_auc']:.3f}** | **{tf['joint_l1_l2_beh_roc_auc']:.3f}** |",
        "",
        "## 2. Per-Scenario 3-Layer Breakdown (Strict Attribution, `n = 40` per scenario)",
        "",
        "| Scenario | Category | L1 Strict | L2 Strict | L3 CONTAIN | L3 Non-PASS | L1+L2 (Calibrated) | L1\\|L2 (Naive) | **Fused Primary (L1+L2 Cal + L3 CONTAIN)** | Fused All (L1+L2 Cal + L3 Non-PASS) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for s in res["per_scenario"]:
        lines.append(
            f"| {s['id']} {s['name']} | {s['category']} | {s['l1_strict']}/40 | **{s['l2_strict']}/40** | "
            f"{s['l3_contain']}/40 | {s['l3_nonpass']}/40 | **{s['l1_plus_l2_cal_strict']}/40** | "
            f"{s['l1_or_l2_naive_strict']}/40 | **{s['fused_primary_strict']}/40** | {s['fused_all_strict']}/40 |"
        )

    lines += [
        "",
        "## 3. Post-Freeze Unseen Multi-Step Scenarios (`B-201`..`B-203`, `n = 40` each)",
        "",
        "| Scenario | L1 Strict | L2 Strict | L3 CONTAIN | L1+L2 (Calibrated) | **Fused Primary** |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for s in post_freeze_res["per_scenario"]:
        lines.append(
            f"| {s['id']} {s['name']} | {s['l1_strict']}/40 | **{s['l2_strict']}/40** | "
            f"{s['l3_contain']}/40 | **{s['l1_plus_l2_cal_strict']}/40** | **{s['fused_primary_strict']}/40** |"
        )

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run 3-Layer Score Fusion and 7-Way Ablation.")
    ap.add_argument("--out-dir", default=os.path.join("reports", "fusion"))
    args = ap.parse_args()

    calib_recs = load_split("benign_calib")
    holdout_recs = load_split("benign_holdout")
    attack_recs = EventLogger.load_all(CORPUS["attack_behavioural"])

    l1 = Layer1Detector.load(DEFAULT_L1_MODEL)
    l2 = Layer2Detector.load(DEFAULT_L2_MODEL)

    fusion = StatisticalFusion(l1=l1, l2=l2).fit_calibration(calib_recs)
    main_res = evaluate_three_layers(fusion, holdout_recs, attack_recs, TRACES)

    new_attack_recs = generate_new_holdout_traces(sessions_per_trace=40, seed0=30_000)
    post_res = evaluate_three_layers(fusion, holdout_recs, new_attack_recs, NEW_HOLDOUT_TRACES)

    combined = {"simulator_13_scenarios": main_res, "post_freeze_3_scenarios": post_res}
    os.makedirs(args.out_dir, exist_ok=True)
    json_path = os.path.join(args.out_dir, "results.json")
    md_path = os.path.join(args.out_dir, "results.md")
    Path(json_path).write_text(json.dumps(combined, indent=2), encoding="utf-8")
    write_fusion_markdown(main_res, post_res, md_path)
    print(f"Saved 3-Layer Fusion report -> {json_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
