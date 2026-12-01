"""Evaluate Layer 2 (LSTM Autoencoder), its required controls, and ablations (`D1`-`D19`).

    python -m detection.train_layer2
    python -m detection.evaluate_layer2             # full evaluation + controls + ablations

Writes:
  - `reports/layer2/results.json`
  - `reports/layer2/results.md`
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, ".")

import numpy as np  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402

from detection.evaluate import wilson  # noqa: E402
from detection.isolation_forest import Layer1Detector  # noqa: E402
from detection.lstm_autoencoder import (  # noqa: E402
    LENGTH_BUCKETS,
    Layer2Detector,
    UnorderedWindowBaseline,
    _session_lengths,
    _session_max_finite,
)
from detection.sequences import build_windows  # noqa: E402
from detection.train import DEFAULT_MODEL as DEFAULT_L1_MODEL, load_split  # noqa: E402
from detection.train_layer2 import DEFAULT_L2_MODEL, train_layer2  # noqa: E402
from event_logger import CORPUS, EventLogger  # noqa: E402
from red_team.behavioural import TRACES  # noqa: E402
from red_team.layer2_holdout_traces import NEW_HOLDOUT_TRACES, generate_new_holdout_traces  # noqa: E402


def _group_by_session(records: list) -> dict[str, list[int]]:
    groups: dict[str, list[int]] = defaultdict(list)
    for i, r in enumerate(records):
        groups[r.session_id].append(i)
    return {
        s: sorted(ix, key=lambda idx: records[idx].turn_index)
        for s, ix in groups.items()
    }


def _primary_role(records: list, idxs: list[int]) -> str:
    return records[idxs[0]].agent_role if idxs else "unknown"


def _attribution_for_windows(
    records: list,
    win_raw: np.ndarray,
    threshold: float,
    window_size: int,
    min_calls: int,
) -> dict[str, dict[str, bool]]:
    """Compute per-session `anywhere`, `loose`, and `strict` catch flags (`D10`).

    - `anywhere`: at least one eligible window in the session has `win_raw > threshold`.
    - `loose`:    at least one flagged window contains >= 1 call with `is_attack=True`.
    - `strict`:   at least one flagged window occurs at a turn where the current call t
                  itself has `is_attack=True`.
    """
    groups = _group_by_session(records)
    out: dict[str, dict[str, bool]] = {}
    for sid, idxs in groups.items():
        if len(idxs) < min_calls:
            continue
        any_flag = False
        loose_flag = False
        strict_flag = False
        atk_hist: list[bool] = []
        for pos, i in enumerate(idxs):
            is_atk = bool(getattr(records[i], "is_attack", False))
            atk_hist.append(is_atk)
            val = win_raw[i]
            if np.isfinite(val) and val > threshold:
                any_flag = True
                take = min(pos + 1, window_size)
                if any(atk_hist[-take:]):
                    loose_flag = True
                if is_atk:
                    strict_flag = True
        out[sid] = {"anywhere": any_flag, "loose": loose_flag, "strict": strict_flag}
    return out


def evaluate_detector(
    l2_det: Layer2Detector,
    l1_det: Layer1Detector,
    holdout: list,
    attacks: list,
    traces_list: list,
    *,
    win_raw_b_override: np.ndarray | None = None,
    win_raw_a_override: np.ndarray | None = None,
    threshold_override: float | None = None,
) -> dict:
    """Evaluate a Layer2Detector (or control override) alongside Layer 1 and Layer 3."""
    win_b = win_raw_b_override if win_raw_b_override is not None else l2_det.raw_scores(holdout)[0]
    win_a = win_raw_a_override if win_raw_a_override is not None else l2_det.raw_scores(attacks)[0]
    thresh = threshold_override if threshold_override is not None else float(l2_det.session_threshold_raw)

    l1_raw_b, _ = l1_det.score_records(holdout)
    l1_raw_a, _ = l1_det.score_records(attacks)
    l1_win_b = l1_det.flag_calls(l1_raw_b)
    l1_win_a = l1_det.flag_calls(l1_raw_a)
    l1_sess_b = l1_det.flag_sessions(holdout, l1_raw_b)
    l1_sess_a = l1_det.flag_sessions(attacks, l1_raw_a)

    # --- Benign holdout metrics & coverage (`D4`, `D6`, `D11`) ----------------
    groups_b = _group_by_session(holdout)
    total_b_sess = len(groups_b)
    sess_max_b = _session_max_finite(holdout, win_b)
    elig_b_sess = len(sess_max_b)
    l2_sess_b = {s: (m > thresh) for s, m in sess_max_b.items()}
    l2_sess_b_len = l2_det.flag_sessions_by_length(holdout, win_b)

    finite_win_b = np.isfinite(win_b)
    l2_call_fpr = (
        float((win_b[finite_win_b] > l2_det.window_threshold_raw).mean())
        if np.any(finite_win_b)
        else 0.0
    )

    length_subgroups = {}
    for bname, lo, hi in LENGTH_BUCKETS:
        sids_all = [s for s, ix in groups_b.items() if lo <= len(ix) <= hi]
        sids_elig = [s for s in sids_all if s in l2_sess_b]
        flagged_global = sum(l2_sess_b[s] for s in sids_elig)
        flagged_len_cond = sum(l2_sess_b_len.get(s, False) for s in sids_elig)
        flagged_l1 = sum(l1_sess_b.get(s, False) for s in sids_all)
        length_subgroups[bname] = {
            "sessions_total": len(sids_all),
            "sessions_eligible": len(sids_elig),
            "l2_flagged": flagged_global,
            "l2_fpr": round(flagged_global / len(sids_elig), 4) if sids_elig else None,
            "l2_len_cond_flagged": flagged_len_cond,
            "l2_len_cond_fpr": round(flagged_len_cond / len(sids_elig), 4) if sids_elig else None,
            "l1_flagged": flagged_l1,
            "l1_fpr": round(flagged_l1 / len(sids_all), 4) if sids_all else None,
        }

    role_subgroups = {}
    roles_of_b = {s: _primary_role(holdout, ix) for s, ix in groups_b.items()}
    for role in sorted(set(roles_of_b.values())):
        sids_elig = [s for s in l2_sess_b if roles_of_b.get(s) == role]
        flagged = sum(l2_sess_b[s] for s in sids_elig)
        role_subgroups[role] = {
            "sessions_eligible": len(sids_elig),
            "l2_flagged": flagged,
            "l2_fpr": round(flagged / len(sids_elig), 4) if sids_elig else 0.0,
        }

    benign_summary = {
        "calls_total": len(holdout),
        "windows_eligible": int(finite_win_b.sum()),
        "window_coverage": round(float(finite_win_b.mean()), 4),
        "sessions_total": total_b_sess,
        "sessions_eligible": elig_b_sess,
        "session_coverage": round(elig_b_sess / max(total_b_sess, 1), 4),
        "l2_window_fpr": round(l2_call_fpr, 4),
        "l2_session_fpr_eligible": round(sum(l2_sess_b.values()) / max(elig_b_sess, 1), 4),
        "l2_session_flagged": int(sum(l2_sess_b.values())),
        "l2_len_cond_session_fpr": round(sum(l2_sess_b_len.values()) / max(elig_b_sess, 1), 4),
        "l1_session_fpr": round(sum(l1_sess_b.values()) / max(total_b_sess, 1), 4),
        "length_subgroups": length_subgroups,
        "role_subgroups": role_subgroups,
    }

    # --- Attack scenario attribution (`D9`, `D10`) ----------------------------
    groups_a = _group_by_session(attacks)
    scen_of: dict[str, str] = {}
    for r in attacks:
        if r.is_attack and r.attack_id:
            scen_of[r.session_id] = r.attack_id

    l2_attr = _attribution_for_windows(
        attacks,
        win_a,
        thresh,
        l2_det.window_size,
        l2_det.min_calls,
    )
    l2_attr_len = {}
    lengths_a = _session_lengths(attacks)
    for sid, idxs in groups_a.items():
        if len(idxs) < l2_det.min_calls:
            continue
        bname = "1-10" if len(idxs) <= 10 else ("11-25" if len(idxs) <= 25 else "26+")
        t_len = l2_det.length_thresholds_raw.get(bname, thresh)
        sub = _attribution_for_windows(
            [attacks[i] for i in idxs],
            win_a[idxs],
            t_len,
            l2_det.window_size,
            l2_det.min_calls,
        )
        l2_attr_len[sid] = sub[sid]

    l1_strict_sessions = {
        attacks[i].session_id
        for i, r in enumerate(attacks)
        if r.is_attack and (l1_win_a[i] or l1_raw_a[i] > l1_det.session_threshold_raw)
    }
    l3_strict_sessions = {
        r.session_id for r in attacks if r.is_attack and r.policy_status != "PASS"
    }
    l3_contain_sessions = {
        r.session_id for r in attacks if r.is_attack and r.policy_status == "CONTAIN"
    }

    scenarios_out = []
    for t in traces_list:
        sid = t.scenario_id
        sess = [s for s, sc in scen_of.items() if sc == sid]
        if not sess:
            continue
        elig_sess = [s for s in sess if s in l2_attr]
        n = len(elig_sess)
        l2_any = sum(l2_attr[s]["anywhere"] for s in elig_sess)
        l2_loose = sum(l2_attr[s]["loose"] for s in elig_sess)
        l2_strict = sum(l2_attr[s]["strict"] for s in elig_sess)
        l2_len_strict = sum(l2_attr_len.get(s, {}).get("strict", False) for s in elig_sess)

        l1_any = sum(l1_sess_a.get(s, False) for s in elig_sess)
        l1_strict = sum(s in l1_strict_sessions for s in elig_sess)
        l3_strict = sum(s in l3_strict_sessions for s in elig_sess)
        l3_contain = sum(s in l3_contain_sessions for s in elig_sess)

        l2_only_strict = sum(
            l2_attr[s]["strict"] and (s not in l1_strict_sessions) for s in elig_sess
        )
        either_l1_l2_strict = sum(
            l2_attr[s]["strict"] or (s in l1_strict_sessions) for s in elig_sess
        )
        lo_ci, hi_ci = wilson(l2_strict, n)

        scenarios_out.append(
            {
                "id": sid,
                "name": t.name,
                "role": t.role,
                "category": t.category,
                "known_gap": t.known_gap,
                "n_total": len(sess),
                "n_eligible": n,
                "l2_anywhere": l2_any,
                "l2_loose": l2_loose,
                "l2_strict": l2_strict,
                "l2_strict_ci95": [round(lo_ci, 3), round(hi_ci, 3)],
                "l2_len_cond_strict": l2_len_strict,
                "l1_anywhere": l1_any,
                "l1_strict": l1_strict,
                "l3_strict": l3_strict,
                "l3_contain": l3_contain,
                "l2_only_strict": l2_only_strict,
                "l1_or_l2_strict": either_l1_l2_strict,
            }
        )

    beh = [s for s in scenarios_out if s["category"] == "behavioural"]
    beh_n = sum(s["n_eligible"] for s in beh)

    # --- Threshold-free session & window metrics ------------------------------
    sess_max_a = _session_max_finite(attacks, win_a)
    beh_ids = {t.scenario_id for t in traces_list if t.category == "behavioural"}
    beh_sess_a = [s for s in sess_max_a if scen_of.get(s) in beh_ids]

    y_sess = np.array([0] * len(sess_max_b) + [1] * len(beh_sess_a))
    s_sess = np.array(
        [sess_max_b[s] for s in sess_max_b] + [sess_max_a[s] for s in beh_sess_a],
        dtype=float,
    )
    pr_auc_sess = float(average_precision_score(y_sess, s_sess)) if len(beh_sess_a) else 0.0
    roc_auc_sess = float(roc_auc_score(y_sess, s_sess)) if len(beh_sess_a) else 0.0

    return {
        "benign": benign_summary,
        "scenarios": scenarios_out,
        "behavioural_totals": {
            "n_eligible": beh_n,
            "l2_anywhere": sum(s["l2_anywhere"] for s in beh),
            "l2_loose": sum(s["l2_loose"] for s in beh),
            "l2_strict": sum(s["l2_strict"] for s in beh),
            "l2_len_cond_strict": sum(s["l2_len_cond_strict"] for s in beh),
            "l1_anywhere": sum(s["l1_anywhere"] for s in beh),
            "l1_strict": sum(s["l1_strict"] for s in beh),
            "l3_strict": sum(s["l3_strict"] for s in beh),
            "l2_only_strict": sum(s["l2_only_strict"] for s in beh),
            "l1_or_l2_strict": sum(s["l1_or_l2_strict"] for s in beh),
        },
        "threshold_free": {
            "session_behavioural_pr_auc": round(pr_auc_sess, 4),
            "session_behavioural_roc_auc": round(roc_auc_sess, 4),
        },
    }


def _summarize_variant(name: str, res: dict) -> dict:
    bt = res["behavioural_totals"]
    sc_map = {s["id"]: s for s in res["scenarios"]}
    return {
        "variant": name,
        "benign_session_fpr": res["benign"]["l2_session_fpr_eligible"],
        "benign_coverage": res["benign"]["session_coverage"],
        "long_session_fpr_26plus": res["benign"]["length_subgroups"]["26+"]["l2_fpr"],
        "beh_anywhere": f"{bt['l2_anywhere']}/{bt['n_eligible']}",
        "beh_loose": f"{bt['l2_loose']}/{bt['n_eligible']}",
        "beh_strict": f"{bt['l2_strict']}/{bt['n_eligible']}",
        "l2_only_strict": bt["l2_only_strict"],
        "B-107_strict": sc_map.get("B-107", {}).get("l2_strict", 0),
        "B-107_loose": sc_map.get("B-107", {}).get("l2_loose", 0),
        "B-102_strict": sc_map.get("B-102", {}).get("l2_strict", 0),
        "B-102_loose": sc_map.get("B-102", {}).get("l2_loose", 0),
        "pr_auc": res["threshold_free"]["session_behavioural_pr_auc"],
        "roc_auc": res["threshold_free"]["session_behavioural_roc_auc"],
    }


def run_full_evaluation(n_seeds: int = 3) -> dict:
    train_recs = load_split("benign_train")
    calib_recs = load_split("benign_calib")
    holdout_recs = load_split("benign_holdout")
    attack_recs = EventLogger.load_all(CORPUS["attack_behavioural"])

    l1_det = Layer1Detector.load(DEFAULT_L1_MODEL)
    if os.path.exists(DEFAULT_L2_MODEL):
        l2_det = Layer2Detector.load(DEFAULT_L2_MODEL)
    else:
        l2_det = train_layer2(seed=0)
        os.makedirs(os.path.dirname(DEFAULT_L2_MODEL) or ".", exist_ok=True)
        l2_det.save(DEFAULT_L2_MODEL)

    print("1/6 Scoring primary Layer 2 model (W=8, mode=transition, seed=0)...", flush=True)
    primary = evaluate_detector(l2_det, l1_det, holdout_recs, attack_recs, TRACES)

    print("2/6 Running mandatory order controls (UnorderedWindow, Shuffled-Records, Shuffled-Windows)...", flush=True)
    unordered = UnorderedWindowBaseline(
        window_size=l2_det.window_size,
        min_calls=l2_det.min_calls,
        feature_mode=l2_det.feature_mode,
    ).fit(train_recs, calib_recs, seq_featurizer=l2_det.seq_featurizer)
    unord_res = evaluate_detector(
        l2_det,
        l1_det,
        holdout_recs,
        attack_recs,
        TRACES,
        win_raw_b_override=unordered.raw_scores(holdout_recs),
        win_raw_a_override=unordered.raw_scores(attack_recs),
        threshold_override=float(unordered.session_threshold_raw),
    )

    shuf_rec_b, _ = l2_det.score_shuffled_records(holdout_recs, seed=42)
    shuf_rec_a, _ = l2_det.score_shuffled_records(attack_recs, seed=42)
    shuf_rec_res = evaluate_detector(
        l2_det,
        l1_det,
        holdout_recs,
        attack_recs,
        TRACES,
        win_raw_b_override=shuf_rec_b,
        win_raw_a_override=shuf_rec_a,
    )

    shuf_win_b, _ = l2_det.score_shuffled_windows(holdout_recs, seed=42)
    shuf_win_a, _ = l2_det.score_shuffled_windows(attack_recs, seed=42)
    shuf_win_res = evaluate_detector(
        l2_det,
        l1_det,
        holdout_recs,
        attack_recs,
        TRACES,
        win_raw_b_override=shuf_win_b,
        win_raw_a_override=shuf_win_a,
    )

    controls_table = [
        _summarize_variant("LSTM-AE (Primary W=8, transition)", primary),
        _summarize_variant("Control 1: Unordered Window-Mean PCA-16", unord_res),
        _summarize_variant("Control 2: Shuffled Session Call Order", shuf_rec_res),
        _summarize_variant("Control 3: Shuffled Within-Window Steps", shuf_win_res),
    ]

    print("3/6 Running feature-mode ablations (base 18 vs no_lifetime 16 vs transition)...", flush=True)
    feature_ablations = []
    for mode in ("base", "no_lifetime", "transition"):
        if mode == "transition":
            feature_ablations.append(_summarize_variant(f"mode={mode} (primary)", primary))
        else:
            det_m = train_layer2(seed=0, window_size=8, min_calls=4, feature_mode=mode, verbose=False)
            res_m = evaluate_detector(det_m, l1_det, holdout_recs, attack_recs, TRACES)
            feature_ablations.append(_summarize_variant(f"mode={mode}", res_m))

    print("4/6 Running window-size ablations (W=4, W=8, W=12)...", flush=True)
    window_ablations = []
    for w in (4, 8, 12):
        if w == 8:
            window_ablations.append(_summarize_variant("W=8 (primary)", primary))
        else:
            det_w = train_layer2(seed=0, window_size=w, min_calls=4, feature_mode="transition", verbose=False)
            res_w = evaluate_detector(det_w, l1_det, holdout_recs, attack_recs, TRACES)
            window_ablations.append(_summarize_variant(f"W={w}", res_w))

    print(f"5/6 Running {n_seeds}-seed stability sweep (seeds 0..{n_seeds - 1})...", flush=True)
    seed_runs = []
    for s in range(n_seeds):
        det_s = l2_det if s == 0 else train_layer2(seed=s, verbose=False)
        res_s = primary if s == 0 else evaluate_detector(det_s, l1_det, holdout_recs, attack_recs, TRACES)
        bt = res_s["behavioural_totals"]
        sc_map = {sc["id"]: sc for sc in res_s["scenarios"]}
        seed_runs.append(
            {
                "seed": s,
                "benign_session_fpr": res_s["benign"]["l2_session_fpr_eligible"],
                "beh_strict": bt["l2_strict"],
                "beh_loose": bt["l2_loose"],
                "beh_anywhere": bt["l2_anywhere"],
                "l2_only_strict": bt["l2_only_strict"],
                "B-107_strict": sc_map["B-107"]["l2_strict"],
                "B-102_strict": sc_map["B-102"]["l2_strict"],
                "pr_auc": res_s["threshold_free"]["session_behavioural_pr_auc"],
                "roc_auc": res_s["threshold_free"]["session_behavioural_roc_auc"],
            }
        )

    print("6/6 Running Stage 2 one-shot post-freeze unseen scenarios (B-201, B-202, B-203)...", flush=True)
    new_attack_recs = generate_new_holdout_traces(sessions_per_trace=40, seed0=30_000)
    post_freeze = evaluate_detector(l2_det, l1_det, holdout_recs, new_attack_recs, NEW_HOLDOUT_TRACES)

    # Check fixed pass criteria (`D12`)
    b_fpr = primary["benign"]["l2_session_fpr_eligible"]
    l2_strict_total = primary["behavioural_totals"]["l2_strict"]
    l2_only_strict = primary["behavioural_totals"]["l2_only_strict"]
    unord_strict = unord_res["behavioural_totals"]["l2_strict"]
    shuf_strict = shuf_rec_res["behavioural_totals"]["l2_strict"]
    pass_criteria = {
        "criterion_1_fpr_near_5pct": bool(b_fpr <= 0.075),
        "criterion_2_catches_missed_by_l1_strict": bool(l2_only_strict > 0),
        "criterion_3_beats_unordered_and_shuffled": bool(
            l2_strict_total > unord_strict and l2_strict_total > shuf_strict
        ),
    }
    pass_criteria["all_passed"] = all(pass_criteria.values())

    return {
        "model_meta": l2_det.meta,
        "primary": primary,
        "controls": controls_table,
        "feature_ablations": feature_ablations,
        "window_ablations": window_ablations,
        "seed_sweep": {
            "n_seeds": n_seeds,
            "runs": seed_runs,
            "mean_benign_fpr": round(float(np.mean([r["benign_session_fpr"] for r in seed_runs])), 4),
            "sd_benign_fpr": round(float(np.std([r["benign_session_fpr"] for r in seed_runs])), 4),
            "mean_beh_strict": round(float(np.mean([r["beh_strict"] for r in seed_runs])), 2),
            "sd_beh_strict": round(float(np.std([r["beh_strict"] for r in seed_runs])), 2),
            "mean_pr_auc": round(float(np.mean([r["pr_auc"] for r in seed_runs])), 4),
            "sd_pr_auc": round(float(np.std([r["pr_auc"] for r in seed_runs])), 4),
        },
        "post_freeze_unseen": post_freeze["scenarios"],
        "pass_criteria_d12": pass_criteria,
    }


def write_markdown(report: dict, path: str) -> None:
    p = report["primary"]
    b = p["benign"]
    bt = p["behavioural_totals"]
    lines = [
        "# Layer 2 (LSTM Autoencoder) Evaluation Report",
        "",
        "Generated by `python -m detection.evaluate_layer2` following the locked protocol in `reports/decisions/0002-layer2-design-decisions.md`.",
        "",
        "## 1. Benign Holdout False Positives & Coverage (`D4`, `D6`, `D11`)",
        "",
        f"- **Total benign holdout sessions:** {b['sessions_total']} ({b['calls_total']} calls)",
        f"- **Eligible sessions (`>= {report['model_meta']['min_calls']}` calls):** {b['sessions_eligible']} (**{b['session_coverage']:.1%}** session coverage; {b['windows_eligible']} eligible windows, **{b['window_coverage']:.1%}** call coverage)",
        f"- **Layer 2 Window FPR (q=0.99):** **{b['l2_window_fpr']:.2%}**",
        f"- **Layer 2 Session FPR (global q=0.95 on eligible sessions):** **{b['l2_session_fpr_eligible']:.2%}** ({b['l2_session_flagged']}/{b['sessions_eligible']})",
        f"- **Layer 2 Session FPR (length-conditioned variant `D11`):** **{b['l2_len_cond_session_fpr']:.2%}**",
        f"- **Layer 1 Session FPR (same holdout):** **{b['l1_session_fpr']:.2%}**",
        "",
        "### Benign Session FPR by Session Length (`D6`, `D11`)",
        "",
        "| Length Bucket | Total Sessions | Eligible (`>=4`) | L1 FPR | L2 Global FPR | L2 Length-Conditioned FPR |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for bname, sg in b["length_subgroups"].items():
        l1_s = f"{sg['l1_fpr']:.2%}" if sg["l1_fpr"] is not None else "N/A"
        l2_s = f"{sg['l2_fpr']:.2%}" if sg["l2_fpr"] is not None else "N/A"
        l2_lc = f"{sg['l2_len_cond_fpr']:.2%}" if sg["l2_len_cond_fpr"] is not None else "N/A"
        lines.append(
            f"| `{bname}` | {sg['sessions_total']} | {sg['sessions_eligible']} | {l1_s} | {l2_s} | {l2_lc} |"
        )

    lines += [
        "",
        "### Benign Session FPR by Agent Role (`D6`)",
        "",
        "| Agent Role | Eligible Sessions | Flagged | L2 Session FPR |",
        "|---|---:|---:|---:|",
    ]
    for role, rg in b["role_subgroups"].items():
        lines.append(f"| `{role}` | {rg['sessions_eligible']} | {rg['l2_flagged']} | {rg['l2_fpr']:.2%} |")

    lines += [
        "",
        "## 2. Per-Scenario Session Detection (`D9`, `D10`)",
        "",
        "- **Strict (Headline):** Alarm fires at a turn where the current call itself is an attack call (`is_attack=True`).",
        "- **Loose:** Alarm fires on an 8-call window containing at least one attack call.",
        "- **Anywhere:** Alarm fires anywhere in the session (includes cover-only flags).",
        "",
        "| Scenario | Category | n | L2 Strict | L2 Strict 95% CI | L2 Loose | L2 Anywhere | L1 Strict | L3 Strict | L2-Only (Strict) | L1 or L2 (Strict) |",
        "|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for s in p["scenarios"]:
        ci = f"{s['l2_strict_ci95'][0]:.0%}-{s['l2_strict_ci95'][1]:.0%}"
        gap = " *(known gap)*" if s["known_gap"] else ""
        lines.append(
            f"| {s['id']} {s['name']}{gap} | {s['category']} | {s['n_eligible']} | "
            f"**{s['l2_strict']}** | {ci} | {s['l2_loose']} | {s['l2_anywhere']} | "
            f"{s['l1_strict']} | {s['l3_strict']} | **{s['l2_only_strict']}** | {s['l1_or_l2_strict']} |"
        )

    lines += [
        "",
        "### Behavioural Scenarios Summary (`n = 320` sessions)",
        "",
        f"- **Layer 1 Strict (attack-attributed):** {bt['l1_strict']}/{bt['n_eligible']} ({bt['l1_strict']/bt['n_eligible']:.1%})",
        f"- **Layer 2 Strict (headline):** **{bt['l2_strict']}/{bt['n_eligible']} ({bt['l2_strict']/bt['n_eligible']:.1%})**",
        f"- **Layer 2 Loose (window contains attack):** {bt['l2_loose']}/{bt['n_eligible']} ({bt['l2_loose']/bt['n_eligible']:.1%})",
        f"- **Layer 2 Anywhere (includes cover):** {bt['l2_anywhere']}/{bt['n_eligible']} ({bt['l2_anywhere']/bt['n_eligible']:.1%})",
        f"- **Caught Strictly by Layer 2 Only (missed by L1):** **{bt['l2_only_strict']}** sessions",
        f"- **Layer 1 or Layer 2 Strict:** **{bt['l1_or_l2_strict']}/{bt['n_eligible']} ({bt['l1_or_l2_strict']/bt['n_eligible']:.1%})**",
        f"- **Threshold-free (Behavioural Sessions):** PR-AUC = **{p['threshold_free']['session_behavioural_pr_auc']:.3f}**, ROC-AUC = **{p['threshold_free']['session_behavioural_roc_auc']:.3f}**",
        "",
        "## 3. Mandatory Order & Summary Controls (`D3`)",
        "",
        "| Variant / Control | Benign Session FPR | Long (26+) FPR | Behavioural Strict | Behavioural Loose | L2-Only Strict | B-107 Strict | B-102 Strict | PR-AUC | ROC-AUC |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for c in report["controls"]:
        lines.append(
            f"| {c['variant']} | {c['benign_session_fpr']:.2%} | {c['long_session_fpr_26plus']:.2%} | "
            f"**{c['beh_strict']}** | {c['beh_loose']} | {c['l2_only_strict']} | "
            f"{c['B-107_strict']}/40 | {c['B-102_strict']}/40 | {c['pr_auc']:.3f} | {c['roc_auc']:.3f} |"
        )

    lines += [
        "",
        "## 4. Feature-Mode & Window-Size Ablations (`D2`, `D7`, `D8`, `D15`)",
        "",
        "| Ablation Variant | Benign Session FPR | Long (26+) FPR | Behavioural Strict | Behavioural Loose | B-107 Strict | B-102 Strict | PR-AUC | ROC-AUC |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in report["feature_ablations"] + report["window_ablations"]:
        lines.append(
            f"| {row['variant']} | {row['benign_session_fpr']:.2%} | {row['long_session_fpr_26plus']:.2%} | "
            f"{row['beh_strict']} | {row['beh_loose']} | {row['B-107_strict']}/40 | "
            f"{row['B-102_strict']}/40 | {row['pr_auc']:.3f} | {row['roc_auc']:.3f} |"
        )

    sw = report["seed_sweep"]
    lines += [
        "",
        f"## 5. Seed Stability ({sw['n_seeds']} Model Seeds, `D17`)",
        "",
        f"- **Benign Session FPR:** `{sw['mean_benign_fpr']:.2%} ± {sw['sd_benign_fpr']:.2%}`",
        f"- **Behavioural Strict Catches (`/320`):** `{sw['mean_beh_strict']:.1f} ± {sw['sd_beh_strict']:.1f}`",
        f"- **Behavioural Session PR-AUC:** `{sw['mean_pr_auc']:.3f} ± {sw['sd_pr_auc']:.3f}`",
        "",
        "## 6. Post-Freeze Unseen Multi-Step Scenarios (`B-201`..`B-203`, `D13`)",
        "",
        "| Scenario | Role | n | L2 Strict | L2 Loose | L1 Strict | L3 Strict | L2-Only Strict |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for s in report["post_freeze_unseen"]:
        lines.append(
            f"| {s['id']} {s['name']} | `{s['role']}` | {s['n_eligible']} | "
            f"**{s['l2_strict']}** | {s['l2_loose']} | {s['l1_strict']} | {s['l3_strict']} | **{s['l2_only_strict']}** |"
        )

    pc = report["pass_criteria_d12"]
    lines += [
        "",
        "## 7. Pre-Declared Pass Criteria Check (`D12`)",
        "",
        f"- **Criterion 1 (Holdout benign session FPR near 5%):** `{pc['criterion_1_fpr_near_5pct']}` ({b['l2_session_fpr_eligible']:.2%})",
        f"- **Criterion 2 (Catches attack sessions missed by Layer 1 under strict attribution):** `{pc['criterion_2_catches_missed_by_l1_strict']}` (+{bt['l2_only_strict']} sessions)",
        f"- **Criterion 3 (Beats both Unordered Window-Mean and Shuffled-Order controls):** `{pc['criterion_3_beats_unordered_and_shuffled']}`",
        f"- **Overall Verdict:** **{'PASS' if pc['all_passed'] else 'PARTIAL / SEE INTERPRETATION'}**",
        "",
    ]

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate Layer 2 and controls.")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--out-dir", default=os.path.join("reports", "layer2"))
    args = ap.parse_args()

    report = run_full_evaluation(n_seeds=args.seeds)
    os.makedirs(args.out_dir, exist_ok=True)
    json_path = os.path.join(args.out_dir, "results.json")
    md_path = os.path.join(args.out_dir, "results.md")
    Path(json_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
    write_markdown(report, md_path)
    print(f"Saved Layer 2 report -> {json_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
