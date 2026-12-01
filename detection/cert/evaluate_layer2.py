"""Evaluate Layer 2 (LSTM Autoencoder) and Joint L1+L2 Fusion on CERT r4.2 (`D20`).

    python -m detection.cert.evaluate_layer2 --events data/cert/r42_events.csv.gz

Compares on identical CERT user-day splits:
  1. Layer 1 Only (Isolation Forest)
  2. Layer 2 Only (LSTM Autoencoder, W=8, min_calls=4, mode=transition)
  3. Jointly Calibrated L1 + L2 (calibrated at q95 / q99 on CERT benign `calib`)

Writes:
  - `models/layer2_cert_lstm_ae.joblib`
  - `reports/layer2/cert/results.json`
  - `reports/layer2/cert/results.md`
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, ".")

import numpy as np  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402

from detection.cert.evaluate import SCENARIOS, _subsample_sessions, load  # noqa: E402
from detection.evaluate import wilson  # noqa: E402
from detection.fusion import StatisticalFusion  # noqa: E402
from detection.isolation_forest import Layer1Detector, _session_max  # noqa: E402
from detection.lstm_autoencoder import Layer2Detector, _session_max_finite  # noqa: E402


def _eval_scores(
    calib_scores: dict[str, float],
    holdout_scores: dict[str, float],
    attack_scores: dict[str, float],
    scen_of: dict[str, str],
    user_of: dict[str, str],
) -> dict:
    cal_vals = np.array(list(calib_scores.values()), dtype=float)
    thr = {
        "q95": float(np.quantile(cal_vals, 0.95)),
        "q99": float(np.quantile(cal_vals, 0.99)),
    }
    y = np.r_[np.zeros(len(holdout_scores)), np.ones(len(attack_scores))]
    s = np.r_[list(holdout_scores.values()), list(attack_scores.values())]
    roc_auc = float(roc_auc_score(y, s))
    pr_auc = float(average_precision_score(y, s))

    ops = {}
    for name, t in thr.items():
        flagged = {sid: (v > t) for sid, v in attack_scores.items()}
        per_scen = {}
        for sc in sorted(set(scen_of.values())):
            ids = [sid for sid in attack_scores if scen_of.get(sid) == sc]
            k = sum(flagged[sid] for sid in ids)
            users = {user_of[sid] for sid in ids}
            caught = {user_of[sid] for sid in ids if flagged[sid]}
            per_scen[sc] = {
                "days": len(ids),
                "detected": k,
                "rate": round(k / max(len(ids), 1), 4),
                "ci95": [round(x, 4) for x in wilson(k, len(ids))],
                "insiders": len(users),
                "insiders_caught": len(caught),
            }
        k_all = sum(flagged.values())
        all_users = {user_of[sid] for sid in attack_scores}
        caught_users = {user_of[sid] for sid, f in flagged.items() if f}
        fp_count = sum(v > t for v in holdout_scores.values())
        ops[name] = {
            "holdout_day_fpr": round(fp_count / max(len(holdout_scores), 1), 4),
            "holdout_day_ci95": [round(x, 4) for x in wilson(fp_count, len(holdout_scores))],
            "day_detection": round(k_all / max(len(attack_scores), 1), 4),
            "day_ci95": [round(x, 4) for x in wilson(k_all, len(attack_scores))],
            "insiders": len(all_users),
            "insiders_caught": len(caught_users),
            "per_scenario": per_scen,
        }

    return {
        "roc_auc": round(roc_auc, 4),
        "pr_auc": round(pr_auc, 4),
        "n_calib_days": len(calib_scores),
        "n_holdout_days": len(holdout_scores),
        "n_attack_days": len(attack_scores),
        "operating_points": ops,
    }


def evaluate_cert_layer2(
    events_path: str,
    seed: int = 0,
    max_train_sessions: int = 2500,
    max_calib_sessions: int | None = 2500,
    max_holdout_sessions: int | None = 2500,
    max_epochs: int = 12,
) -> tuple[dict, Layer2Detector]:
    t0 = time.time()
    limits = {
        "train": max_train_sessions,
        "calib": max_calib_sessions,
        "holdout": max_holdout_sessions,
    }
    data = load(events_path, "role", limits=limits)
    train = _subsample_sessions(data["train"], max_train_sessions, seed)
    calib, holdout, attack = data["calib"], data["holdout"], data["attack"]

    sizes = {k: len({r.session_id for r in v}) for k, v in data.items()}
    print(
        f"[CERT L1+L2] Loaded {sum(len(v) for v in data.values()):,} events, user-days={sizes} ({time.time()-t0:.1f}s)",
        flush=True,
    )

    t1 = time.time()
    l1_det = Layer1Detector(seed=seed).fit(train, calib)
    print(f"  Trained Layer 1 on CERT in {time.time()-t1:.1f}s", flush=True)

    t2 = time.time()
    l2_det = Layer2Detector(
        window_size=8,
        min_calls=4,
        feature_mode="transition",
        batch_size=256,
        max_epochs=max_epochs,
        patience=3,
        seed=seed,
    ).fit(train, calib, pretrained_featurizer=l1_det.featurizer)
    print(
        f"  Trained Layer 2 on CERT in {time.time()-t2:.1f}s "
        f"(best epoch {l2_det.meta['best_epoch']}/{l2_det.meta['epochs_ran']}, val MSE={l2_det.meta['best_val_mse']:.4f})",
        flush=True,
    )

    fusion = StatisticalFusion(l1=l1_det, l2=l2_det).fit_calibration(calib)

    # Layer 1 day scores
    l1_cal_s = _session_max(calib, l1_det.score_records(calib)[0])
    l1_hol_s = _session_max(holdout, l1_det.score_records(holdout)[0])
    l1_atk_s = _session_max(attack, l1_det.score_records(attack)[0])

    # Layer 2 day scores (eligible days >= 4 events; 99.8% of CERT days)
    l2_cal_raw, _ = l2_det.raw_scores(calib)
    l2_hol_raw, _ = l2_det.raw_scores(holdout)
    l2_atk_raw, _ = l2_det.raw_scores(attack)
    l2_cal_s = _session_max_finite(calib, l2_cal_raw)
    l2_hol_s = _session_max_finite(holdout, l2_hol_raw)
    l2_atk_s = _session_max_finite(attack, l2_atk_raw)

    # Joint L1+L2 calibrated day scores
    joint_cal_s = fusion.session_scores(calib)
    joint_hol_s = fusion.session_scores(holdout, l2_raw=l2_hol_raw)
    joint_atk_s = fusion.session_scores(attack, l2_raw=l2_atk_raw)

    scen_of = {r.session_id: r.scenario for r in attack}
    user_of = {r.session_id: (r.attack_owner or r.user) for r in attack}

    res = {
        "meta": {
            "seed": seed,
            "max_train_sessions": max_train_sessions,
            "session_limits": limits,
            "sizes": sizes,
            "l2_meta": l2_det.meta,
        },
        "models": {
            "Layer 1 (Isolation Forest)": _eval_scores(l1_cal_s, l1_hol_s, l1_atk_s, scen_of, user_of),
            "Layer 2 (LSTM Autoencoder W=8)": _eval_scores(l2_cal_s, l2_hol_s, l2_atk_s, scen_of, user_of),
            "Joint L1 + L2 (Calibrated)": _eval_scores(joint_cal_s, joint_hol_s, joint_atk_s, scen_of, user_of),
        },
    }
    return res, l2_det


def write_cert_markdown(res: dict, path: str) -> None:
    m = res["meta"]
    lines = [
        "# Layer 1 vs. Layer 2 vs. Calibrated Fusion on CERT r4.2 (`D20`)",
        "",
        "Generated by `python -m detection.cert.evaluate_layer2`.",
        "",
        f"- **User-day splits:** `train={m['sizes']['train']:,}`, `calib={m['sizes']['calib']:,}`, `holdout={m['sizes']['holdout']:,}`, `attack={m['sizes']['attack']:,}` malicious days across 70 insiders.",
        f"- **Layer 2 Coverage on CERT:** **{m['l2_meta']['calib_session_coverage']:.2%}** of user-days have `>= 4` events.",
        "- **Midnight boundary caveat:** User-day windows reset at midnight; cross-day correlation is not claimed.",
        "",
        "## 1. Overall Comparison at Calibrated `q95` (5% Nominal FPR) and `q99` (1% Nominal FPR)",
        "",
        "| Detector | ROC-AUC | PR-AUC | `q95` Holdout Day FPR | `q95` Malicious Days Caught | `q95` Insiders Caught | `q99` Holdout Day FPR | `q99` Malicious Days Caught | `q99` Insiders Caught |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, d in res["models"].items():
        q95 = d["operating_points"]["q95"]
        q99 = d["operating_points"]["q99"]
        lines.append(
            f"| **{name}** | {d['roc_auc']:.3f} | {d['pr_auc']:.3f} | "
            f"{q95['holdout_day_fpr']:.1%} | **{q95['day_detection']:.1%}** | **{q95['insiders_caught']}/{q95['insiders']}** | "
            f"{q99['holdout_day_fpr']:.1%} | {q99['day_detection']:.1%} | {q99['insiders_caught']}/{q99['insiders']} |"
        )

    lines += [
        "",
        "## 2. Per-Scenario Breakdown at `q95` (Calibrated 5% Nominal Threshold)",
        "",
        "| Scenario | Malicious Days | L1 Days Caught (Insiders) | L2 Days Caught (Insiders) | **Joint L1+L2 Days Caught (Insiders)** |",
        "|---|---:|---:|---:|---:|",
    ]
    m_l1 = res["models"]["Layer 1 (Isolation Forest)"]["operating_points"]["q95"]["per_scenario"]
    m_l2 = res["models"]["Layer 2 (LSTM Autoencoder W=8)"]["operating_points"]["q95"]["per_scenario"]
    m_jt = res["models"]["Joint L1 + L2 (Calibrated)"]["operating_points"]["q95"]["per_scenario"]
    for sc in sorted(m_l1):
        s1, s2, sj = m_l1[sc], m_l2[sc], m_jt[sc]
        lines.append(
            f"| Scenario {sc}: {SCENARIOS.get(sc, '')} | {s1['days']} | "
            f"{s1['rate']:.1%} ({s1['insiders_caught']}/{s1['insiders']}) | "
            f"**{s2['rate']:.1%} ({s2['insiders_caught']}/{s2['insiders']})** | "
            f"**{sj['rate']:.1%} ({sj['insiders_caught']}/{sj['insiders']})** |"
        )

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate Layer 2 and L1+L2 Fusion on CERT r4.2.")
    ap.add_argument("--events", default=os.path.join("data", "cert", "r42_events.csv.gz"))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--max-train-sessions", type=int, default=2500)
    ap.add_argument("--max-calib-sessions", type=int, default=2500)
    ap.add_argument("--max-holdout-sessions", type=int, default=2500)
    ap.add_argument("--max-epochs", type=int, default=12)
    ap.add_argument("--out-dir", default=os.path.join("reports", "layer2", "cert"))
    ap.add_argument("--model-out", default=os.path.join("models", "layer2_cert_lstm_ae.joblib"))
    args = ap.parse_args()

    res, l2_det = evaluate_cert_layer2(
        events_path=args.events,
        seed=args.seed,
        max_train_sessions=args.max_train_sessions,
        max_calib_sessions=args.max_calib_sessions,
        max_holdout_sessions=args.max_holdout_sessions,
        max_epochs=args.max_epochs,
    )
    os.makedirs(os.path.dirname(args.model_out) or ".", exist_ok=True)
    l2_det.save(args.model_out)
    os.makedirs(args.out_dir, exist_ok=True)
    json_path = os.path.join(args.out_dir, "results.json")
    md_path = os.path.join(args.out_dir, "results.md")
    Path(json_path).write_text(json.dumps(res, indent=2), encoding="utf-8")
    write_cert_markdown(res, md_path)
    print(f"Saved CERT Layer 2 model -> {args.model_out} and report -> {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
