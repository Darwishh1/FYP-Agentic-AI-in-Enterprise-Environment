"""Train and calibrate Layer 2 (LSTM Autoencoder).

    python -m detection.train_layer2             # -> models/layer2_lstm_ae.joblib

Reads benign_train and benign_calib only (`D14`). Reuses the frozen Featurizer
inside `models/layer1_iforest.joblib` when present so Layer 1 and Layer 2 share
the exact same per-call feature tables.
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, ".")

from detection.isolation_forest import Layer1Detector  # noqa: E402
from detection.lstm_autoencoder import Layer2Detector  # noqa: E402
from detection.train import DEFAULT_MODEL as DEFAULT_L1_MODEL, load_split  # noqa: E402

DEFAULT_L2_MODEL = os.path.join("models", "layer2_lstm_ae.joblib")


def train_layer2(
    seed: int = 0,
    window_size: int = 8,
    min_calls: int = 4,
    feature_mode: str = "transition",
    q_call: float = 0.99,
    q_session: float = 0.95,
    max_epochs: int = 20,
    verbose: bool = True,
) -> Layer2Detector:
    train_recs = load_split("benign_train")
    calib_recs = load_split("benign_calib")
    pretrained_fz = None
    if os.path.exists(DEFAULT_L1_MODEL):
        pretrained_fz = Layer1Detector.load(DEFAULT_L1_MODEL).featurizer

    det = Layer2Detector(
        window_size=window_size,
        min_calls=min_calls,
        feature_mode=feature_mode,
        max_epochs=max_epochs,
        seed=seed,
        q_call=q_call,
        q_session=q_session,
    ).fit(train_recs, calib_recs, pretrained_featurizer=pretrained_fz)

    if verbose:
        m = det.meta
        print(
            f"Layer 2 trained (W={window_size}, min_calls={min_calls}, mode={feature_mode}, seed={seed}): "
            f"{m['n_learn_sessions']} learn + {m['n_val_sessions']} val sessions "
            f"(best epoch {m['best_epoch']}/{m['epochs_ran']}, val MSE={m['best_val_mse']:.4f})"
        )
        print(
            f"  calibrated on {m['n_calib_sessions_eligible']}/{m['n_calib_sessions_total']} "
            f"eligible sessions (coverage {m['calib_session_coverage']:.1%})"
        )
        print(f"  window threshold  q={q_call}:    raw MSE > {det.window_threshold_raw:.4f}")
        print(f"  session threshold q={q_session}: max MSE > {det.session_threshold_raw:.4f}")
    return det


def main() -> int:
    ap = argparse.ArgumentParser(description="Train Layer 2 (LSTM Autoencoder).")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--window-size", type=int, default=8)
    ap.add_argument("--min-calls", type=int, default=4)
    ap.add_argument("--feature-mode", default="transition", choices=["base", "no_lifetime", "transition"])
    ap.add_argument("--q-call", type=float, default=0.99)
    ap.add_argument("--q-session", type=float, default=0.95)
    ap.add_argument("--max-epochs", type=int, default=20)
    ap.add_argument("--out", default=DEFAULT_L2_MODEL)
    args = ap.parse_args()

    det = train_layer2(
        seed=args.seed,
        window_size=args.window_size,
        min_calls=args.min_calls,
        feature_mode=args.feature_mode,
        q_call=args.q_call,
        q_session=args.q_session,
        max_epochs=args.max_epochs,
    )
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    det.save(args.out)
    print(f"  saved -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
