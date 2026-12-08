"""Training entry point for v2 pre-call detectors (`models/v2/` only).

    python -m detection.train_v2 --layer 1
    python -m detection.train_v2 --layer 2
    python -m detection.train_v2 --layer all

Refuses any output path outside `models/v2/` so frozen v1 models under `models/`
can never be overwritten by accident.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

sys.path.insert(0, ".")

from detection.features_v2 import PreCallFeaturizer  # noqa: E402
from detection.layer1_v2 import Layer1PreDetector  # noqa: E402
from detection.layer2_v2 import Layer2PreDetector  # noqa: E402
from detection.train import load_split  # noqa: E402

MODELS_V2_DIR = Path("models") / "v2"
DEFAULT_L1_PRE_MODEL = str(MODELS_V2_DIR / "layer1_pre_iforest.joblib")
DEFAULT_L2_PRE_MODEL = str(MODELS_V2_DIR / "layer2_pre_lstm_ae.joblib")


def validate_models_v2_path(out_path: str | Path) -> Path:
    """Resolve `out_path` and ensure it resides strictly inside `models/v2/`."""
    allowed_root = MODELS_V2_DIR.resolve()
    target = Path(out_path).resolve()
    try:
        target.relative_to(allowed_root)
    except ValueError as exc:
        raise ValueError(
            f"Refusing to write outside models/v2/: {out_path!r} "
            f"(resolved to {target}, allowed root {allowed_root})"
        ) from exc
    if target == allowed_root:
        raise ValueError(f"Output path must be a file inside models/v2/, got directory {target}")
    return target


def train_layer1_pre(
    seed: int = 0,
    q_call: float = 0.99,
    q_session: float = 0.95,
    verbose: bool = True,
) -> Layer1PreDetector:
    train_recs = load_split("benign_train")
    calib_recs = load_split("benign_calib")
    det = Layer1PreDetector(seed=seed, q_call=q_call, q_session=q_session).fit(
        train_recs, calib_recs
    )
    if verbose:
        m = det.meta
        print(
            f"Layer 1 pre-call trained: {m['n_train_calls']} calls / "
            f"{m['n_train_sessions']} sessions (benign_train)"
        )
        print(
            f"  calibrated on {m['n_calib_calls']} calls / "
            f"{m['n_calib_sessions']} sessions (benign_calib)"
        )
        print(f"  call threshold    q={q_call}:    raw anomaly > {det.call_threshold_raw:.4f}")
        print(f"  session threshold q={q_session}: max raw anomaly > {det.session_threshold_raw:.4f}")
    return det


def train_layer2_pre(
    seed: int = 0,
    window_size: int = 8,
    min_calls: int = 4,
    feature_mode: str = "transition",
    q_call: float = 0.99,
    q_session: float = 0.95,
    max_epochs: int = 20,
    pretrained_featurizer: PreCallFeaturizer | None = None,
    verbose: bool = True,
) -> Layer2PreDetector:
    train_recs = load_split("benign_train")
    calib_recs = load_split("benign_calib")
    if pretrained_featurizer is None and os.path.exists(DEFAULT_L1_PRE_MODEL):
        pretrained_featurizer = Layer1PreDetector.load(DEFAULT_L1_PRE_MODEL).featurizer

    det = Layer2PreDetector(
        window_size=window_size,
        min_calls=min_calls,
        feature_mode=feature_mode,
        max_epochs=max_epochs,
        seed=seed,
        q_call=q_call,
        q_session=q_session,
    ).fit(train_recs, calib_recs, pretrained_featurizer=pretrained_featurizer)

    if verbose:
        m = det.meta
        print(
            f"Layer 2 pre-call trained (W={window_size}, min_calls={min_calls}, "
            f"mode={feature_mode}, seed={seed}): "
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Train v2 pre-call detectors (saves to models/v2/ only).")
    ap.add_argument("--layer", choices=["1", "2", "all"], required=True)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--window-size", type=int, default=8)
    ap.add_argument("--min-calls", type=int, default=4)
    ap.add_argument("--feature-mode", default="transition", choices=["base", "no_lifetime", "transition"])
    ap.add_argument("--max-epochs", type=int, default=20)
    ap.add_argument("--q-call", type=float, default=0.99)
    ap.add_argument("--q-session", type=float, default=0.95)
    ap.add_argument("--out", default=None, help="Output path for --layer 1 or 2 (must be inside models/v2/)")
    args = ap.parse_args(argv)

    l1_det = None
    if args.layer in ("1", "all"):
        out1 = validate_models_v2_path(
            args.out if (args.out and args.layer == "1") else DEFAULT_L1_PRE_MODEL
        )
        l1_det = train_layer1_pre(seed=args.seed, q_call=args.q_call, q_session=args.q_session)
        os.makedirs(out1.parent, exist_ok=True)
        l1_det.save(str(out1))
        print(f"  saved -> {out1}")

    if args.layer in ("2", "all"):
        out2 = validate_models_v2_path(
            args.out if (args.out and args.layer == "2") else DEFAULT_L2_PRE_MODEL
        )
        l2_det = train_layer2_pre(
            seed=args.seed,
            window_size=args.window_size,
            min_calls=args.min_calls,
            feature_mode=args.feature_mode,
            q_call=args.q_call,
            q_session=args.q_session,
            max_epochs=args.max_epochs,
            pretrained_featurizer=l1_det.featurizer if l1_det is not None else None,
        )
        os.makedirs(out2.parent, exist_ok=True)
        l2_det.save(str(out2))
        print(f"  saved -> {out2}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
