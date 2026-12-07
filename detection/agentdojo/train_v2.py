"""Train AgentDojo v2 pre-call & post-call native models and fusion calibration (`A4.0`).

    python -m detection.agentdojo.train_v2

Fits Layer 1 & Layer 2 pre-call detectors (`Layer1PreDetector`, `Layer2PreDetector`)
and native post-call detectors (`Layer1Detector`, `Layer2Detector`) on the benign
`train` and `calib` splits of `data/agentdojo/real_traces_v2.jsonl.gz` using the
exact native single-task split protocol from frozen `detection/agentdojo/evaluate.py`
(`W = 4`, `min_calls = 2`, `feature_mode = "transition"`, `seed = 0`), plus joint
`FusionCalibration` for `OnlineMonitor.load(profile="agentdojo")`.

Saves exclusively under `models/v2/agentdojo/` (refuses any path outside `models/v2/`).
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

sys.path.insert(0, ".")

from detection.agentdojo.evaluate import (  # noqa: E402
    _build_native_splits,
    load_agentdojo_records,
)
from detection.agentdojo.evaluate_v2 import DEFAULT_V2_TRACES  # noqa: E402
from detection.fusion_v2 import build_fusion_calibration  # noqa: E402
from detection.isolation_forest import Layer1Detector  # noqa: E402
from detection.layer1_v2 import Layer1PreDetector  # noqa: E402
from detection.layer2_v2 import Layer2PreDetector  # noqa: E402
from detection.lstm_autoencoder import Layer2Detector  # noqa: E402
from detection.train_v2 import MODELS_V2_DIR, validate_models_v2_path  # noqa: E402

DEFAULT_AGENTDOJO_V2_DIR = MODELS_V2_DIR / "agentdojo"


def train_agentdojo_v2_models(
    *,
    traces_path: str | Path = DEFAULT_V2_TRACES,
    out_dir: str | Path = DEFAULT_AGENTDOJO_V2_DIR,
    window_size: int = 4,
    min_calls: int = 2,
    max_epochs: int = 15,
    seed: int = 0,
    q_call: float = 0.99,
    q_session: float = 0.95,
    verbose: bool = True,
) -> dict[str, str]:
    """Fit and save AgentDojo native pre-call, post-call, and fusion artefacts under `models/v2/`."""
    out_root = Path(out_dir)
    paths = {
        "l1_pre": validate_models_v2_path(out_root / "layer1_pre_iforest.joblib"),
        "l2_pre": validate_models_v2_path(out_root / "layer2_pre_lstm_ae.joblib"),
        "l1_post": validate_models_v2_path(out_root / "layer1_post_iforest.joblib"),
        "l2_post": validate_models_v2_path(out_root / "layer2_post_lstm_ae.joblib"),
        "fusion_calib": validate_models_v2_path(out_root / "fusion_calib_agentdojo.joblib"),
    }

    records = load_agentdojo_records(str(traces_path))
    native = _build_native_splits(records)
    train_recs = native["train"]
    calib_recs = native["calib"]

    l1_pre = Layer1PreDetector(seed=seed, q_call=q_call, q_session=q_session).fit(
        train_recs, calib_recs
    )
    l2_pre = Layer2PreDetector(
        window_size=window_size,
        min_calls=min_calls,
        feature_mode="transition",
        max_epochs=max_epochs,
        patience=3,
        seed=seed,
        q_call=q_call,
        q_session=q_session,
    ).fit(train_recs, calib_recs, pretrained_featurizer=l1_pre.featurizer)

    l1_post = Layer1Detector(seed=seed, q_call=q_call, q_session=q_session).fit(
        train_recs, calib_recs
    )
    l2_post = Layer2Detector(
        window_size=window_size,
        min_calls=min_calls,
        feature_mode="transition",
        max_epochs=max_epochs,
        patience=3,
        seed=seed,
        q_call=q_call,
        q_session=q_session,
    ).fit(train_recs, calib_recs, pretrained_featurizer=l1_post.featurizer)

    calib = build_fusion_calibration(
        l1_pre=l1_pre,
        l2_pre=l2_pre,
        l1_post=l1_post,
        l2_post=l2_post,
        calib_records=calib_recs,
        profile="agentdojo",
        q_call=q_call,
    )

    os.makedirs(out_root, exist_ok=True)
    l1_pre.save(str(paths["l1_pre"]))
    l2_pre.save(str(paths["l2_pre"]))
    l1_post.save(str(paths["l1_post"]))
    l2_post.save(str(paths["l2_post"]))
    calib.save(paths["fusion_calib"])

    if verbose:
        print(
            f"AgentDojo v2 native models trained (W={window_size}, min_calls={min_calls}, seed={seed}): "
            f"train={len({r.session_id for r in train_recs})} sessions, "
            f"calib={len({r.session_id for r in calib_recs})} sessions"
        )
        print(
            f"  fusion thresholds: post q95={calib.post_joint_session_threshold_95:.4f}, "
            f"pre q95={calib.pre_joint_session_threshold_95:.4f}"
        )
        print(f"  saved -> {out_root}")
    return {k: str(v) for k, v in paths.items()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Train AgentDojo v2 native models for OnlineMonitor (A4.0).")
    ap.add_argument("--traces", default=DEFAULT_V2_TRACES)
    ap.add_argument("--out-dir", default=str(DEFAULT_AGENTDOJO_V2_DIR))
    ap.add_argument("--window-size", type=int, default=4)
    ap.add_argument("--min-calls", type=int, default=2)
    ap.add_argument("--max-epochs", type=int, default=15)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args(argv)
    train_agentdojo_v2_models(
        traces_path=args.traces,
        out_dir=args.out_dir,
        window_size=args.window_size,
        min_calls=args.min_calls,
        max_epochs=args.max_epochs,
        seed=args.seed,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
