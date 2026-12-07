"""Training entry point for v2 pre-call detectors (`models/v2/` only).

    python -m detection.train_v2 --layer 1

Refuses any output path outside `models/v2/` so frozen v1 models under `models/`
can never be overwritten by accident.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

sys.path.insert(0, ".")

from detection.layer1_v2 import Layer1PreDetector  # noqa: E402
from detection.train import load_split  # noqa: E402

MODELS_V2_DIR = Path("models") / "v2"
DEFAULT_L1_PRE_MODEL = str(MODELS_V2_DIR / "layer1_pre_iforest.joblib")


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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Train v2 pre-call detectors (saves to models/v2/ only).")
    ap.add_argument("--layer", choices=["1"], required=True)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--q-call", type=float, default=0.99)
    ap.add_argument("--q-session", type=float, default=0.95)
    ap.add_argument("--out", default=None, help="Output path (must be inside models/v2/)")
    args = ap.parse_args(argv)

    if args.layer == "1":
        out = validate_models_v2_path(args.out or DEFAULT_L1_PRE_MODEL)
        det = train_layer1_pre(seed=args.seed, q_call=args.q_call, q_session=args.q_session)
        os.makedirs(out.parent, exist_ok=True)
        det.save(str(out))
        print(f"  saved -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
