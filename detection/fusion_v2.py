"""Joint pre-call and post-call fusion calibration artefacts (`A1.7`).

    python -m detection.fusion_v2 --profile simulator

Builds `models/v2/fusion_calib_simulator.joblib` using frozen `StatisticalFusion`
imported from `detection/fusion.py`, storing calibration ECDF session-max arrays
and sorted joint session scores for both pre-call (`models/v2/`) and frozen
post-call (`models/`) detectors so `OnlineMonitor` matches `A1.6` offline scores
with zero drift at any chosen `contain_quantile` (default `0.95`, secondary `0.99`).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import os
from pathlib import Path
import sys

sys.path.insert(0, ".")

import joblib  # noqa: E402
import numpy as np  # noqa: E402

from detection.fusion import StatisticalFusion  # noqa: E402
from detection.isolation_forest import Layer1Detector  # noqa: E402
from detection.layer1_v2 import Layer1PreDetector  # noqa: E402
from detection.layer2_v2 import Layer2PreDetector  # noqa: E402
from detection.lstm_autoencoder import Layer2Detector  # noqa: E402
from detection.train import DEFAULT_MODEL as DEFAULT_L1_POST_MODEL, load_split  # noqa: E402
from detection.train_layer2 import DEFAULT_L2_MODEL as DEFAULT_L2_POST_MODEL  # noqa: E402
from detection.train_v2 import (  # noqa: E402
    DEFAULT_L1_PRE_MODEL,
    DEFAULT_L2_PRE_MODEL,
    MODELS_V2_DIR,
    validate_models_v2_path,
)

FUSION_CALIB_VERSION = 1
DEFAULT_FUSION_CALIB_SIMULATOR = str(MODELS_V2_DIR / "fusion_calib_simulator.joblib")


def _ecdf_rank(sorted_scores: np.ndarray, raw: float) -> float:
    if len(sorted_scores) == 0:
        return 0.0
    return float(np.searchsorted(sorted_scores, raw, side="right") / len(sorted_scores))


@dataclass
class FusionCalibration:
    """Serialized pre/post joint session calibration arrays for `OnlineMonitor`."""

    profile: str
    pre_calib_l1_sess_sorted: np.ndarray
    pre_calib_l2_sess_sorted: np.ndarray
    pre_joint_sess_scores_sorted: np.ndarray
    pre_joint_call_threshold: float
    pre_joint_session_threshold_95: float
    pre_joint_session_threshold_99: float

    post_calib_l1_sess_sorted: np.ndarray
    post_calib_l2_sess_sorted: np.ndarray
    post_joint_sess_scores_sorted: np.ndarray
    post_joint_call_threshold: float
    post_joint_session_threshold_95: float
    post_joint_session_threshold_99: float

    meta: dict = field(default_factory=dict)

    def pre_threshold(self, q_session: float = 0.95) -> float:
        if not (0.0 < q_session < 1.0):
            raise ValueError(f"q_session must be in (0, 1), got {q_session}")
        return float(np.quantile(self.pre_joint_sess_scores_sorted, q_session))

    def post_threshold(self, q_session: float = 0.95) -> float:
        if not (0.0 < q_session < 1.0):
            raise ValueError(f"q_session must be in (0, 1), got {q_session}")
        return float(np.quantile(self.post_joint_sess_scores_sorted, q_session))

    def fused_pre_score(self, l1_raw: float, l2_raw: float | None) -> float:
        p1 = _ecdf_rank(self.pre_calib_l1_sess_sorted, l1_raw)
        if l2_raw is not None and np.isfinite(l2_raw):
            p2 = _ecdf_rank(self.pre_calib_l2_sess_sorted, l2_raw)
            return max(p1, p2)
        return p1

    def fused_post_score(self, l1_raw: float, l2_raw: float | None) -> float:
        p1, p2 = self.post_ranks(l1_raw, l2_raw)
        return p1 if p2 is None else max(p1, p2)

    def post_ranks(self, l1_raw: float, l2_raw: float | None) -> tuple[float, float | None]:
        """Contribution of each model on the same session-max scale as the joint threshold."""
        p1 = _ecdf_rank(self.post_calib_l1_sess_sorted, l1_raw)
        if l2_raw is not None and np.isfinite(l2_raw):
            p2 = _ecdf_rank(self.post_calib_l2_sess_sorted, l2_raw)
            return p1, p2
        return p1, None

    def save(self, path: str | Path) -> None:
        payload = {
            "_type": "FusionCalibration",
            "version": FUSION_CALIB_VERSION,
            "profile": self.profile,
            "pre_calib_l1_sess_sorted": self.pre_calib_l1_sess_sorted,
            "pre_calib_l2_sess_sorted": self.pre_calib_l2_sess_sorted,
            "pre_joint_sess_scores_sorted": self.pre_joint_sess_scores_sorted,
            "pre_joint_call_threshold": self.pre_joint_call_threshold,
            "pre_joint_session_threshold_95": self.pre_joint_session_threshold_95,
            "pre_joint_session_threshold_99": self.pre_joint_session_threshold_99,
            "post_calib_l1_sess_sorted": self.post_calib_l1_sess_sorted,
            "post_calib_l2_sess_sorted": self.post_calib_l2_sess_sorted,
            "post_joint_sess_scores_sorted": self.post_joint_sess_scores_sorted,
            "post_joint_call_threshold": self.post_joint_call_threshold,
            "post_joint_session_threshold_95": self.post_joint_session_threshold_95,
            "post_joint_session_threshold_99": self.post_joint_session_threshold_99,
            "meta": self.meta,
        }
        joblib.dump(payload, str(path))

    @staticmethod
    def load(path: str | Path) -> "FusionCalibration":
        obj = joblib.load(str(path))
        if isinstance(obj, FusionCalibration):
            if obj.meta.get("version") != FUSION_CALIB_VERSION:
                raise ValueError(
                    f"{path} is not a v{FUSION_CALIB_VERSION} FusionCalibration; rebuild via detection.fusion_v2."
                )
            return obj
        if (
            not isinstance(obj, dict)
            or obj.get("_type") != "FusionCalibration"
            or obj.get("version") != FUSION_CALIB_VERSION
        ):
            raise ValueError(
                f"{path} is not a v{FUSION_CALIB_VERSION} FusionCalibration; rebuild via detection.fusion_v2."
            )
        return FusionCalibration(
            profile=obj["profile"],
            pre_calib_l1_sess_sorted=obj["pre_calib_l1_sess_sorted"],
            pre_calib_l2_sess_sorted=obj["pre_calib_l2_sess_sorted"],
            pre_joint_sess_scores_sorted=obj["pre_joint_sess_scores_sorted"],
            pre_joint_call_threshold=obj["pre_joint_call_threshold"],
            pre_joint_session_threshold_95=obj["pre_joint_session_threshold_95"],
            pre_joint_session_threshold_99=obj["pre_joint_session_threshold_99"],
            post_calib_l1_sess_sorted=obj["post_calib_l1_sess_sorted"],
            post_calib_l2_sess_sorted=obj["post_calib_l2_sess_sorted"],
            post_joint_sess_scores_sorted=obj["post_joint_sess_scores_sorted"],
            post_joint_call_threshold=obj["post_joint_call_threshold"],
            post_joint_session_threshold_95=obj["post_joint_session_threshold_95"],
            post_joint_session_threshold_99=obj["post_joint_session_threshold_99"],
            meta=obj["meta"],
        )


def build_fusion_calibration(
    *,
    l1_pre: Layer1PreDetector,
    l2_pre: Layer2PreDetector,
    l1_post: Layer1Detector,
    l2_post: Layer2Detector,
    calib_records: list,
    profile: str = "simulator",
    q_call: float = 0.99,
) -> FusionCalibration:
    """Fit pre and post joint session calibrations on benign calibration records."""
    pre_f = StatisticalFusion(l1=l1_pre, l2=l2_pre, q_call=q_call, q_session=0.95).fit_calibration(
        calib_records
    )
    pre_sess_scores = np.sort(np.array(list(pre_f.session_scores(calib_records).values()), dtype=float))

    post_f = StatisticalFusion(l1=l1_post, l2=l2_post, q_call=q_call, q_session=0.95).fit_calibration(
        calib_records
    )
    post_sess_scores = np.sort(
        np.array(list(post_f.session_scores(calib_records).values()), dtype=float)
    )

    assert pre_f.calib_l1_sess_sorted is not None and pre_f.calib_l2_sess_sorted is not None
    assert post_f.calib_l1_sess_sorted is not None and post_f.calib_l2_sess_sorted is not None
    assert pre_f.joint_call_threshold is not None and post_f.joint_call_threshold is not None

    return FusionCalibration(
        profile=profile,
        pre_calib_l1_sess_sorted=pre_f.calib_l1_sess_sorted.copy(),
        pre_calib_l2_sess_sorted=pre_f.calib_l2_sess_sorted.copy(),
        pre_joint_sess_scores_sorted=pre_sess_scores,
        pre_joint_call_threshold=float(pre_f.joint_call_threshold),
        pre_joint_session_threshold_95=float(np.quantile(pre_sess_scores, 0.95)),
        pre_joint_session_threshold_99=float(np.quantile(pre_sess_scores, 0.99)),
        post_calib_l1_sess_sorted=post_f.calib_l1_sess_sorted.copy(),
        post_calib_l2_sess_sorted=post_f.calib_l2_sess_sorted.copy(),
        post_joint_sess_scores_sorted=post_sess_scores,
        post_joint_call_threshold=float(post_f.joint_call_threshold),
        post_joint_session_threshold_95=float(np.quantile(post_sess_scores, 0.95)),
        post_joint_session_threshold_99=float(np.quantile(post_sess_scores, 0.99)),
        meta={
            "version": FUSION_CALIB_VERSION,
            "profile": profile,
            "q_call": q_call,
            "n_calib_calls": len(calib_records),
            "n_calib_sessions": len(post_sess_scores),
        },
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build fusion calibration artefact for OnlineMonitor (models/v2/ only).")
    ap.add_argument("--profile", choices=["simulator"], default="simulator")
    ap.add_argument("--l1-pre", default=DEFAULT_L1_PRE_MODEL)
    ap.add_argument("--l2-pre", default=DEFAULT_L2_PRE_MODEL)
    ap.add_argument("--l1-post", default=DEFAULT_L1_POST_MODEL)
    ap.add_argument("--l2-post", default=DEFAULT_L2_POST_MODEL)
    ap.add_argument("--out", default=DEFAULT_FUSION_CALIB_SIMULATOR)
    args = ap.parse_args(argv)

    out_path = validate_models_v2_path(args.out)
    calib_recs = load_split("benign_calib")
    l1_pre = Layer1PreDetector.load(args.l1_pre)
    l2_pre = Layer2PreDetector.load(args.l2_pre)
    l1_post = Layer1Detector.load(args.l1_post)
    l2_post = Layer2Detector.load(args.l2_post)

    cal = build_fusion_calibration(
        l1_pre=l1_pre,
        l2_pre=l2_pre,
        l1_post=l1_post,
        l2_post=l2_post,
        calib_records=calib_recs,
        profile=args.profile,
    )
    os.makedirs(out_path.parent, exist_ok=True)
    cal.save(out_path)
    print(
        f"Saved FusionCalibration ({args.profile}) -> {out_path} "
        f"[post q95={cal.post_joint_session_threshold_95:.4f}, q99={cal.post_joint_session_threshold_99:.4f}; "
        f"pre q95={cal.pre_joint_session_threshold_95:.4f}, q99={cal.pre_joint_session_threshold_99:.4f}]"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
