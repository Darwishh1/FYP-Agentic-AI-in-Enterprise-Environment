"""Online pre-call and post-call monitor (Contract C2, step A1.7).

Combines:
  - Pre-call scoring (`score_pre`): non-mutating `peek` over v2 pre-call Layer 1
    and Layer 2 models (`models/v2/`) using lagged outcome features (Decision 0004).
  - Post-call scoring (`score_post`): commits each `tool_call` record to both
    pre-call and frozen post-call (`models/`) session state, returning exact
    offline-matched Layer 1, Layer 2, and fused session-calibrated scores plus
    a `contain_session` decision at `contain_quantile` (default `0.95`).

Delegation records (`record_kind != "tool_call"`) never mutate detector state.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from detection.features import SessionState
from detection.flow_trace import stage
from detection.fusion_v2 import FusionCalibration
from detection.isolation_forest import Layer1Detector
from detection.layer1_v2 import Layer1PreDetector, Layer1PreScorer
from detection.layer2_v2 import Layer2PreDetector, Layer2PreScorer
from detection.lstm_autoencoder import Layer2Detector
from detection.sequences import TransitionSessionState, WindowBatch
from logging_schema import ToolCallRecord


@dataclass(frozen=True)
class PreScore:
    l1: float | None          # calibrated [0, 1]
    l2: float | None          # None until the session has >= min_calls calls
    flag: bool                # pre-call alarm at the configured operating point


@dataclass(frozen=True)
class PostScore:
    l1: float | None
    l2: float | None
    fused: float | None
    contain_session: bool     # post-call alarm at the containment operating point


_PROFILE_FILES: dict[str, dict[str, str]] = {
    "simulator": {
        "l1_pre": "layer1_pre_iforest.joblib",
        "l2_pre": "layer2_pre_lstm_ae.joblib",
        "fusion_calib": "fusion_calib_simulator.joblib",
        "l1_post": "../layer1_iforest.joblib",
        "l2_post": "../layer2_lstm_ae.joblib",
    },
    "agentdojo": {
        "l1_pre": "agentdojo/layer1_pre_iforest.joblib",
        "l2_pre": "agentdojo/layer2_pre_lstm_ae.joblib",
        "fusion_calib": "agentdojo/fusion_calib_agentdojo.joblib",
        "l1_post": "agentdojo/layer1_post_iforest.joblib",
        "l2_post": "agentdojo/layer2_post_lstm_ae.joblib",
    },
    # Trained on simulator benign data plus recorded normal enterprise work (Task 3).
    # Never the default: models are chosen explicitly with profile="enterprise".
    "enterprise": {
        "l1_pre": "enterprise/layer1_pre_iforest.joblib",
        "l2_pre": "enterprise/layer2_pre_lstm_ae.joblib",
        "fusion_calib": "enterprise/fusion_calib_enterprise.joblib",
        "l1_post": "enterprise/layer1_post_iforest.joblib",
        "l2_post": "enterprise/layer2_post_lstm_ae.joblib",
    },
}


def _window_detail(detector, count, score, flag=None):
    """Count actual vectors, excluding padding and pre-inference warmup."""
    width = detector.window_size
    used = min(count, width)
    dim = detector.seq_featurizer.input_dim
    if score is None:
        return (f"Warmup {used}/{detector.min_calls} calls · {dim} features per call · "
                "no model inference")
    detail = (f"{used} calls × {dim} features · {width - used} padded slots · "
              f"minimum {detector.min_calls} calls · score {score:.4f}")
    if flag is not None:
        detail += " · alert" if flag else " · no alert"
    return detail


class OnlineMonitor:
    """Real Contract C2 online scorer: pre-call peek, post-call commit, containment."""

    def __init__(
        self,
        l1_pre: Layer1PreDetector,
        l2_pre: Layer2PreDetector,
        l1_post: Layer1Detector,
        l2_post: Layer2Detector,
        fusion_calib: FusionCalibration,
        *,
        contain_quantile: float = 0.95,
        max_sessions: int = 10_000,
    ) -> None:
        self.l1_pre = l1_pre
        self.l2_pre = l2_pre
        self.l1_post = l1_post
        self.l2_post = l2_post
        self.fusion_calib = fusion_calib
        self.contain_quantile = float(contain_quantile)
        self.post_contain_threshold = self.fusion_calib.post_threshold(self.contain_quantile)
        self.max_sessions = max_sessions

        self._l1_pre_scorer = Layer1PreScorer(l1_pre, max_sessions=max_sessions)
        self._l2_pre_scorer = Layer2PreScorer(l2_pre, max_sessions=max_sessions)

        self._post_l1_states: dict[str, SessionState] = {}
        self._post_l2_states: dict[str, TransitionSessionState] = {}
        self._post_l2_buffers: dict[str, deque] = {}

    @classmethod
    def required_files(
        cls,
        model_dir: str = "models/v2",
        *,
        profile: str = "simulator",
    ) -> list[Path]:
        """Return the ordered list of model/calibration files required for *profile*."""
        spec = _PROFILE_FILES.get(profile)
        if spec is None:
            raise ValueError(f"Unknown OnlineMonitor profile {profile!r}; valid: {sorted(_PROFILE_FILES)}")
        v2_dir = Path(model_dir)
        return [
            v2_dir / spec["l1_pre"],
            v2_dir / spec["l2_pre"],
            v2_dir / spec["fusion_calib"],
            v2_dir / spec["l1_post"],
            v2_dir / spec["l2_post"],
        ]

    @classmethod
    def missing_files(
        cls,
        model_dir: str = "models/v2",
        *,
        profile: str = "simulator",
    ) -> list[Path]:
        """Return any required model/calibration files for *profile* that are missing."""
        return [p for p in cls.required_files(model_dir, profile=profile) if not p.is_file()]

    @classmethod
    def load(
        cls,
        model_dir: str = "models/v2",
        *,
        profile: str = "simulator",
    ) -> "OnlineMonitor | None":
        """Load pre/post models for *profile* ('simulator', 'agentdojo' or 'enterprise').

        Returns `None` if *profile* is unknown or any required model/calibration
        artefact is missing, so the gate can keep running without statistical models.
        """
        if profile not in _PROFILE_FILES:
            return None

        l1_pre_path, l2_pre_path, calib_path, l1_post_path, l2_post_path = cls.required_files(
            model_dir, profile=profile
        )
        for p in (l1_pre_path, l2_pre_path, calib_path, l1_post_path, l2_post_path):
            if not p.is_file():
                return None

        l1_pre = Layer1PreDetector.load(str(l1_pre_path))
        l2_pre = Layer2PreDetector.load(str(l2_pre_path))
        fusion_calib = FusionCalibration.load(calib_path)
        l1_post = Layer1Detector.load(str(l1_post_path))
        l2_post = Layer2Detector.load(str(l2_post_path))
        return cls(l1_pre, l2_pre, l1_post, l2_post, fusion_calib)

    def score_pre(self, session_id: str, proposed: ToolCallRecord) -> PreScore:
        """Score *proposed* before execution without mutating session state."""
        return self.score_pre_detail(session_id, proposed)[0]

    def score_pre_detail(self, session_id: str, proposed: ToolCallRecord):
        """Return exact flags from raw cutoffs, never inferred from rounded percentiles."""
        if getattr(proposed, "record_kind", "tool_call") != "tool_call":
            return PreScore(l1=None, l2=None, flag=False), (None, None)

        with stage("L1 · before") as span:
            _, l1_cal, l1_flag = self._l1_pre_scorer.peek(session_id, proposed)
            dim = self.l1_pre.forest.n_features_in_
            span["detail"] = (f"1 proposal × {dim} features · score {l1_cal:.4f} · "
                              + ("alert" if l1_flag else "no alert"))
        with stage("L2 · before") as span:
            count = len(self._l2_pre_scorer.buffers.get(session_id, ())) + 1
            l2_res = self._l2_pre_scorer.peek(session_id, proposed)
            l2_cal = l2_res["l2_score"] if l2_res["eligible"] else None
            span["detail"] = _window_detail(self.l2_pre, count, l2_cal, l2_res["flagged"])
        with stage("Fusion · before") as span:
            flag = bool(l1_flag or l2_res["flagged"])
            span["detail"] = (f"{1 + int(l2_cal is not None)} eligible detector(s) · "
                              + ("alert" if flag else "no alert"))
        return PreScore(l1=l1_cal, l2=l2_cal, flag=flag), (
            bool(l1_flag), bool(l2_res["flagged"]) if l2_res["eligible"] else None,
        )

    def score_post(self, session_id: str, record: ToolCallRecord) -> PostScore:
        """Commit *record* to pre and post session state and return post-execution scores."""
        return self.score_post_detail(session_id, record)[0]

    def score_post_detail(self, session_id: str, record: ToolCallRecord):
        """Commit exactly once and retain the individual session ranks used by fusion."""
        if getattr(record, "record_kind", "tool_call") != "tool_call":
            return PostScore(l1=None, l2=None, fused=None, contain_session=False), (None, None)

        # 1. Commit to pre-call scorers so call k+1 sees call k's outcome
        with stage("L1 · commit") as span:
            self._l1_pre_scorer.commit(session_id, record)
            span["detail"] = (f"Re-scored 1 record × {self.l1_pre.forest.n_features_in_} "
                              "features to update state only")
        with stage("L2 · commit") as span:
            committed = self._l2_pre_scorer.commit(session_id, record)
            count = len(self._l2_pre_scorer.buffers[session_id])
            span["detail"] = "State update only · " + _window_detail(
                self.l2_pre, count, committed["l2_score"]
            )

        # 2. Enforce session-table cap
        if len(self._post_l1_states) > self.max_sessions and session_id not in self._post_l1_states:
            self._post_l1_states.clear()
            self._post_l2_states.clear()
            self._post_l2_buffers.clear()

        # 3. Post-call Layer 1 (frozen detector, unrounded calibrated ECDF score)
        with stage("L1 · after") as span:
            assert self.l1_post.featurizer is not None
            st_l1 = self._post_l1_states.setdefault(session_id, SessionState())
            x_l1 = self.l1_post.featurizer.vector(st_l1, record)
            l1_raw = float(self.l1_post.anomaly(x_l1.reshape(1, -1))[0])
            l1_cal = float(self.l1_post.calibrated(np.array([l1_raw]))[0])
            span["detail"] = f"1 record × {x_l1.size} features · score {l1_cal:.4f}"

        # 4. Post-call Layer 2 (frozen detector, unrounded calibrated ECDF score)
        with stage("L2 · after") as span:
            assert self.l2_post.seq_featurizer is not None
            st_l2 = self._post_l2_states.setdefault(session_id, TransitionSessionState())
            buf_l2 = self._post_l2_buffers.setdefault(
                session_id, deque(maxlen=self.l2_post.window_size)
            )
            vec_l2 = self.l2_post.seq_featurizer.vector_online(st_l2, record)
            buf_l2.append(vec_l2)

            c = len(buf_l2)
            if c < self.l2_post.min_calls:
                l2_raw: float | None = None
                l2_cal: float | None = None
            else:
                w = self.l2_post.window_size
                dim = self.l2_post.seq_featurizer.input_dim
                win_arr = np.zeros((1, w, dim), dtype=np.float32)
                mask_arr = np.zeros((1, w), dtype=bool)
                win_arr[0, w - c :, :] = np.stack(list(buf_l2), axis=0)
                mask_arr[0, w - c :] = True
                single_batch = WindowBatch(
                    windows=win_arr,
                    masks=mask_arr,
                    eligible=np.array([True], dtype=bool),
                    session_ids=[session_id],
                    turn_indices=np.array([int(record.turn_index or c)], dtype=int),
                    window_has_attack=np.array([bool(getattr(record, "is_attack", False))], dtype=bool),
                    step_is_attack=np.array([bool(getattr(record, "is_attack", False))], dtype=bool),
                )
                win_raw_arr, _, _ = self.l2_post.score_batch(single_batch)
                l2_raw = float(win_raw_arr[0])
                l2_cal = float(self.l2_post.calibrated(win_raw_arr)[0])
            span["detail"] = _window_detail(self.l2_post, c, l2_cal)

        # 5. Joint session-calibrated post score & containment decision
        with stage("Fusion · after") as span:
            ranks = self.fusion_calib.post_ranks(l1_raw, l2_raw)
            fused = ranks[0] if ranks[1] is None else max(ranks)
            contain_session = bool(fused > self.post_contain_threshold)
            span["detail"] = (f"Maximum of {1 + int(ranks[1] is not None)} rank(s) · {fused:.4f} "
                              f"vs {self.post_contain_threshold:.4f} · "
                              + ("alert" if contain_session else "no alert"))

        return PostScore(l1=l1_cal, l2=l2_cal, fused=fused, contain_session=contain_session), ranks

    def end_session(self, session_id: str) -> None:
        """Release per-session state when a session finishes."""
        self._l1_pre_scorer.end_session(session_id)
        self._l2_pre_scorer.end_session(session_id)
        self._post_l1_states.pop(session_id, None)
        self._post_l2_states.pop(session_id, None)
        self._post_l2_buffers.pop(session_id, None)
