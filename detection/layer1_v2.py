"""Pre-call Layer 1 detector (Isolation Forest over `PreCallFeaturizer`).

Subclasses frozen `detection.isolation_forest.Layer1Detector` without modifying
any frozen file. Trains strictly on benign records using lagged outcome features
(`reports/decisions/0004-precall-split.md`) so scoring before tool execution
cannot leak the current call's outcome.
"""
from __future__ import annotations

from dataclasses import dataclass

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from detection.features_v2 import (
    FEATURE_NAMES_PRE,
    PreCallFeaturizer,
    PreSessionState,
)
from detection.isolation_forest import Layer1Detector, _session_max

MODEL_VERSION = 2


@dataclass
class Layer1PreDetector(Layer1Detector):
    """Layer 1 Isolation Forest trained on pre-call features (`MODEL_VERSION = 2`)."""

    def fit(self, train_records, calib_records) -> "Layer1PreDetector":
        if any(getattr(r, "is_attack", False) for r in train_records) or any(
            getattr(r, "is_attack", False) for r in calib_records
        ):
            raise ValueError("Layer 1 pre-call detector trains and calibrates on benign records only.")

        X_train = PreCallFeaturizer.cross_fit_transform(train_records, seed=self.seed)
        self.featurizer = PreCallFeaturizer().fit(train_records)
        self.forest = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=min(self.max_samples, len(X_train)),
            random_state=self.seed,
        ).fit(X_train)

        a_cal = self.anomaly(self.featurizer.transform(calib_records))
        self.calib_call = np.sort(a_cal)
        self.call_threshold_raw = float(np.quantile(a_cal, self.q_call))
        sess_max = _session_max(calib_records, a_cal)
        self.session_threshold_raw = float(np.quantile(list(sess_max.values()), self.q_session))
        self.meta = {
            "version": MODEL_VERSION,
            "stage": "pre_call",
            "features": list(FEATURE_NAMES_PRE),
            "n_train_calls": len(train_records),
            "n_train_sessions": len({r.session_id for r in train_records}),
            "n_calib_calls": len(calib_records),
            "n_calib_sessions": len(sess_max),
        }
        return self

    @staticmethod
    def load(path: str) -> "Layer1PreDetector":
        det = joblib.load(path)
        if not isinstance(det, Layer1PreDetector) or det.meta.get("version") != MODEL_VERSION:
            raise ValueError(
                f"{path} is not a v{MODEL_VERSION} Layer1PreDetector; retrain it."
            )
        return det


class Layer1PreScorer:
    """Online streaming scorer for `Layer1PreDetector` with non-mutating `peek()`."""

    def __init__(self, detector: Layer1PreDetector, max_sessions: int = 10_000):
        self.det = detector
        self.max_sessions = max_sessions
        self.states: dict[str, PreSessionState] = {}

    @classmethod
    def load(cls, path: str) -> "Layer1PreScorer":
        return cls(Layer1PreDetector.load(path))

    def _state(self, session_id: str) -> PreSessionState:
        if len(self.states) > self.max_sessions and session_id not in self.states:
            self.states.clear()
        return self.states.setdefault(session_id, PreSessionState())

    def peek(self, session_id: str, proposed) -> tuple[float, float, bool]:
        """Score a proposed call without mutating session state.

        Returns `(raw_anomaly, calibrated_score, flagged_at_q_call)`.
        """
        assert isinstance(self.det.featurizer, PreCallFeaturizer)
        st = self.states.get(session_id)
        if st is None:
            st = PreSessionState()
        x = self.det.featurizer.peek_vector(st, proposed)
        raw = float(self.det.anomaly(x.reshape(1, -1))[0])
        cal = float(self.det.calibrated(np.array([raw]))[0])
        return raw, cal, bool(raw > self.det.call_threshold_raw)

    def commit(self, session_id: str, record) -> tuple[float, float, bool]:
        """Score and commit a completed (or blocked) call to session state.

        Returns `(raw_anomaly, calibrated_score, flagged_at_q_call)` using the
        pre-call vector of `record` before advancing state with `record`'s outcome.
        """
        assert isinstance(self.det.featurizer, PreCallFeaturizer)
        st = self._state(session_id)
        x = self.det.featurizer.vector(st, record)
        raw = float(self.det.anomaly(x.reshape(1, -1))[0])
        cal = float(self.det.calibrated(np.array([raw]))[0])
        return raw, cal, bool(raw > self.det.call_threshold_raw)

    def end_session(self, session_id: str) -> None:
        self.states.pop(session_id, None)
