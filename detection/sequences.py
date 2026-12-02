"""Causal sequence and sliding-window builder for Layer 2 (LSTM Autoencoder).

Preserves `detection/features.py` untouched (keeping Layer 1's SHA-256 intact)
while providing:
  1. Three feature modes (`D2`, `D15`):
       - "base":        exact 18 features from `detection.features.Featurizer`
       - "no_lifetime": 16 features (drops `log_cum_bytes` and `log_turn`)
       - "transition":  16 features + causal step-to-step transition indicators
                        (`same_tool_as_prev`, `same_schema_as_prev`,
                        `same_target_as_prev`, `sim_time_delta_log`,
                        `tool_streak_log`, plus one-hot tool vocabulary)
  2. Whole-session 85/15 benign split (`D14`) for gradient updates vs early stopping.
  3. Robust median/IQR scaling (`D16`) fitted on the 85% benign learning split only,
     clipped to [-10.0, +10.0].
  4. Causal sliding-window extraction (`D4`, `D7`, `D8`) with stride 1, window length W,
     minimum real calls `min_calls`, left zero-padding, and boolean validity masks.
  5. Honest raw-call and within-window shuffle controls (`D3`, `D15`).
"""
from __future__ import annotations

import copy
import math
from collections import defaultdict
from dataclasses import dataclass, field

import numpy as np

from detection.features import FEATURE_NAMES, Featurizer, SessionState, _target

LIFETIME_FEATURES = ("log_cum_bytes", "log_turn")
NO_LIFETIME_INDICES = [i for i, name in enumerate(FEATURE_NAMES) if name not in LIFETIME_FEATURES]
NO_LIFETIME_NAMES = [FEATURE_NAMES[i] for i in NO_LIFETIME_INDICES]
TRANSITION_EXTRA_NAMES = [
    "same_tool_as_prev",
    "same_schema_as_prev",
    "same_target_as_prev",
    "sim_time_delta_log",
    "tool_streak_log",
]
VALID_MODES = ("base", "no_lifetime", "transition")


def split_benign_sessions(
    records: list,
    train_frac: float = 0.85,
    seed: int = 0,
) -> tuple[list, list]:
    """Split benign records by whole session into (learn_records, val_records).

    Raises ValueError if any record has `is_attack=True`.
    """
    if any(getattr(r, "is_attack", False) for r in records):
        raise ValueError("Layer 2 training/validation splits must contain benign records only.")
    if not (0.5 <= train_frac < 1.0):
        raise ValueError(f"train_frac must be in [0.5, 1.0), got {train_frac}")
    sessions = sorted({r.session_id for r in records})
    if len(sessions) < 2:
        raise ValueError("Need at least 2 benign sessions to split into learn and val.")
    rng = np.random.default_rng(seed)
    perm = rng.permutation(len(sessions))
    n_learn = max(1, min(len(sessions) - 1, int(round(len(sessions) * train_frac))))
    learn_set = {sessions[i] for i in perm[:n_learn]}
    learn_recs = [r for r in records if r.session_id in learn_set]
    val_recs = [r for r in records if r.session_id not in learn_set]
    return learn_recs, val_recs


class SequenceScaler:
    """Robust median/IQR per-feature scaler with [-clip, +clip] bounds (D16).

    Fitted strictly on the 85% benign learning split. Binary indicator columns
    (whose 25th and 75th percentiles are both 0 or 1 and only take values in {0, 1})
    are preserved in [0, 1] so one-hot tool slots do not explode by 1/FLOOR.
    """

    FLOOR: float = 0.25

    def __init__(self, clip: float = 10.0):
        self.clip = float(clip)
        self.medians: np.ndarray | None = None
        self.scales: np.ndarray | None = None
        self.is_binary: np.ndarray | None = None

    def fit(self, X: np.ndarray) -> "SequenceScaler":
        if X.ndim != 2 or len(X) == 0:
            raise ValueError("SequenceScaler.fit expects a non-empty 2D array.")
        q1, med, q3 = np.percentile(X, [25, 50, 75], axis=0)
        binary = np.all((X == 0.0) | (X == 1.0), axis=0)
        scales = np.maximum(q3 - q1, self.FLOOR)
        self.medians = np.where(binary, 0.0, med).astype(np.float32)
        self.scales = np.where(binary, 1.0, scales).astype(np.float32)
        self.is_binary = binary
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        if self.medians is None or self.scales is None:
            raise RuntimeError("SequenceScaler must be fitted before transform().")
        z = (np.asarray(X, dtype=np.float32) - self.medians) / self.scales
        return np.clip(z, -self.clip, self.clip).astype(np.float32)


@dataclass
class TransitionSessionState:
    """Online per-session state for Layer 2 (`SessionState` + prior-call transition memory)."""

    base_state: SessionState = field(default_factory=SessionState)
    prev_tool: str | None = None
    prev_schema: str | None = None
    prev_target: str | None = None
    prev_sim_time: float | None = None
    tool_streak: int = 0


class SequenceFeaturizer:
    """Wraps a frozen/fitted `Featurizer` to produce per-call vectors in one of
    the 3 locked modes (`base`, `no_lifetime`, `transition`) and standardize them.
    """

    def __init__(
        self,
        mode: str = "transition",
        clip: float = 10.0,
        featurizer: Featurizer | None = None,
    ):
        if mode not in VALID_MODES:
            raise ValueError(f"Unknown mode {mode!r}; expected one of {VALID_MODES}")
        self.mode = mode
        self.clip = float(clip)
        self.featurizer: Featurizer | None = featurizer
        self.tool_vocab: list[str] = []
        self.tool_to_idx: dict[str, int] = {}
        self.scaler = SequenceScaler(clip=clip)
        self.feature_names: list[str] = []
        self.fitted: bool = False

    def fit(
        self,
        learn_records: list,
        *,
        pretrained_featurizer: Featurizer | None = None,
        seed: int = 0,
    ) -> "SequenceFeaturizer":
        """Fit on benign learning records only.

        Uses `Featurizer.cross_fit_transform` for the base 18 features on the
        learning records so out-of-fold surprise calibration matches Layer 1 (`D14`),
        while storing a fitted `Featurizer` for online/calib/holdout transformation.
        """
        if any(getattr(r, "is_attack", False) for r in learn_records):
            raise ValueError("SequenceFeaturizer.fit requires benign records only.")
        self.featurizer = (
            pretrained_featurizer
            if pretrained_featurizer is not None
            else Featurizer().fit(learn_records)
        )
        tools = sorted({str(r.tool_name) for r in learn_records})
        self.tool_vocab = tools
        self.tool_to_idx = {t: i for i, t in enumerate(tools)}
        self.feature_names = self._build_feature_names()

        base_oof = Featurizer.cross_fit_transform(learn_records, seed=seed)
        raw_matrix = self._combine_features(learn_records, base_oof)
        self.scaler.fit(raw_matrix)
        self.fitted = True
        return self

    def _build_feature_names(self) -> list[str]:
        if self.mode == "base":
            return list(FEATURE_NAMES)
        if self.mode == "no_lifetime":
            return list(NO_LIFETIME_NAMES)
        tool_names = [f"tool_is_{t}" for t in self.tool_vocab] + ["tool_is___other__"]
        return list(NO_LIFETIME_NAMES) + list(TRANSITION_EXTRA_NAMES) + tool_names

    @property
    def input_dim(self) -> int:
        return len(self.feature_names)

    def _transition_vector(self, t_state: TransitionSessionState, r) -> np.ndarray:
        tool = str(r.tool_name)
        schema = r.schema_accessed if tool == "db_query" else None
        target = _target(tool, r.args_raw or {})
        calls_idx = t_state.base_state.calls  # already incremented by Featurizer.vector
        t_now = float(
            r.sim_time_seconds
            if r.sim_time_seconds is not None
            else max(calls_idx - 1, 0) * 2.0
        )

        if t_state.prev_tool is None:
            same_tool = 0.0
            same_schema = 0.0
            same_target = 0.0
            dt_log = 0.0
            t_state.tool_streak = 1
        else:
            same_tool = 1.0 if tool == t_state.prev_tool else 0.0
            same_schema = (
                1.0
                if (tool == "db_query" and t_state.prev_tool == "db_query" and schema == t_state.prev_schema)
                else 0.0
            )
            same_target = (
                1.0
                if (target is not None and target == t_state.prev_target)
                else 0.0
            )
            dt = max(t_now - (t_state.prev_sim_time if t_state.prev_sim_time is not None else t_now), 0.0)
            dt_log = math.log1p(dt)
            t_state.tool_streak = (t_state.tool_streak + 1) if same_tool else 1

        streak_log = math.log1p(t_state.tool_streak - 1)

        t_state.prev_tool = tool
        t_state.prev_schema = schema
        t_state.prev_target = target
        t_state.prev_sim_time = t_now

        one_hot = np.zeros(len(self.tool_vocab) + 1, dtype=np.float32)
        idx = self.tool_to_idx.get(tool, len(self.tool_vocab))
        one_hot[idx] = 1.0

        extras = np.array(
            [same_tool, same_schema, same_target, dt_log, streak_log],
            dtype=np.float32,
        )
        return np.concatenate([extras, one_hot])

    def _combine_features(self, records: list, base_18: np.ndarray) -> np.ndarray:
        if self.mode == "base":
            return base_18.astype(np.float32)
        core_16 = base_18[:, NO_LIFETIME_INDICES].astype(np.float32)
        if self.mode == "no_lifetime":
            return core_16

        order = sorted(
            range(len(records)),
            key=lambda i: (records[i].session_id, records[i].turn_index),
        )
        extra_dim = len(TRANSITION_EXTRA_NAMES) + len(self.tool_vocab) + 1
        extras = np.zeros((len(records), extra_dim), dtype=np.float32)
        states: dict[str, TransitionSessionState] = {}
        for i in order:
            r = records[i]
            st = states.setdefault(r.session_id, TransitionSessionState())
            st.base_state.calls += 1
            extras[i] = self._transition_vector(st, r)
        return np.hstack([core_16, extras])

    def vector_online(self, state: TransitionSessionState, r) -> np.ndarray:
        """Compute standardized feature vector for a single online record `r`."""
        if not self.fitted or self.featurizer is None:
            raise RuntimeError("SequenceFeaturizer must be fitted before vector_online().")
        base_vec = self.featurizer.vector(state.base_state, r).astype(np.float32)
        if self.mode == "base":
            raw = base_vec
        else:
            core_16 = base_vec[NO_LIFETIME_INDICES]
            if self.mode == "no_lifetime":
                raw = core_16
            else:
                ext = self._transition_vector(state, r)
                raw = np.concatenate([core_16, ext])
        return self.scaler.transform(raw.reshape(1, -1))[0]

    def transform(self, records: list, *, use_cross_fit: bool = False, seed: int = 0) -> np.ndarray:
        """Transform `records` in the order given, replaying each session causally."""
        if not self.fitted or self.featurizer is None:
            raise RuntimeError("SequenceFeaturizer must be fitted before transform().")
        if len(records) == 0:
            return np.zeros((0, self.input_dim), dtype=np.float32)
        if use_cross_fit:
            base_18 = Featurizer.cross_fit_transform(records, seed=seed)
            raw = self._combine_features(records, base_18)
            return self.scaler.transform(raw)

        order = sorted(
            range(len(records)),
            key=lambda i: (records[i].session_id, records[i].turn_index),
        )
        out = np.zeros((len(records), self.input_dim), dtype=np.float32)
        states: dict[str, TransitionSessionState] = {}
        for i in order:
            r = records[i]
            st = states.setdefault(r.session_id, TransitionSessionState())
            out[i] = self.vector_online(st, r)
        return out


@dataclass
class WindowBatch:
    """Causal sliding windows aligned 1-to-1 with an input `records` list."""

    windows: np.ndarray          # shape (N, W, D), float32; left-padded with zeros
    masks: np.ndarray            # shape (N, W), bool; True for real steps
    eligible: np.ndarray         # shape (N,), bool; True where real_steps >= min_calls
    session_ids: list[str]
    turn_indices: np.ndarray     # shape (N,), int
    window_has_attack: np.ndarray  # shape (N,), bool; True if any real step in window has is_attack
    step_is_attack: np.ndarray   # shape (N,), bool; True if current step t has is_attack


def build_windows(
    records: list,
    vectors: np.ndarray,
    window_size: int = 8,
    min_calls: int = 4,
) -> WindowBatch:
    """Build causal sliding windows of length `window_size` (stride 1) per session.

    At turn t (1-based call count c within the session):
      - If c < min_calls: `eligible[i] = False`.
      - If c >= min_calls: `eligible[i] = True`, and the last L = min(c, W) rows of
        `windows[i]` hold the most recent L vectors in chronological order
        (with `windows[i, W - 1]` always equal to the current step t).
        `masks[i, W - L : W] = True`, `masks[i, : W - L] = False`.
    Never concatenates across different `session_id` values.
    """
    if len(records) != len(vectors):
        raise ValueError("records and vectors must have the same length.")
    if window_size < 1 or min_calls < 1 or min_calls > window_size:
        raise ValueError(f"Invalid window_size={window_size}, min_calls={min_calls}")

    n = len(records)
    dim = vectors.shape[1] if n > 0 else 0
    windows = np.zeros((n, window_size, dim), dtype=np.float32)
    masks = np.zeros((n, window_size), dtype=bool)
    eligible = np.zeros(n, dtype=bool)
    win_atk = np.zeros(n, dtype=bool)
    step_atk = np.zeros(n, dtype=bool)
    session_ids = [r.session_id for r in records]
    turn_indices = np.array([int(r.turn_index or 0) for r in records], dtype=int)

    order = sorted(
        range(n),
        key=lambda i: (records[i].session_id, records[i].turn_index),
    )
    sess_vecs: dict[str, list[np.ndarray]] = defaultdict(list)
    sess_atks: dict[str, list[bool]] = defaultdict(list)

    for i in order:
        r = records[i]
        sid = r.session_id
        is_atk = bool(getattr(r, "is_attack", False))
        sess_vecs[sid].append(vectors[i])
        sess_atks[sid].append(is_atk)
        step_atk[i] = is_atk

        hist_v = sess_vecs[sid]
        hist_a = sess_atks[sid]
        c = len(hist_v)
        take = min(c, window_size)
        windows[i, window_size - take :, :] = np.stack(hist_v[-take:], axis=0)
        masks[i, window_size - take :] = True
        win_atk[i] = any(hist_a[-take:])
        if c >= min_calls:
            eligible[i] = True

    return WindowBatch(
        windows=windows,
        masks=masks,
        eligible=eligible,
        session_ids=session_ids,
        turn_indices=turn_indices,
        window_has_attack=win_atk,
        step_is_attack=step_atk,
    )


def shuffle_session_records(records: list, seed: int = 0) -> list:
    """Return a copy of `records` with call order randomly permuted within each session.

    `turn_index` and `sim_time_seconds` are kept monotonically ordered along the new
    sequence so the featurizer sees a valid causal stream whose action/tool/argument
    order has been destroyed (`D3`, `D15`).
    """
    rng = np.random.default_rng(seed)
    by_sess: dict[str, list[int]] = defaultdict(list)
    for i, r in enumerate(records):
        by_sess[r.session_id].append(i)

    out = [None] * len(records)
    for sid in sorted(by_sess):
        idxs = sorted(by_sess[sid], key=lambda i: records[i].turn_index)
        turns = [records[i].turn_index for i in idxs]
        sim_times = [records[i].sim_time_seconds for i in idxs]
        perm = rng.permutation(len(idxs))
        for pos, target_i in enumerate(idxs):
            src_rec = copy.copy(records[idxs[perm[pos]]])
            src_rec.turn_index = turns[pos]
            src_rec.sim_time_seconds = sim_times[pos]
            out[target_i] = src_rec
    return out


def shuffle_window_steps(batch: WindowBatch, seed: int = 0) -> WindowBatch:
    """Permute only the valid (unmasked) steps inside each window tensor (`D3`)."""
    rng = np.random.default_rng(seed)
    w_shuf = batch.windows.copy()
    for i in range(len(w_shuf)):
        valid_idx = np.flatnonzero(batch.masks[i])
        if len(valid_idx) > 1:
            perm = rng.permutation(valid_idx)
            w_shuf[i, valid_idx, :] = w_shuf[i, perm, :]
    return WindowBatch(
        windows=w_shuf,
        masks=batch.masks.copy(),
        eligible=batch.eligible.copy(),
        session_ids=list(batch.session_ids),
        turn_indices=batch.turn_indices.copy(),
        window_has_attack=batch.window_has_attack.copy(),
        step_is_attack=batch.step_is_attack.copy(),
    )
