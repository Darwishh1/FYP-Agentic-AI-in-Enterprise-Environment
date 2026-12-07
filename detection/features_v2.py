"""Pre-call Layer 1 feature extraction (`reports/decisions/0004-precall-split.md`).

Subclasses the frozen `detection.features.Featurizer` and `SessionState` without
modifying `detection/features.py`. Every pre-call feature vector is a strictly
causal function of the proposed call's inputs plus the completed outcomes of
strictly earlier calls (`1 .. k-1`) in the same session:

  - 14 pre-safe features: identical to frozen `Featurizer` on the same records.
  - 4 lagged outcome features (indices 6, 7, 14, 16):
      6:  prev_bytes_dev      (previous call's bytes_dev; 0.0 on call 1)
      7:  prev_rows_dev       (previous call's rows_dev; 0.0 on call 1)
      14: denied_frac_prev    (prior sandbox denial fraction; 0.0 on call 1)
      16: log_cum_bytes_prev  (log1p cumulative bytes before this call; 0.0 on call 1)

Perturbing the current record's outcome fields (`result_status`, `rows_returned`,
`bytes_returned`, `latency_ms`) therefore never changes its pre-call vector.
"""
from __future__ import annotations

from collections import Counter
import copy
from dataclasses import dataclass
import math

import numpy as np

from detection.features import (
    FEATURE_NAMES,
    WINDOW_SECONDS,
    Featurizer,
    SessionState,
    _amount,
    _text_len,
)

LAGGED_INDICES = (6, 7, 14, 16)
PRE_SAFE_INDICES = tuple(i for i in range(len(FEATURE_NAMES)) if i not in LAGGED_INDICES)

FEATURE_NAMES_PRE = [
    "tool_surprise",       # 0  -log P(tool | role)
    "schema_surprise",     # 1  -log P(schema | role), db_query only
    "hour_surprise",       # 2  -log P(sim_hour | role)
    "target_surprise",     # 3  -log P(target | role, tool)
    "payee_surprise",      # 4  -log P(payee is new | role)
    "rarity_dev",          # 5  robust z of summed surprises vs role
    "prev_bytes_dev",      # 6  lagged bytes_dev from call k-1 (0.0 on call 1)
    "prev_rows_dev",       # 7  lagged rows_dev from call k-1 (0.0 on call 1)
    "amount_dev",          # 8  log payment amount, robust z vs role
    "args_len_dev",        # 9  log free-text length, robust z vs (role, tool)
    "win_calls",           # 10 calls in this session in the last 60 sim-seconds
    "win_same_tool",       # 11 same-tool calls in the last 60 sim-seconds
    "unique_tool_ratio",   # 12 distinct tools / calls, last 10 calls
    "seq_entropy",         # 13 Shannon entropy of tool names, last 10 calls
    "denied_frac_prev",    # 14 share of calls 1..k-1 refused by sandbox (0.0 on call 1)
    "delegation_depth",    # 15 delegation depth
    "log_cum_bytes_prev",  # 16 log1p(cumulative bytes returned in calls 1..k-1)
    "log_turn",            # 17 log1p(turn_index or call count)
]


@dataclass
class PreSessionState(SessionState):
    """Per-session online state for `PreCallFeaturizer`.

    Extends frozen `SessionState` with the previous call's outcome deviations so
    the pre-call vector at call `k` sees only outcomes from calls `1 .. k-1`.
    """

    prev_bytes_dev: float = 0.0
    prev_rows_dev: float = 0.0


class PreCallFeaturizer(Featurizer):
    """Pre-call featurizer (Decision 0004): 14 pre-safe + 4 lagged outcome features."""

    def vector(self, state: PreSessionState, r) -> np.ndarray:
        """Build pre-call feature vector for `r`, then commit `r`'s outcome to `state`.

        Order of operations (critical for pre-call invariance):
          1. Capture prior-call outcome features (`prev_bytes_dev`, `prev_rows_dev`,
             `denied_frac_prev`, `log_cum_bytes_prev`) BEFORE reading `r`'s outcomes.
          2. Update pre-call trajectory accumulators (`calls`, `tools`, `times`) and
             assemble the 18-D pre-call vector.
          3. Commit `r`'s outcome fields (`result_status`, `bytes_returned`,
             `rows_returned`) into `state` for call `k+1`.
        """
        if not isinstance(state, PreSessionState):
            raise TypeError(
                f"PreCallFeaturizer.vector expects PreSessionState, got {type(state).__name__}"
            )

        role, tool, args = r.agent_role, r.tool_name, (r.args_raw or {})
        prev_calls = state.calls
        t_now = float(r.sim_time_seconds if r.sim_time_seconds is not None else prev_calls * 2.0)

        # 1. Lagged outcome features from calls 1 .. k-1 only (0.0 on call 1)
        prev_bytes_dev = state.prev_bytes_dev if prev_calls > 0 else 0.0
        prev_rows_dev = state.prev_rows_dev if prev_calls > 0 else 0.0
        denied_frac_prev = (state.denied / prev_calls) if prev_calls > 0 else 0.0
        log_cum_bytes_prev = math.log1p(state.cum_bytes) if prev_calls > 0 else 0.0

        # 2. Pre-call trajectory state (matches frozen Featurizer exactly)
        state.calls += 1
        state.tools.append(tool)
        state.times.append((t_now, tool))
        while state.times and state.times[0][0] <= t_now - WINDOW_SECONDS:
            state.times.popleft()

        tool_counts = Counter(state.tools)
        n_hist = len(state.tools)
        entropy = -sum((c / n_hist) * math.log2(c / n_hist) for c in tool_counts.values())

        amount = _amount(tool, args)
        key = (role, tool)
        surprises = self._surprises(r)

        vec = np.array(
            [
                *surprises,
                self.rarity.z(role, sum(surprises)),
                prev_bytes_dev,
                prev_rows_dev,
                self.amount.z(role, math.log1p(max(amount, 0.0))) if amount is not None else 0.0,
                self.textlen.z(key, _text_len(tool, args)),
                float(len(state.times)),
                float(sum(1 for _, tl in state.times if tl == tool)),
                len(tool_counts) / n_hist,
                entropy,
                denied_frac_prev,
                float(r.delegation_depth or 0),
                log_cum_bytes_prev,
                math.log1p(r.turn_index or state.calls),
            ],
            dtype=float,
        )

        # 3. Commit current call's outcome for call k+1
        if r.result_status in ("DENIED", "ERROR"):
            state.denied += 1
        state.cum_bytes += int(r.bytes_returned or 0)
        state.prev_bytes_dev = float(
            self.bytes.z(key, math.log1p(max(int(r.bytes_returned or 0), 0)))
        )
        state.prev_rows_dev = float(
            self.rows.z(key, math.log1p(max(int(r.rows_returned or 0), 0)))
        )
        return vec

    def peek_vector(self, state: PreSessionState, r) -> np.ndarray:
        """Compute the pre-call vector for proposed call `r` without mutating `state`."""
        return self.vector(copy.deepcopy(state), r)

    def transform(self, records) -> np.ndarray:
        """Vectors for `records`, replaying each session causally via `PreSessionState`."""
        order = sorted(
            range(len(records)),
            key=lambda i: (records[i].session_id, records[i].turn_index),
        )
        out = np.zeros((len(records), len(FEATURE_NAMES_PRE)), dtype=float)
        states: dict[str, PreSessionState] = {}
        for i in order:
            r = records[i]
            out[i] = self.vector(states.setdefault(r.session_id, PreSessionState()), r)
        return out

    @classmethod
    def cross_fit_transform(cls, records, k: int = 5, seed: int = 0) -> np.ndarray:
        """Out-of-fold vectors for training records using `cls` (sessions never split)."""
        rng = np.random.default_rng(seed)
        sessions = sorted({r.session_id for r in records})
        fold_of = {s: int(f) for s, f in zip(sessions, rng.integers(0, k, len(sessions)))}
        out = np.zeros((len(records), len(FEATURE_NAMES_PRE)), dtype=float)
        for f in range(k):
            fit_recs = [r for r in records if fold_of[r.session_id] != f]
            idx = [i for i, r in enumerate(records) if fold_of[r.session_id] == f]
            if not idx:
                continue
            fz = cls().fit(fit_recs)
            out[idx] = fz.transform([records[i] for i in idx])
        return out
