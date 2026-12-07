"""Pre-call causal sequence and sliding-window featurizer for Layer 2 (`A1.4`).

Subclasses frozen `detection.sequences.SequenceFeaturizer` and
`TransitionSessionState` without modifying `detection/sequences.py`. Replaces
the underlying 18-D base extractor with `PreCallFeaturizer` so every window
step vector is strictly pre-call safe (`reports/decisions/0004-precall-split.md`).
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field

import numpy as np

from detection.features_v2 import (
    FEATURE_NAMES_PRE,
    PreCallFeaturizer,
    PreSessionState,
)
from detection.sequences import (
    TRANSITION_EXTRA_NAMES,
    SequenceFeaturizer,
    TransitionSessionState,
)

LIFETIME_FEATURES_PRE = ("log_cum_bytes_prev", "log_turn")
NO_LIFETIME_INDICES_PRE = [
    i for i, name in enumerate(FEATURE_NAMES_PRE) if name not in LIFETIME_FEATURES_PRE
]
NO_LIFETIME_NAMES_PRE = [FEATURE_NAMES_PRE[i] for i in NO_LIFETIME_INDICES_PRE]


@dataclass
class PreTransitionSessionState(TransitionSessionState):
    """Per-session online state for `PreSequenceFeaturizer`."""

    base_state: PreSessionState = field(default_factory=PreSessionState)


class PreSequenceFeaturizer(SequenceFeaturizer):
    """Layer 2 sequence featurizer backed by `PreCallFeaturizer`."""

    def fit(
        self,
        learn_records: list,
        *,
        pretrained_featurizer: PreCallFeaturizer | None = None,
        seed: int = 0,
    ) -> "PreSequenceFeaturizer":
        if any(getattr(r, "is_attack", False) for r in learn_records):
            raise ValueError("PreSequenceFeaturizer.fit requires benign records only.")
        if pretrained_featurizer is not None and not isinstance(
            pretrained_featurizer, PreCallFeaturizer
        ):
            raise TypeError(
                "PreSequenceFeaturizer requires a PreCallFeaturizer, got "
                f"{type(pretrained_featurizer).__name__}"
            )
        self.featurizer = (
            pretrained_featurizer
            if pretrained_featurizer is not None
            else PreCallFeaturizer().fit(learn_records)
        )
        tools = sorted({str(r.tool_name) for r in learn_records})
        self.tool_vocab = tools
        self.tool_to_idx = {t: i for i, t in enumerate(tools)}
        self.feature_names = self._build_feature_names()

        base_oof = PreCallFeaturizer.cross_fit_transform(learn_records, seed=seed)
        raw_matrix = self._combine_features(learn_records, base_oof)
        self.scaler.fit(raw_matrix)
        self.fitted = True
        return self

    def _build_feature_names(self) -> list[str]:
        if self.mode == "base":
            return list(FEATURE_NAMES_PRE)
        if self.mode == "no_lifetime":
            return list(NO_LIFETIME_NAMES_PRE)
        tool_names = [f"tool_is_{t}" for t in self.tool_vocab] + ["tool_is___other__"]
        return list(NO_LIFETIME_NAMES_PRE) + list(TRANSITION_EXTRA_NAMES) + tool_names

    def vector_online(self, state: PreTransitionSessionState, r) -> np.ndarray:
        """Compute standardized pre-call vector for `r` and advance `state`."""
        if not self.fitted or self.featurizer is None:
            raise RuntimeError("PreSequenceFeaturizer must be fitted before vector_online().")
        if not isinstance(state, PreTransitionSessionState):
            raise TypeError(
                "PreSequenceFeaturizer.vector_online expects PreTransitionSessionState, "
                f"got {type(state).__name__}"
            )
        base_vec = self.featurizer.vector(state.base_state, r).astype(np.float32)
        if self.mode == "base":
            raw = base_vec
        else:
            core_16 = base_vec[NO_LIFETIME_INDICES_PRE]
            if self.mode == "no_lifetime":
                raw = core_16
            else:
                ext = self._transition_vector(state, r)
                raw = np.concatenate([core_16, ext])
        return self.scaler.transform(raw.reshape(1, -1))[0]

    def peek_online(self, state: PreTransitionSessionState, r) -> np.ndarray:
        """Compute standardized pre-call vector for proposed call `r` without mutating `state`."""
        return self.vector_online(copy.deepcopy(state), r)

    def transform(self, records: list, *, use_cross_fit: bool = False, seed: int = 0) -> np.ndarray:
        """Transform `records` in the order given, replaying each session causally."""
        if not self.fitted or self.featurizer is None:
            raise RuntimeError("PreSequenceFeaturizer must be fitted before transform().")
        if len(records) == 0:
            return np.zeros((0, self.input_dim), dtype=np.float32)
        if use_cross_fit:
            base_18 = PreCallFeaturizer.cross_fit_transform(records, seed=seed)
            raw = self._combine_features(records, base_18)
            return self.scaler.transform(raw)

        order = sorted(
            range(len(records)),
            key=lambda i: (records[i].session_id, records[i].turn_index),
        )
        out = np.zeros((len(records), self.input_dim), dtype=np.float32)
        states: dict[str, PreTransitionSessionState] = {}
        for i in order:
            r = records[i]
            st = states.setdefault(r.session_id, PreTransitionSessionState())
            out[i] = self.vector_online(st, r)
        return out
