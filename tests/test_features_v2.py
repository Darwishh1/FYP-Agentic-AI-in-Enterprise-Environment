"""Unit tests for PreCallFeaturizer (`A1.2`, Decision 0004)."""
from __future__ import annotations

import copy
from unittest.mock import patch

import numpy as np
import pytest

from detection.features import FEATURE_NAMES, Featurizer
from detection.features_v2 import (
    FEATURE_NAMES_PRE,
    LAGGED_INDICES,
    PRE_SAFE_INDICES,
    PreCallFeaturizer,
    PreSessionState,
)
from event_logger import CORPUS, EventLogger


def _load_first_n_sessions(corpus_name: str, n_sessions: int) -> list:
    records = EventLogger.load_all(CORPUS[corpus_name])
    seen: list[str] = []
    keep: set[str] = set()
    for r in records:
        if r.session_id not in keep:
            if len(seen) >= n_sessions:
                continue
            seen.append(r.session_id)
            keep.add(r.session_id)
    return [r for r in records if r.session_id in keep]


@pytest.fixture(scope="module")
def sample_records():
    train = _load_first_n_sessions("benign_train", 40)
    eval_recs = _load_first_n_sessions("benign_calib", 3)
    return train, eval_recs


def test_feature_names_shape_and_indices():
    assert len(FEATURE_NAMES_PRE) == len(FEATURE_NAMES) == 18
    assert len(PRE_SAFE_INDICES) == 14
    assert LAGGED_INDICES == (6, 7, 14, 16)
    for idx in PRE_SAFE_INDICES:
        assert FEATURE_NAMES_PRE[idx] == FEATURE_NAMES[idx]
    assert [FEATURE_NAMES_PRE[i] for i in LAGGED_INDICES] == [
        "prev_bytes_dev",
        "prev_rows_dev",
        "denied_frac_prev",
        "log_cum_bytes_prev",
    ]


def test_outcome_perturbation_invariance(sample_records):
    """Invariant 1: perturbing current call's outcome fields never changes its pre vector."""
    train, eval_recs = sample_records
    pre_fz = PreCallFeaturizer().fit(train)

    by_sess: dict[str, list] = {}
    for r in eval_recs:
        by_sess.setdefault(r.session_id, []).append(r)

    for sid, recs in by_sess.items():
        recs = sorted(recs, key=lambda r: r.turn_index)
        st = PreSessionState()
        for r in recs:
            v_orig = pre_fz.peek_vector(st, r)

            perturbed = copy.deepcopy(r)
            perturbed.result_status = "DENIED" if r.result_status != "DENIED" else "OK"
            perturbed.rows_returned = (r.rows_returned or 0) + 999_999
            perturbed.bytes_returned = (r.bytes_returned or 0) + 50_000_000
            perturbed.latency_ms = 98765.4321
            v_pert = pre_fz.peek_vector(st, perturbed)

            np.testing.assert_array_equal(v_orig, v_pert)

            # Advance state with original record
            v_commit = pre_fz.vector(st, r)
            np.testing.assert_array_equal(v_orig, v_commit)


def test_14_pre_safe_columns_equal_frozen_featurizer(sample_records):
    """Invariant 2: the 14 pre-safe columns equal frozen Featurizer columns exactly."""
    train, eval_recs = sample_records
    frozen_fz = Featurizer().fit(train)
    pre_fz = PreCallFeaturizer().fit(train)

    X_frozen = frozen_fz.transform(eval_recs)
    X_pre = pre_fz.transform(eval_recs)

    np.testing.assert_allclose(
        X_pre[:, list(PRE_SAFE_INDICES)],
        X_frozen[:, list(PRE_SAFE_INDICES)],
        rtol=0.0,
        atol=0.0,
    )


def test_lagged_columns_equal_previous_call_frozen_columns(sample_records):
    """Invariant 3: each lagged column at call k equals the frozen column at call k-1."""
    train, eval_recs = sample_records
    frozen_fz = Featurizer().fit(train)
    pre_fz = PreCallFeaturizer().fit(train)

    # Also test a session containing DENIED/ERROR outcomes explicitly
    recs_with_denial = copy.deepcopy(eval_recs)
    by_sess: dict[str, list[int]] = {}
    for i, r in enumerate(recs_with_denial):
        by_sess.setdefault(r.session_id, []).append(i)
    first_sid = next(iter(by_sess))
    ordered_first = sorted(by_sess[first_sid], key=lambda i: recs_with_denial[i].turn_index)
    if len(ordered_first) >= 2:
        recs_with_denial[ordered_first[0]].result_status = "DENIED"
        recs_with_denial[ordered_first[1]].result_status = "ERROR"

    X_frozen = frozen_fz.transform(recs_with_denial)
    X_pre = pre_fz.transform(recs_with_denial)

    for sid, idxs in by_sess.items():
        ordered = sorted(idxs, key=lambda i: recs_with_denial[i].turn_index)
        # Call 1 (pos 0): all 4 lagged columns are 0.0
        np.testing.assert_allclose(X_pre[ordered[0], list(LAGGED_INDICES)], 0.0, rtol=0.0, atol=0.0)
        # Call k (pos >= 1): lagged columns equal frozen columns at call k-1
        for pos in range(1, len(ordered)):
            cur_i = ordered[pos]
            prev_i = ordered[pos - 1]
            np.testing.assert_allclose(
                X_pre[cur_i, list(LAGGED_INDICES)],
                X_frozen[prev_i, list(LAGGED_INDICES)],
                rtol=0.0,
                atol=0.0,
            )


def test_offline_transform_equals_online_loop(sample_records):
    """Invariant 4: offline transform() equals a call-by-call online loop on 3 benign sessions."""
    train, eval_recs = sample_records
    pre_fz = PreCallFeaturizer().fit(train)

    X_offline = pre_fz.transform(eval_recs)

    # Online call-by-call replay in chronological order per session
    states: dict[str, PreSessionState] = {}
    order = sorted(
        range(len(eval_recs)),
        key=lambda i: (eval_recs[i].session_id, eval_recs[i].turn_index),
    )
    X_online = np.zeros_like(X_offline)
    for i in order:
        r = eval_recs[i]
        st = states.setdefault(r.session_id, PreSessionState())
        X_online[i] = pre_fz.vector(st, r)

    np.testing.assert_allclose(X_offline, X_online, rtol=0.0, atol=0.0)


def test_cross_fit_never_splits_session_and_uses_precall(sample_records):
    """Invariant 5: cross-fit folds never split a session and instantiate PreCallFeaturizer."""
    train, _ = sample_records
    fold_fit_sessions: list[set[str]] = []
    fold_val_sessions: list[set[str]] = []

    orig_fit = PreCallFeaturizer.fit
    orig_transform = PreCallFeaturizer.transform

    def spy_fit(self, records):
        assert isinstance(self, PreCallFeaturizer)
        fold_fit_sessions.append({r.session_id for r in records})
        return orig_fit(self, records)

    def spy_transform(self, records):
        assert isinstance(self, PreCallFeaturizer)
        fold_val_sessions.append({r.session_id for r in records})
        return orig_transform(self, records)

    with patch.object(PreCallFeaturizer, "fit", spy_fit), patch.object(
        PreCallFeaturizer, "transform", spy_transform
    ):
        X_oof = PreCallFeaturizer.cross_fit_transform(train, k=5, seed=0)

    assert X_oof.shape == (len(train), len(FEATURE_NAMES_PRE))
    assert len(fold_fit_sessions) == len(fold_val_sessions) >= 1
    seen_val: set[str] = set()
    for fit_s, val_s in zip(fold_fit_sessions, fold_val_sessions):
        assert fit_s.isdisjoint(val_s), "A session leaked between fit and transform in a fold"
        assert seen_val.isdisjoint(val_s), "A session appeared in more than one validation fold"
        seen_val |= val_s
    assert seen_val == {r.session_id for r in train}
