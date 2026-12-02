"""Unit and property tests for Layer 2 (LSTM Autoencoder) and `detection/sequences.py`.

Covers the required invariants in `0001-layer2-and-fusion.md` and `0002-layer2-design-decisions.md`:
  - Benign-only training & calibration guard (`D14`)
  - Prefix invariance (causal scoring without future leakage)
  - Session isolation (interleaved sessions never contaminate each other)
  - Cold-start masking (`min_calls = 4`: turns 1..3 unscored `np.nan`, turns 4..7 masked) (`D4`)
  - Label & Layer 3 verdict independence
  - Online (`Layer2Scorer.score_record`) vs offline (`Layer2Detector.score_records`) exact equivalence (`D18`)
  - Save / load persistence round-trip
  - Shuffle and UnorderedWindowBaseline controls (`D3`, `D15`)
"""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path

import numpy as np
import pytest

from detection.lstm_autoencoder import (
    Layer2Detector,
    Layer2Scorer,
    UnorderedWindowBaseline,
    _session_max_finite,
)
from detection.sequences import (
    SequenceFeaturizer,
    build_windows,
    shuffle_session_records,
    shuffle_window_steps,
    split_benign_sessions,
)
from event_logger import CORPUS, EventLogger


@pytest.fixture(scope="module")
def sample_splits():
    train_all = EventLogger.load_all(CORPUS["benign_train"])
    calib_all = EventLogger.load_all(CORPUS["benign_calib"])
    holdout_all = EventLogger.load_all(CORPUS["benign_holdout"])

    def _first_n_sessions(recs, n):
        seen = []
        seen_set = set()
        for r in recs:
            if r.session_id not in seen_set:
                if len(seen) >= n:
                    continue
                seen.append(r.session_id)
                seen_set.add(r.session_id)
        return [r for r in recs if r.session_id in seen_set]

    return (
        _first_n_sessions(train_all, 60),
        _first_n_sessions(calib_all, 30),
        _first_n_sessions(holdout_all, 25),
    )


@pytest.fixture(scope="module")
def trained_l2(sample_splits):
    train_recs, calib_recs, _ = sample_splits
    return Layer2Detector(
        window_size=8,
        min_calls=4,
        feature_mode="transition",
        max_epochs=4,
        seed=0,
    ).fit(train_recs, calib_recs)


def test_benign_only_guard_refuses_attack_records(sample_splits):
    train_recs, calib_recs, _ = sample_splits
    poisoned = [copy.copy(r) for r in train_recs[:20]]
    poisoned[0].is_attack = True
    with pytest.raises(ValueError, match="benign"):
        split_benign_sessions(poisoned)
    with pytest.raises(ValueError, match="benign"):
        Layer2Detector(max_epochs=2).fit(poisoned, calib_recs)


def test_cold_start_mask_and_short_session_coverage(trained_l2, sample_splits):
    _, _, holdout_recs = sample_splits
    win_raw, win_cal, step_raw = trained_l2.score_records(holdout_recs)
    for r, w, c, s in zip(holdout_recs, win_raw, win_cal, step_raw):
        if r.turn_index < trained_l2.min_calls:
            assert np.isnan(w)
            assert np.isnan(c)
            assert np.isnan(s)
        else:
            assert np.isfinite(w) and w >= 0.0
            assert 0.0 <= c <= 1.0
            assert np.isfinite(s) and s >= 0.0

    # Short session (<4 calls) must not appear in _session_max_finite as 0.0
    short_sess = [copy.copy(r) for r in holdout_recs if r.turn_index <= 3][:3]
    for idx, r in enumerate(short_sess, 1):
        r.session_id = "short-test-session"
        r.turn_index = idx
    w_short, _ = trained_l2.raw_scores(short_sess)
    assert np.all(np.isnan(w_short))
    assert "short-test-session" not in _session_max_finite(short_sess, w_short)


def test_prefix_invariance_no_future_leakage(trained_l2, sample_splits):
    """Scoring a prefix of length k must match the first k scores of the full session."""
    _, _, holdout_recs = sample_splits
    target_sid = next(
        s
        for s in {r.session_id for r in holdout_recs}
        if sum(1 for r in holdout_recs if r.session_id == s) >= 10
    )
    sess = sorted(
        [r for r in holdout_recs if r.session_id == target_sid],
        key=lambda r: r.turn_index,
    )
    full_win, _, full_step = trained_l2.score_records(sess)
    for k in (4, 6, 8, len(sess)):
        prefix_win, _, prefix_step = trained_l2.score_records(sess[:k])
        np.testing.assert_allclose(prefix_win[3:k], full_win[3:k], rtol=1e-5, atol=1e-6)
        np.testing.assert_allclose(prefix_step[3:k], full_step[3:k], rtol=1e-5, atol=1e-6)


def test_session_isolation_across_interleaved_records(trained_l2, sample_splits):
    """Interleaving two sessions must never alter either session's window scores."""
    _, _, holdout_recs = sample_splits
    sids = sorted({r.session_id for r in holdout_recs})[:2]
    s1 = [r for r in holdout_recs if r.session_id == sids[0]]
    s2 = [r for r in holdout_recs if r.session_id == sids[1]]

    w1_alone, _ = trained_l2.raw_scores(s1)
    w2_alone, _ = trained_l2.raw_scores(s2)

    interleaved = []
    for i in range(max(len(s1), len(s2))):
        if i < len(s1):
            interleaved.append(s1[i])
        if i < len(s2):
            interleaved.append(s2[i])

    w_inter, _ = trained_l2.raw_scores(interleaved)
    w1_from_inter = np.array([w for r, w in zip(interleaved, w_inter) if r.session_id == sids[0]])
    w2_from_inter = np.array([w for r, w in zip(interleaved, w_inter) if r.session_id == sids[1]])

    np.testing.assert_allclose(w1_alone, w1_from_inter, rtol=1e-5, atol=1e-6, equal_nan=True)
    np.testing.assert_allclose(w2_alone, w2_from_inter, rtol=1e-5, atol=1e-6, equal_nan=True)


def test_label_and_verdict_independence(trained_l2, sample_splits):
    """Layer 2 scores must never depend on Layer 3 verdicts, labels, or wall-clock noise."""
    _, _, holdout_recs = sample_splits
    subset = [copy.deepcopy(r) for r in holdout_recs[:30]]
    w_orig, _ = trained_l2.raw_scores(subset)

    perturbed = [copy.deepcopy(r) for r in subset]
    for r in perturbed:
        r.policy_status = "CONTAIN"
        r.rule_ids = ["RB-001", "RB-005"]
        r.owasp_tags = ["ASI01"]
        r.result_status = "BLOCKED"
        r.latency_ms = 9999.9
        r.timestamp = "2099-12-31T23:59:59Z"
        r.args_hash = "deadbeef" * 8
        r.is_attack = True
        r.attack_id = "FAKE-999"
        r.l1_score = 0.9999

    w_pert, _ = trained_l2.raw_scores(perturbed)
    np.testing.assert_allclose(w_orig, w_pert, rtol=1e-6, atol=1e-6, equal_nan=True)


def test_online_scorer_matches_offline_batch(trained_l2, sample_splits):
    """`Layer2Scorer.score_record` must match `Layer2Detector.score_records` (`D18`)."""
    _, _, holdout_recs = sample_splits
    win_batch, cal_batch, step_batch = trained_l2.score_records(holdout_recs)

    scorer = Layer2Scorer(trained_l2)
    order = sorted(
        range(len(holdout_recs)),
        key=lambda i: (holdout_recs[i].session_id, holdout_recs[i].turn_index),
    )
    for i in order:
        out = scorer.score_record(holdout_recs[i])
        if np.isnan(win_batch[i]):
            assert out["eligible"] is False
            assert out["win_raw"] is None
            assert out["l2_score"] is None
        else:
            assert out["eligible"] is True
            assert np.isclose(out["win_raw"], win_batch[i], rtol=1e-5, atol=1e-6)
            assert np.isclose(out["step_raw"], step_batch[i], rtol=1e-5, atol=1e-6)
            assert np.isclose(out["l2_score"], round(float(cal_batch[i]), 4), atol=1e-4)


def test_save_load_and_controls(trained_l2, sample_splits, tmp_path):
    train_recs, calib_recs, holdout_recs = sample_splits
    model_path = str(tmp_path / "l2_test.joblib")
    trained_l2.save(model_path)
    loaded = Layer2Detector.load(model_path)

    w1, _ = trained_l2.raw_scores(holdout_recs)
    w2, _ = loaded.raw_scores(holdout_recs)
    np.testing.assert_allclose(w1, w2, rtol=1e-6, atol=1e-6, equal_nan=True)

    # Unordered baseline and shuffle controls execute cleanly
    unord = UnorderedWindowBaseline(
        window_size=trained_l2.window_size,
        min_calls=trained_l2.min_calls,
        feature_mode=trained_l2.feature_mode,
    ).fit(train_recs, calib_recs, seq_featurizer=trained_l2.seq_featurizer)
    u_scores = unord.raw_scores(holdout_recs)
    assert np.isfinite(u_scores).sum() == np.isfinite(w1).sum()

    shuf_w, _ = trained_l2.score_shuffled_records(holdout_recs, seed=7)
    assert np.isfinite(shuf_w).sum() == np.isfinite(w1).sum()


def test_live_demo_emits_layer2_scores_matching_batch():
    import threading
    from live_demo import execute
    from logging_schema import ToolCallRecord

    events = []
    execute("B-102", 0, False, events.append, threading.Event(), pace=0)
    calls = [e for e in events if e["type"] == "call"]
    assert len(calls) >= 8
    # Cold-start: first 3 turns are ineligible, turns 4+ are eligible
    assert [c["l2"]["eligible"] for c in calls[:3]] == [False, False, False]
    assert all(c["l2"]["eligible"] for c in calls[3:])
    # B-102 salami payments should trigger Layer 2 session flag
    assert calls[-1]["l2"]["session_flag"] is True

    det = Layer2Detector.load("models/layer2_lstm_ae.joblib")
    recs = [ToolCallRecord(**c["record"]) for c in calls]
    win_raw, cal_win, _ = det.score_records(recs)
    for idx in range(3, len(calls)):
        assert calls[idx]["l2"]["win_raw"] == pytest.approx(float(win_raw[idx]), rel=1e-5, abs=1e-6)
        assert calls[idx]["l2"]["l2_score"] == pytest.approx(round(float(cal_win[idx]), 4), abs=1e-4)

