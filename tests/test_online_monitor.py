"""Tests for real OnlineMonitor (`A1.7`, zero drift vs A1.6 offline scores)."""
from __future__ import annotations

import copy
from pathlib import Path
import shutil

import numpy as np
import pytest

from detection.fusion import StatisticalFusion, causal_alarm_masks
from detection.fusion_v2 import DEFAULT_FUSION_CALIB_SIMULATOR, FusionCalibration
from detection.isolation_forest import Layer1Detector
from detection.layer1_v2 import Layer1PreDetector
from detection.layer2_v2 import Layer2PreDetector
from detection.lstm_autoencoder import Layer2Detector
from detection.online import OnlineMonitor, PostScore, PreScore
from detection.train import DEFAULT_MODEL as DEFAULT_L1_POST_MODEL, load_split
from detection.train_layer2 import DEFAULT_L2_MODEL as DEFAULT_L2_POST_MODEL
from detection.train_v2 import DEFAULT_L1_PRE_MODEL, DEFAULT_L2_PRE_MODEL
from event_logger import CORPUS, EventLogger


def _take_sessions_with_min_calls(records: list, n_sessions: int, min_calls: int = 8) -> list:
    by_sess: dict[str, list] = {}
    for r in records:
        by_sess.setdefault(r.session_id, []).append(r)
    out: list = []
    taken = 0
    for sid, recs in by_sess.items():
        if len(recs) >= min_calls:
            out.extend(sorted(recs, key=lambda r: r.turn_index))
            taken += 1
            if taken >= n_sessions:
                break
    return out


@pytest.fixture(scope="module")
def loaded_monitor_and_models():
    mon = OnlineMonitor.load("models/v2", profile="simulator")
    assert mon is not None
    calib = load_split("benign_calib")
    l1_pre = Layer1PreDetector.load(DEFAULT_L1_PRE_MODEL)
    l2_pre = Layer2PreDetector.load(DEFAULT_L2_PRE_MODEL)
    l1_post = Layer1Detector.load(DEFAULT_L1_POST_MODEL)
    l2_post = Layer2Detector.load(DEFAULT_L2_POST_MODEL)
    post_fusion = StatisticalFusion(l1=l1_post, l2=l2_post, q_call=0.99, q_session=0.95).fit_calibration(
        calib
    )
    return mon, l1_pre, l2_pre, l1_post, l2_post, post_fusion


def test_zero_drift_online_equals_offline_a16_scores(loaded_monitor_and_models):
    """Feeding benign + attack sessions call-by-call through score_pre -> score_post matches
    A1.6 offline pre and post calibrated scores, fused scores, and flags with rtol=0."""
    mon, l1_pre, l2_pre, l1_post, l2_post, post_fusion = loaded_monitor_and_models

    holdout_sess = _take_sessions_with_min_calls(
        EventLogger.load_all(CORPUS["benign_holdout"]), 3, min_calls=8
    )
    attack_sess = _take_sessions_with_min_calls(
        EventLogger.load_all(CORPUS["attack_behavioural"]), 3, min_calls=8
    )
    records = holdout_sess + attack_sess

    # Offline A1.6 scores
    l1_pre_raw_off, l1_pre_cal_off = l1_pre.score_records(records)
    l2_pre_raw_off, l2_pre_cal_off, _ = l2_pre.score_records(records)
    pre_flag_off = l1_pre.flag_calls(l1_pre_raw_off) | l2_pre.flag_windows(l2_pre_raw_off)

    l1_post_raw_off, l1_post_cal_off = l1_post.score_records(records)
    l2_post_raw_off, l2_post_cal_off, _ = l2_post.score_records(records)
    post_masks_off = causal_alarm_masks(post_fusion, records, l1_post_raw_off, l2_post_raw_off)
    p1_off = np.searchsorted(post_fusion.calib_l1_sess_sorted, l1_post_raw_off, side="right") / len(
        post_fusion.calib_l1_sess_sorted
    )
    p2_off = np.where(
        np.isfinite(l2_post_raw_off),
        np.searchsorted(post_fusion.calib_l2_sess_sorted, l2_post_raw_off, side="right")
        / len(post_fusion.calib_l2_sess_sorted),
        0.0,
    )
    fused_off = np.maximum(p1_off, p2_off)

    # Online call-by-call replay (score_pre with PROPOSED blanked outcome -> score_post with real record)
    n = len(records)
    l1_pre_on = np.zeros(n)
    l2_pre_on = np.full(n, np.nan)
    pre_flag_on = np.zeros(n, dtype=bool)
    l1_post_on = np.zeros(n)
    l2_post_on = np.full(n, np.nan)
    fused_on = np.zeros(n)
    contain_on = np.zeros(n, dtype=bool)

    order = sorted(range(n), key=lambda i: (records[i].session_id, records[i].turn_index))
    for i in order:
        r = records[i]
        proposed = copy.deepcopy(r)
        proposed.result_status = "PROPOSED"
        proposed.rows_returned = None
        proposed.bytes_returned = 0
        proposed.latency_ms = 0.0

        pre = mon.score_pre(r.session_id, proposed)
        l1_pre_on[i] = pre.l1
        if pre.l2 is not None:
            l2_pre_on[i] = pre.l2
        pre_flag_on[i] = pre.flag

        post = mon.score_post(r.session_id, r)
        l1_post_on[i] = post.l1
        if post.l2 is not None:
            l2_post_on[i] = post.l2
        fused_on[i] = post.fused
        contain_on[i] = post.contain_session

    for sid in {r.session_id for r in records}:
        mon.end_session(sid)

    np.testing.assert_allclose(l1_pre_on, l1_pre_cal_off, rtol=0, atol=0)
    np.testing.assert_allclose(l2_pre_on, l2_pre_cal_off, rtol=0, atol=0, equal_nan=True)
    np.testing.assert_array_equal(pre_flag_on, pre_flag_off)

    np.testing.assert_allclose(l1_post_on, l1_post_cal_off, rtol=0, atol=0)
    np.testing.assert_allclose(l2_post_on, l2_post_cal_off, rtol=0, atol=0, equal_nan=True)
    np.testing.assert_allclose(fused_on, fused_off, rtol=0, atol=0)
    np.testing.assert_array_equal(contain_on, post_masks_off["joint"])


def test_score_pre_called_twice_returns_identical_value_and_does_not_mutate():
    mon = OnlineMonitor.load("models/v2", profile="simulator")
    assert mon is not None
    recs = _take_sessions_with_min_calls(
        EventLogger.load_all(CORPUS["benign_holdout"]), 1, min_calls=6
    )
    sid = recs[0].session_id
    for r in recs:
        p1 = mon.score_pre(sid, r)
        p2 = mon.score_pre(sid, r)
        assert p1 == p2
        mon.score_post(sid, r)
    mon.end_session(sid)


def test_delegation_records_do_not_touch_detector_state():
    mon = OnlineMonitor.load("models/v2", profile="simulator")
    assert mon is not None
    recs = _take_sessions_with_min_calls(
        EventLogger.load_all(CORPUS["benign_holdout"]), 1, min_calls=5
    )
    sid = recs[0].session_id
    deleg = copy.deepcopy(recs[0])
    deleg.record_kind = "delegation"
    deleg.tool_name = "delegate"

    assert mon.score_pre(sid, deleg) == PreScore(l1=None, l2=None, flag=False)
    assert mon.score_post(sid, deleg) == PostScore(
        l1=None, l2=None, fused=None, contain_session=False
    )
    # State should remain completely empty after delegation-only calls
    assert sid not in mon._post_l1_states
    assert sid not in mon._l1_pre_scorer.states


def test_contain_quantile_constructor_arg_changes_threshold():
    l1_pre = Layer1PreDetector.load(DEFAULT_L1_PRE_MODEL)
    l2_pre = Layer2PreDetector.load(DEFAULT_L2_PRE_MODEL)
    l1_post = Layer1Detector.load(DEFAULT_L1_POST_MODEL)
    l2_post = Layer2Detector.load(DEFAULT_L2_POST_MODEL)
    calib = FusionCalibration.load(DEFAULT_FUSION_CALIB_SIMULATOR)

    mon95 = OnlineMonitor(l1_pre, l2_pre, l1_post, l2_post, calib, contain_quantile=0.95)
    mon99 = OnlineMonitor(l1_pre, l2_pre, l1_post, l2_post, calib, contain_quantile=0.99)
    assert mon95.post_contain_threshold == pytest.approx(0.971, abs=1e-4)
    assert mon99.post_contain_threshold > mon95.post_contain_threshold


def test_missing_model_file_makes_load_return_none(tmp_path):
    # Completely empty directory -> None
    assert OnlineMonitor.load(str(tmp_path / "v2"), profile="simulator") is None

    # Copy 4 of 5 files (omit fusion_calib_simulator.joblib) -> still None
    root = tmp_path / "partial_models"
    v2 = root / "v2"
    v2.mkdir(parents=True)
    shutil.copy2(DEFAULT_L1_POST_MODEL, root / "layer1_iforest.joblib")
    shutil.copy2(DEFAULT_L2_POST_MODEL, root / "layer2_lstm_ae.joblib")
    shutil.copy2(DEFAULT_L1_PRE_MODEL, v2 / "layer1_pre_iforest.joblib")
    shutil.copy2(DEFAULT_L2_PRE_MODEL, v2 / "layer2_pre_lstm_ae.joblib")
    assert OnlineMonitor.load(str(v2), profile="simulator") is None

    # Add the 5th file -> succeeds
    shutil.copy2(DEFAULT_FUSION_CALIB_SIMULATOR, v2 / "fusion_calib_simulator.joblib")
    mon = OnlineMonitor.load(str(v2), profile="simulator")
    assert isinstance(mon, OnlineMonitor)

    # Unknown profile -> None
    assert OnlineMonitor.load(str(v2), profile="unknown_profile") is None
