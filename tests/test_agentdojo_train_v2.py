"""Tests for AgentDojo v2 native pre/post models and OnlineMonitor profile (`A4.0`)."""
from __future__ import annotations

import copy
import shutil

import pytest

from detection.agentdojo.evaluate import load_agentdojo_records
from detection.agentdojo.train_v2 import DEFAULT_AGENTDOJO_V2_DIR, train_agentdojo_v2_models
from detection.online import OnlineMonitor, PostScore, PreScore


def test_agentdojo_profile_loads_native_models_and_scores_calls():
    mon_sim = OnlineMonitor.load("models/v2", profile="simulator")
    mon_ad = OnlineMonitor.load("models/v2", profile="agentdojo")
    assert isinstance(mon_sim, OnlineMonitor)
    assert isinstance(mon_ad, OnlineMonitor)

    # Distinct profiles load their own fitted architectures
    assert mon_sim.fusion_calib.profile == "simulator"
    assert mon_sim.l2_pre.window_size == 8 and mon_sim.l2_pre.min_calls == 4
    assert mon_ad.fusion_calib.profile == "agentdojo"
    assert mon_ad.l2_pre.window_size == 4 and mon_ad.l2_pre.min_calls == 2

    # Score a real AgentDojo v2 trace through score_pre -> score_post
    recs = load_agentdojo_records("data/agentdojo/real_traces_v2.jsonl.gz")
    first_sid = recs[0].session_id
    sess = sorted([r for r in recs if r.session_id == first_sid], key=lambda r: r.turn_index)
    for idx, r in enumerate(sess, 1):
        prop = copy.deepcopy(r)
        prop.result_status = "PROPOSED"
        prop.rows_returned = None
        prop.bytes_returned = 0
        pre = mon_ad.score_pre(first_sid, prop)
        assert isinstance(pre, PreScore)
        assert pre.l1 is not None
        if idx < 2:
            assert pre.l2 is None
        else:
            assert pre.l2 is not None
        post = mon_ad.score_post(first_sid, r)
        assert isinstance(post, PostScore)
        assert post.l1 is not None and post.fused is not None
    mon_ad.end_session(first_sid)


def test_agentdojo_profile_missing_file_returns_none(tmp_path):
    assert OnlineMonitor.load(str(tmp_path), profile="agentdojo") is None

    # Copy 4 of 5 files -> still returns None
    sub = tmp_path / "agentdojo"
    sub.mkdir(parents=True)
    files = [
        "layer1_pre_iforest.joblib",
        "layer2_pre_lstm_ae.joblib",
        "layer1_post_iforest.joblib",
        "layer2_post_lstm_ae.joblib",
        "fusion_calib_agentdojo.joblib",
    ]
    for name in files[:-1]:
        shutil.copy2(DEFAULT_AGENTDOJO_V2_DIR / name, sub / name)
    assert OnlineMonitor.load(str(tmp_path), profile="agentdojo") is None

    shutil.copy2(DEFAULT_AGENTDOJO_V2_DIR / files[-1], sub / files[-1])
    mon = OnlineMonitor.load(str(tmp_path), profile="agentdojo")
    assert isinstance(mon, OnlineMonitor)
    assert mon.fusion_calib.profile == "agentdojo"


def test_train_v2_agentdojo_refuses_outside_models_v2():
    with pytest.raises(ValueError, match="models/v2"):
        train_agentdojo_v2_models(out_dir="models", verbose=False)
