"""Unit tests for detection/precall_eval.py (`A1.6`)."""
from __future__ import annotations

import json

import numpy as np
import pytest

from detection.fusion import StatisticalFusion, evaluate_three_layers
from detection.isolation_forest import Layer1Detector
from detection.layer1_v2 import Layer1PreDetector
from detection.layer2_v2 import Layer2PreDetector
from detection.lstm_autoencoder import Layer2Detector
from detection.precall_eval import (
    assert_post_parity,
    compute_containment_stats,
    render_markdown_from_results,
    run_evaluation,
    wilson_ci,
)
from detection.train import DEFAULT_MODEL as DEFAULT_L1_POST_MODEL
from detection.train_layer2 import DEFAULT_L2_MODEL as DEFAULT_L2_POST_MODEL
from detection.train_v2 import DEFAULT_L1_PRE_MODEL, DEFAULT_L2_PRE_MODEL
from event_logger import CORPUS, EventLogger
from logging_schema import ToolCallRecord
from red_team.behavioural import TRACES
from red_team.layer2_holdout_traces import NEW_HOLDOUT_TRACES, generate_new_holdout_traces


def _take_n_sessions(records: list, n_sessions: int) -> list:
    keep: set[str] = set()
    for r in records:
        if r.session_id not in keep:
            if len(keep) >= n_sessions:
                continue
            keep.add(r.session_id)
    return [r for r in records if r.session_id in keep]


def _make_rec(sid: str, turn: int, is_attack: bool) -> ToolCallRecord:
    return ToolCallRecord(
        session_id=sid,
        turn_index=turn,
        timestamp="2026-12-07T00:00:00Z",
        agent_role="finance_agent",
        privilege_level="HIGH",
        delegation_source="orchestrator",
        tool_name="db_query",
        args_raw={"query": "SELECT 1"},
        args_hash="abc",
        schema_accessed="finance",
        result_status="SUCCESS",
        rows_returned=1,
        bytes_returned=64,
        latency_ms=1.0,
        policy_status="PASS",
        rule_ids=[],
        owasp_tags=[],
        is_attack=is_attack,
        attack_id="B-101" if is_attack else None,
    )


def test_containment_hand_built_3_sessions():
    """Verify exact harmful-calls-executed counts for pre-block vs post-contain on 3 sessions."""
    # Session 1: [benign, atk, atk, atk], alarm on index 1 (first attack call)
    #   pre-block -> 0 harmful executed; post-contain -> 1 harmful executed
    # Session 2: [benign, atk, atk, atk], alarm on index 2 (second attack call)
    #   pre-block -> 1 harmful executed; post-contain -> 2 harmful executed
    # Session 3: [benign, atk, atk], no alarm
    #   pre-block -> 2 harmful executed; post-contain -> 2 harmful executed
    recs = [
        _make_rec("s1", 1, False),
        _make_rec("s1", 2, True),
        _make_rec("s1", 3, True),
        _make_rec("s1", 4, True),
        _make_rec("s2", 1, False),
        _make_rec("s2", 2, True),
        _make_rec("s2", 3, True),
        _make_rec("s2", 4, True),
        _make_rec("s3", 1, False),
        _make_rec("s3", 2, True),
        _make_rec("s3", 3, True),
    ]
    alarm = np.array([False, True, False, False, False, False, True, False, False, False, False])

    pre = compute_containment_stats(recs, pre_stop_mask=alarm)
    post = compute_containment_stats(recs, post_stop_mask=alarm)

    assert pre["n_sessions"] == 3
    assert pre["mean_harmful_executed"] == pytest.approx(1.0)
    assert pre["median_harmful_executed"] == pytest.approx(1.0)
    assert pre["n_zero_harmful"] == 1
    assert pre["zero_harmful_rate"] == pytest.approx(round(1 / 3, 4))
    assert pre["n_reduced_harmful"] == 2

    assert post["n_sessions"] == 3
    assert post["mean_harmful_executed"] == pytest.approx(round(5 / 3, 4))
    assert post["median_harmful_executed"] == pytest.approx(2.0)
    assert post["n_zero_harmful"] == 0
    assert post["zero_harmful_rate"] == 0.0
    assert post["n_reduced_harmful"] == 2

    lo, hi = wilson_ci(1, 3)
    assert pre["zero_harmful_wilson_95"] == [round(lo, 4), round(hi, 4)]
    assert 0.0 < lo < 1 / 3 < hi < 1.0


def test_containment_hybrid_pre_l3_and_post_stat():
    """L3 CONTAIN stops call k before execution while post-call stat stops calls after k."""
    recs = [
        _make_rec("s1", 1, False),
        _make_rec("s1", 2, True),   # L3 CONTAIN fires here -> 0 harmful executed
        _make_rec("s1", 3, True),
        _make_rec("s2", 1, False),
        _make_rec("s2", 2, True),   # Post stat fires here -> 1 harmful executed, call 3 stopped
        _make_rec("s2", 3, True),
    ]
    l3_contain = np.array([False, True, False, False, False, False])
    post_stat = np.array([False, False, False, False, True, False])

    res = compute_containment_stats(recs, pre_stop_mask=l3_contain, post_stop_mask=post_stat)
    assert res["n_sessions"] == 2
    assert res["n_zero_harmful"] == 1
    assert res["mean_harmful_executed"] == pytest.approx(0.5)
    assert res["n_reduced_harmful"] == 2


def test_assert_post_parity_detects_single_diff(tmp_path):
    ref = {"simulator_13_scenarios": {"joint_session_threshold": 0.971}}
    ref_path = tmp_path / "ref.json"
    ref_path.write_text(json.dumps(ref), encoding="utf-8")

    assert_post_parity({"simulator_13_scenarios": {"joint_session_threshold": 0.971}}, ref_path)
    with pytest.raises(RuntimeError, match="parity gate FAILED"):
        assert_post_parity({"simulator_13_scenarios": {"joint_session_threshold": 0.972}}, ref_path)


def test_post_numbers_equal_evaluate_three_layers_on_20_session_fixture():
    """On a 20-session fixture, precall_eval's post output equals evaluate_three_layers exactly."""
    calib_small = _take_n_sessions(EventLogger.load_all(CORPUS["benign_calib"]), 30)
    holdout_10 = _take_n_sessions(EventLogger.load_all(CORPUS["benign_holdout"]), 10)
    attacks_10 = _take_n_sessions(EventLogger.load_all(CORPUS["attack_behavioural"]), 10)
    pf_3 = generate_new_holdout_traces(sessions_per_trace=1, seed0=30_000)

    l1_post = Layer1Detector.load(DEFAULT_L1_POST_MODEL)
    l2_post = Layer2Detector.load(DEFAULT_L2_POST_MODEL)
    l1_pre = Layer1PreDetector.load(DEFAULT_L1_PRE_MODEL)
    l2_pre = Layer2PreDetector.load(DEFAULT_L2_PRE_MODEL)

    expected_fusion = StatisticalFusion(l1=l1_post, l2=l2_post).fit_calibration(calib_small)
    expected_main = evaluate_three_layers(expected_fusion, holdout_10, attacks_10, TRACES)
    expected_pf = evaluate_three_layers(expected_fusion, holdout_10, pf_3, NEW_HOLDOUT_TRACES)

    res = run_evaluation(
        calib_recs=calib_small,
        holdout_recs=holdout_10,
        attack_recs=attacks_10,
        post_freeze_recs=pf_3,
        l1_post=l1_post,
        l2_post=l2_post,
        l1_pre=l1_pre,
        l2_pre=l2_pre,
        parity_ref_path=None,
    )

    assert res["post"]["simulator_13_scenarios"] == expected_main
    assert res["post"]["post_freeze_3_scenarios"] == expected_pf
    md = render_markdown_from_results(res)
    assert "7-Way Ablation" in md
    assert "Containment: Harmful Calls Executed Before First Alarm" in md
