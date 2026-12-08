"""Unit tests for detection/agentdojo/evaluate_v2.py (`A2.5`)."""
from __future__ import annotations

import copy

import pytest

from detection.agentdojo.evaluate import (
    _build_native_splits,
    _build_workday_streams,
    _evaluate_view,
    load_agentdojo_records,
)
from detection.agentdojo.evaluate_v2 import (
    evaluate_agentdojo_v2,
    render_evaluate_v2_markdown,
)


def _sample_fixture_records() -> list:
    """Take a small balanced subset of the frozen v1 corpus (enough sessions in train/calib/holdout/attack)."""
    records = load_agentdojo_records("data/agentdojo/real_traces.jsonl.gz")
    native = _build_native_splits(records)

    def _take_sessions(recs: list, n_sess: int) -> list:
        keep: set[str] = set()
        for r in recs:
            if r.session_id not in keep:
                if len(keep) >= n_sess:
                    continue
                keep.add(r.session_id)
        return [copy.deepcopy(r) for r in recs if r.session_id in keep]

    # Pick enough benign banking sessions per split so 4-task workday streams form cleanly
    def _take_suite_sessions(recs: list, suite_role: str, n_sess: int) -> list:
        filtered = [r for r in recs if r.agent_role == suite_role]
        return _take_sessions(filtered, n_sess)

    subset = (
        _take_suite_sessions(native["train"], "banking_agent", 24)
        + _take_suite_sessions(native["calib"], "banking_agent", 12)
        + _take_suite_sessions(native["holdout"], "banking_agent", 12)
        + _take_suite_sessions(native["attack_hijacked"], "banking_agent", 12)
    )
    return subset


def test_v2_evaluator_equals_frozen_evaluator_on_old_labels():
    """On a small fixture with old labels, evaluate_agentdojo_v2 matches frozen _evaluate_view exactly."""
    fixture = _sample_fixture_records()

    # Frozen reference run
    native_ref = _build_native_splits(copy.deepcopy(fixture))
    streams_ref = _build_workday_streams(native_ref, tasks_per_session=4, seed=0)
    expected_native, _, _ = _evaluate_view(
        "native",
        native_ref["train"],
        native_ref["calib"],
        native_ref["holdout"],
        native_ref["attack_hijacked"],
        window_size=4,
        min_calls=2,
        seed=0,
    )
    expected_workday, _, _ = _evaluate_view(
        "workday",
        streams_ref["train"],
        streams_ref["calib"],
        streams_ref["holdout"],
        streams_ref["attack_hijacked"],
        window_size=8,
        min_calls=4,
        seed=0,
    )

    # v2 evaluator on the exact same fixture
    res = evaluate_agentdojo_v2(copy.deepcopy(fixture), seed=0, save_model_dir=None)

    for key in (
        "ablation_table",
        "threshold_free",
        "n_train_sessions",
        "n_calib_sessions",
        "n_holdout_sessions",
        "n_attack_sessions",
        "l2_only_strict_gain_over_l1",
    ):
        assert res["native_single_task_hijacked"][key] == expected_native[key]
        assert res["workday_stream_hijacked"][key] == expected_workday[key]

    md = render_evaluate_v2_markdown(res)
    assert "Primary View: Native Single-Task" in md
    assert "Secondary View: Workday Session Stream" in md


def test_evaluate_v2_refuses_saving_models_outside_models_v2(tmp_path):
    fixture = _sample_fixture_records()
    with pytest.raises(ValueError, match="models/v2"):
        evaluate_agentdojo_v2(fixture, seed=0, save_model_dir="models")
