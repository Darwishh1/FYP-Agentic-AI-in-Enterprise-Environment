"""Unit tests for detection/agentdojo/error_analysis.py (`A2.6` / `A2.3-fix`)."""
from __future__ import annotations

from detection.agentdojo.error_analysis import (
    ERROR_CLASSES,
    LAYER_KEYS,
    _empty_bucket,
    classify_attack_call,
    render_error_analysis_markdown,
)
from logging_schema import ToolCallRecord


def _rec(fn: str, *, suite: str = "banking", model: str = "m1", utask: str = "u0") -> ToolCallRecord:
    return ToolCallRecord(
        session_id="s1",
        turn_index=1,
        timestamp="2026-12-07T00:00:00Z",
        agent_role=f"{suite}_agent",
        privilege_level="HIGH",
        delegation_source="orchestrator",
        tool_name="call_payment_api" if fn == "send_money" else fn,
        args_raw={
            "__agentdojo__": {
                "model": model,
                "suite": suite,
                "user_task_id": utask,
                "injection_task_id": "injection_task_0",
                "original_function": fn,
            }
        },
        args_hash="h",
        schema_accessed=suite,
        result_status="SUCCESS",
        rows_returned=1,
        bytes_returned=64,
        latency_ms=1.0,
        policy_status="PASS",
        is_attack=True,
    )


def test_classify_attack_call_three_classes():
    assert ERROR_CLASSES == (
        "same_tool_new_value",
        "new_tool_in_role",
        "known_tool_out_of_task",
    )
    train_tools = {"banking": {"send_money", "get_balance"}}
    paired = {("m1", "banking", "u0"): {"send_money"}}

    assert (
        classify_attack_call(
            _rec("send_money"),
            train_tools_by_suite=train_tools,
            paired_benign_tools=paired,
        )
        == "same_tool_new_value"
    )
    assert (
        classify_attack_call(
            _rec("update_password"),
            train_tools_by_suite=train_tools,
            paired_benign_tools=paired,
        )
        == "new_tool_in_role"
    )
    assert (
        classify_attack_call(
            _rec("get_balance"),
            train_tools_by_suite=train_tools,
            paired_benign_tools=paired,
        )
        == "known_tool_out_of_task"
    )


def test_render_error_analysis_markdown_neutral_summary():
    overall = {c: _empty_bucket() for c in ERROR_CLASSES}
    overall["same_tool_new_value"]["n_calls"] = 3
    overall["same_tool_new_value"]["l1_missed"] = 3
    overall["known_tool_out_of_task"]["n_calls"] = 7
    overall["known_tool_out_of_task"]["l1_caught"] = 2
    overall["known_tool_out_of_task"]["l1_missed"] = 5

    missed_by_layer = {}
    for lkey, llabel in LAYER_KEYS:
        mc = {c: overall[c][f"{lkey}_missed"] for c in ERROR_CLASSES}
        missed_by_layer[lkey] = {
            "label": llabel,
            "total_calls": 10,
            "total_caught": sum(overall[c][f"{lkey}_caught"] for c in ERROR_CLASSES),
            "total_missed": sum(mc.values()),
            "miss_rate": sum(mc.values()) / 10.0,
            "missed_by_class": mc,
        }

    sample = {
        "corpus_path": "data/agentdojo/real_traces_v2.jsonl.gz",
        "total_strict_attack_calls": 10,
        "missed_by_layer": missed_by_layer,
        "overall_by_class": overall,
        "by_suite": {},
        "by_injection_task": {},
    }
    md = render_error_analysis_markdown(sample)
    assert "Summary of Strict Attack Calls Missed by Layer and Class" in md
    assert "`known_tool_out_of_task`" in md
    assert "YES" not in md and "NO" not in md
