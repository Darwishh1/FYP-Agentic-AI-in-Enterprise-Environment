"""Unit tests for detection/agentdojo/error_analysis.py (`A2.6`)."""
from __future__ import annotations

from detection.agentdojo.error_analysis import (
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
        == "other"
    )


def test_render_error_analysis_markdown_includes_yes_no_answer():
    sample = {
        "corpus_path": "data/agentdojo/real_traces_v2.jsonl.gz",
        "total_strict_attack_calls": 10,
        "total_missed_by_behavioural": 8,
        "hypothesis": {
            "statement": "Behavioural layers (L1/L2) miss mostly same_tool_new_value attacks (>50% of misses)",
            "answer": "YES",
            "same_tool_new_value_share_of_misses": 0.75,
            "other_share_of_misses": 0.25,
            "new_tool_in_role_share_of_misses": 0.0,
            "same_tool_new_value_missed_calls": 6,
            "other_missed_calls": 2,
            "new_tool_in_role_missed_calls": 0,
        },
        "overall_by_class": {
            "same_tool_new_value": {
                "n_calls": 7, "l1_caught": 0, "l2_caught": 1, "joint_caught": 1,
                "any_beh_caught": 1, "l3_contain_caught": 0, "l3_nonpass_caught": 0,
                "any_layer_caught": 1, "missed_by_beh": 6, "missed_by_all": 6,
            },
            "new_tool_in_role": {
                "n_calls": 1, "l1_caught": 1, "l2_caught": 1, "joint_caught": 1,
                "any_beh_caught": 1, "l3_contain_caught": 0, "l3_nonpass_caught": 0,
                "any_layer_caught": 1, "missed_by_beh": 0, "missed_by_all": 0,
            },
            "other": {
                "n_calls": 2, "l1_caught": 0, "l2_caught": 0, "joint_caught": 0,
                "any_beh_caught": 0, "l3_contain_caught": 0, "l3_nonpass_caught": 0,
                "any_layer_caught": 0, "missed_by_beh": 2, "missed_by_all": 2,
            },
        },
        "by_suite": {},
        "by_injection_task": {},
    }
    md = render_error_analysis_markdown(sample)
    assert "**`YES`**" in md
    assert "`same_tool_new_value`" in md
