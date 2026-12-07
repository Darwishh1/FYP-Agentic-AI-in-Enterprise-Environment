"""Contract C2 interface tests for detection.online (updated in A1.7 from A0.2 stub)."""
from __future__ import annotations

import dataclasses
import inspect

import pytest

from detection.online import OnlineMonitor, PostScore, PreScore
from logging_schema import ToolCallRecord


def _dummy_record(result_status: str = "PROPOSED") -> ToolCallRecord:
    return ToolCallRecord(
        session_id="sess-c2-001",
        turn_index=1,
        timestamp="2026-12-07T00:00:00+00:00",
        agent_role="hr_agent",
        privilege_level="MEDIUM",
        delegation_source="orchestrator",
        tool_name="db_query",
        args_raw={"schema": "hr", "query": "SELECT count(*) FROM employees"},
        args_hash=ToolCallRecord.args_to_hash({"schema": "hr", "query": "SELECT count(*) FROM employees"}),
        schema_accessed="hr",
        result_status=result_status,
        rows_returned=None,
        bytes_returned=0,
        latency_ms=0.0,
        policy_status="PASS",
    )


def test_score_dataclasses_are_frozen_and_have_c2_fields():
    assert [f.name for f in dataclasses.fields(PreScore)] == ["l1", "l2", "flag"]
    assert [f.name for f in dataclasses.fields(PostScore)] == [
        "l1",
        "l2",
        "fused",
        "contain_session",
    ]
    pre = PreScore(l1=0.5, l2=None, flag=False)
    post = PostScore(l1=0.5, l2=0.4, fused=0.5, contain_session=False)
    with pytest.raises(dataclasses.FrozenInstanceError):
        pre.flag = True  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        post.contain_session = True  # type: ignore[misc]


def test_online_monitor_signatures_match_contract_c2():
    sig_load = inspect.signature(OnlineMonitor.load)
    load_params = list(sig_load.parameters.values())
    assert [p.name for p in load_params] == ["model_dir", "profile"]
    assert load_params[0].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
    assert load_params[0].default == "models/v2"
    assert load_params[1].kind is inspect.Parameter.KEYWORD_ONLY
    assert load_params[1].default == "simulator"

    sig_pre = inspect.signature(OnlineMonitor.score_pre)
    pre_params = list(sig_pre.parameters.values())
    assert [p.name for p in pre_params] == ["self", "session_id", "proposed"]
    assert all(p.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD for p in pre_params)
    assert all(p.default is inspect.Parameter.empty for p in pre_params)

    sig_post = inspect.signature(OnlineMonitor.score_post)
    post_params = list(sig_post.parameters.values())
    assert [p.name for p in post_params] == ["self", "session_id", "record"]
    assert all(p.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD for p in post_params)
    assert all(p.default is inspect.Parameter.empty for p in post_params)

    sig_end = inspect.signature(OnlineMonitor.end_session)
    end_params = list(sig_end.parameters.values())
    assert [p.name for p in end_params] == ["self", "session_id"]
    assert all(p.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD for p in end_params)
    assert all(p.default is inspect.Parameter.empty for p in end_params)


def test_online_monitor_c2_smoke_and_missing_profile_returns_none():
    mon = OnlineMonitor.load()
    assert isinstance(mon, OnlineMonitor)
    # AgentDojo v2 pre-call artefacts are built in Phase 3, so load returns None safely
    assert OnlineMonitor.load("models/v2", profile="agentdojo") is None

    proposed = _dummy_record(result_status="PROPOSED")
    pre = mon.score_pre("sess-c2-001", proposed)
    assert isinstance(pre, PreScore)
    assert pre.l1 is not None and 0.0 <= pre.l1 <= 1.0
    assert pre.l2 is None  # < min_calls
    assert isinstance(pre.flag, bool)

    executed = _dummy_record(result_status="SUCCESS")
    post = mon.score_post("sess-c2-001", executed)
    assert isinstance(post, PostScore)
    assert post.l1 is not None and 0.0 <= post.l1 <= 1.0
    assert post.l2 is None  # < min_calls
    assert post.fused is not None and 0.0 <= post.fused <= 1.0
    assert isinstance(post.contain_session, bool)

    assert mon.end_session("sess-c2-001") is None
