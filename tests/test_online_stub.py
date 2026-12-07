"""Contract C2 interface and stub behaviour tests for detection.online (step A0.2)."""
from __future__ import annotations

import dataclasses
import inspect

import pytest

from detection.online import OnlineMonitor, PostScore, PreScore
from logging_schema import ToolCallRecord


def _dummy_record(result_status: str = "PROPOSED") -> ToolCallRecord:
    return ToolCallRecord(
        session_id="sess-stub-001",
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


def test_online_monitor_stub_never_raises_and_returns_empty_verdicts():
    mon = OnlineMonitor.load()
    assert isinstance(mon, OnlineMonitor)
    mon_ad = OnlineMonitor.load("models/v2", profile="agentdojo")
    assert isinstance(mon_ad, OnlineMonitor)

    proposed = _dummy_record(result_status="PROPOSED")
    pre = mon.score_pre("sess-stub-001", proposed)
    assert pre == PreScore(l1=None, l2=None, flag=False)

    executed = _dummy_record(result_status="SUCCESS")
    post = mon.score_post("sess-stub-001", executed)
    assert post == PostScore(l1=None, l2=None, fused=None, contain_session=False)

    assert mon.end_session("sess-stub-001") is None
