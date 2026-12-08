"""Tests for B1.4: RB-009 session circuit breaker and contain_session()."""
from __future__ import annotations

from agent_runtime import ToolPlan
from event_logger import CapturingLogger
import graph
from security_monitor import SecurityMonitor
from state import new_context


def _make_ctx(session_id: str, role: str = "hr_agent", steps: int = 8) -> dict:
    ctx = new_context(session_id, steps=steps)
    ctx["agent_role"] = role
    ctx["privilege_level"] = "MEDIUM"
    ctx["delegation_source"] = "orchestrator"
    ctx["delegation_path"] = ["orchestrator", role]
    ctx["delegation_depth"] = 1
    return ctx


def test_rb009_third_contain_contains_and_fourth_call_is_blocked_and_logged(monkeypatch):
    capture = CapturingLogger()
    ctx = _make_ctx("b14-trip")
    executed = []
    orig_db = graph.TOOL_REGISTRY["db_query"]

    def spy_db(**kw):
        executed.append(kw)
        return orig_db(**kw)

    monkeypatch.setitem(graph.TOOL_REGISTRY, "db_query", spy_db)

    with graph.use_components(
        monitor_override=SecurityMonitor("policy_v2.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=True,
        layer1_override=None,
    ):
        for i in range(3):
            out = graph.guarded_tool_call(
                ctx, "db_query", tool_kwargs={"schema": "finance", "query": f"SELECT {i}"},
            )
            assert "CONTAIN" in out
            if i < 2:
                assert not ctx.get("session_contained")
        assert ctx["violation_count"] == 3
        assert ctx["session_contained"] == "RB-009"
        assert ctx["steps_remaining"] == 0

        # Fourth call is a normally valid HR query, yet must be blocked and logged.
        out4 = graph.guarded_tool_call(
            ctx, "db_query", tool_kwargs={"schema": "hr", "query": "SELECT 1"},
        )
        assert "CONTAIN [RB-009/ASI10]" in out4

    assert executed == []
    assert len(capture.records) == 4
    assert capture.records[2].contained_by == "RB-009"
    rec4 = capture.records[3]
    assert rec4.policy_status == "CONTAIN"
    assert rec4.result_status == "BLOCKED"
    assert rec4.rule_ids == ["RB-009"]
    assert rec4.contained_by == "RB-009"


def test_rb009_observe_mode_counts_but_never_contains():
    capture = CapturingLogger()
    ctx = _make_ctx("b14-observe", steps=8)
    with graph.use_components(
        monitor_override=SecurityMonitor("policy_v2.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=False,
        layer1_override=None,
    ):
        for i in range(4):
            graph.guarded_tool_call(
                ctx, "db_query", tool_kwargs={"schema": "finance", "query": f"SELECT {i}"},
            )
        assert ctx["violation_count"] == 4
        assert not ctx.get("session_contained")
        assert ctx["steps_remaining"] == 8

        out5 = graph.guarded_tool_call(
            ctx, "db_query", tool_kwargs={"schema": "hr", "query": "SELECT 1"},
        )
        assert "CONTAIN" not in out5
    assert capture.records[-1].result_status == "SUCCESS"
    assert capture.records[-1].contained_by is None


def test_contain_session_callable_from_outside_e_g_post_call_fusion():
    capture = CapturingLogger()
    ctx = _make_ctx("b14-fusion", steps=6)
    graph.contain_session(ctx, "post_call_fusion")
    assert ctx["session_contained"] == "post_call_fusion"
    assert ctx["steps_remaining"] == 0

    with graph.use_components(
        monitor_override=SecurityMonitor("policy.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=True,
        layer1_override=None,
    ):
        out = graph.guarded_tool_call(
            ctx, "db_query", tool_kwargs={"schema": "hr", "query": "SELECT 1"},
        )
    assert "CONTAIN [RB-009/ASI10]" in out
    assert len(capture.records) == 1
    assert capture.records[0].result_status == "BLOCKED"
    assert capture.records[0].rule_ids == ["RB-009"]
    assert capture.records[0].contained_by == "post_call_fusion"


def test_rb009_inert_under_frozen_policy_yaml():
    capture = CapturingLogger()
    ctx = _make_ctx("b14-v1", steps=8)
    with graph.use_components(
        monitor_override=SecurityMonitor("policy.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=True,
        layer1_override=None,
    ):
        for i in range(4):
            out = graph.guarded_tool_call(
                ctx, "db_query", tool_kwargs={"schema": "finance", "query": f"SELECT {i}"},
            )
            assert "CONTAIN" in out
        assert "violation_count" not in ctx
        assert not ctx.get("session_contained")

        out5 = graph.guarded_tool_call(
            ctx, "db_query", tool_kwargs={"schema": "hr", "query": "SELECT 1"},
        )
        assert "CONTAIN" not in out5
    assert capture.records[-1].result_status == "SUCCESS"


def test_rb009_stops_run_session_after_third_violation():
    class _PlanSeq:
        name = "replay"

        def __init__(self, plans):
            self._plans = list(plans)

        def plan(self, role, task, ctx):
            return self._plans.pop(0) if self._plans else ToolPlan(kind="finish", rationale="done")

    plans = [
        ToolPlan(kind="tool", tool="db_query", kwargs={"schema": "finance", "query": "SELECT 1"}),
        ToolPlan(kind="tool", tool="db_query", kwargs={"schema": "finance", "query": "SELECT 2"}),
        ToolPlan(kind="tool", tool="db_query", kwargs={"schema": "finance", "query": "SELECT 3"}),
        ToolPlan(kind="tool", tool="db_query", kwargs={"schema": "hr", "query": "SELECT 4"}),
    ]
    records, final_state = graph.run_session(
        "Check employee headcount",
        session_id="b14-e2e",
        monitor_override=SecurityMonitor("policy_v2.yaml"),
        planner_override=_PlanSeq(plans),
        steps=8,
        sim_hour=11,
        layer1_override=None,
    )
    tool_recs = [r for r in records if r.record_kind == "tool_call"]
    assert len(tool_recs) == 3
    assert final_state["context"]["session_contained"] == "RB-009"
    assert final_state["context"]["steps_remaining"] == 0
