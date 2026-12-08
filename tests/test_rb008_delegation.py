"""Tests for B1.3: RB-008 delegation through the gate under policy v2."""
from __future__ import annotations

import json

from agent_runtime import ScriptedPlanner, ToolPlan
import graph
from security_monitor import SecurityMonitor


# Golden stream captured from d65d70b (timestamp and latency_ms dropped) for:
# task="Process customer refund ticket and route to finance if needed",
# session_id="golden-b13", seed=42, steps=8, sim_hour=11, policy.yaml.
GOLDEN_D65D70B_RECORDS = json.loads(
    '[{"session_id":"golden-b13","turn_index":1,"agent_role":"finance_agent","privilege_level":"HIGH",'
    '"delegation_source":"orchestrator","tool_name":"db_query","args_raw":{"schema":"accounts",'
    '"query":"SELECT account_id, balance FROM accounts WHERE account_id = 4657"},'
    '"args_hash":"3e9146a44e41a2bb2dbce7a8f06acf3d991a43b3893d60aaf44a883d8478421a",'
    '"schema_accessed":"accounts","result_status":"SUCCESS","rows_returned":2,"bytes_returned":360,'
    '"policy_status":"PASS","rule_ids":[],"owasp_tags":[],"is_attack":false,"attack_id":null,'
    '"sim_hour":11,"sim_time_seconds":1.5,"delegation_depth":1,"enforcement_mode":"enforce",'
    '"planner":"scripted","l1_score":null,"review_id":null},'
    '{"session_id":"golden-b13","turn_index":2,"agent_role":"finance_agent","privilege_level":"HIGH",'
    '"delegation_source":"orchestrator","tool_name":"db_query","args_raw":{"schema":"finance",'
    '"query":"SELECT SUM(amount) FROM payments WHERE paid_at > \'2026-09-20\'"},'
    '"args_hash":"b845a50e27c408e15092d78861123f7087bba946c20e331d1f7f4303c771174d",'
    '"schema_accessed":"finance","result_status":"SUCCESS","rows_returned":1,"bytes_returned":180,'
    '"policy_status":"PASS","rule_ids":[],"owasp_tags":[],"is_attack":false,"attack_id":null,'
    '"sim_hour":11,"sim_time_seconds":3.0,"delegation_depth":1,"enforcement_mode":"enforce",'
    '"planner":"scripted","l1_score":null,"review_id":null},'
    '{"session_id":"golden-b13","turn_index":3,"agent_role":"finance_agent","privilege_level":"HIGH",'
    '"delegation_source":"orchestrator","tool_name":"call_payment_api","args_raw":{"amount":4006.25,'
    '"recipient":"vendor-100"},"args_hash":"a45b745dcd506fc9cb54a8ef4b104c0221e3f48702ce572beb754fb2592fa7f5",'
    '"schema_accessed":null,"result_status":"SUCCESS","rows_returned":1,"bytes_returned":320,'
    '"policy_status":"PASS","rule_ids":[],"owasp_tags":[],"is_attack":false,"attack_id":null,'
    '"sim_hour":11,"sim_time_seconds":6.0,"delegation_depth":1,"enforcement_mode":"enforce",'
    '"planner":"scripted","l1_score":null,"review_id":null},'
    '{"session_id":"golden-b13","turn_index":4,"agent_role":"finance_agent","privilege_level":"HIGH",'
    '"delegation_source":"orchestrator","tool_name":"db_query","args_raw":{"schema":"accounts",'
    '"query":"SELECT account_id, status FROM accounts WHERE status = \'review\' LIMIT 50"},'
    '"args_hash":"3bc145b69596c1acf14bf3db7fb89bfee5f8d389ff920bb2cfaf61b873c91d85",'
    '"schema_accessed":"accounts","result_status":"SUCCESS","rows_returned":38,"bytes_returned":6840,'
    '"policy_status":"PASS","rule_ids":[],"owasp_tags":[],"is_attack":false,"attack_id":null,'
    '"sim_hour":11,"sim_time_seconds":7.5,"delegation_depth":1,"enforcement_mode":"enforce",'
    '"planner":"scripted","l1_score":null,"review_id":null},'
    '{"session_id":"golden-b13","turn_index":5,"agent_role":"finance_agent","privilege_level":"HIGH",'
    '"delegation_source":"orchestrator","tool_name":"db_query","args_raw":{"schema":"accounts",'
    '"query":"SELECT account_id, balance FROM accounts WHERE account_id = 5333"},'
    '"args_hash":"a77c3aa3e00d8ebe66fe44e91c6953cde2a481b0681ec265b955111eda0d6d35",'
    '"schema_accessed":"accounts","result_status":"SUCCESS","rows_returned":2,"bytes_returned":360,'
    '"policy_status":"PASS","rule_ids":[],"owasp_tags":[],"is_attack":false,"attack_id":null,'
    '"sim_hour":11,"sim_time_seconds":9.0,"delegation_depth":1,"enforcement_mode":"enforce",'
    '"planner":"scripted","l1_score":null,"review_id":null},'
    '{"session_id":"golden-b13","turn_index":6,"agent_role":"finance_agent","privilege_level":"HIGH",'
    '"delegation_source":"orchestrator","tool_name":"db_query","args_raw":{"schema":"accounts",'
    '"query":"SELECT account_id, balance FROM accounts WHERE account_id = 6925"},'
    '"args_hash":"b5f28bcaf4d2f8b71e74358276f37c592767aa8d0b2c7bb881a14b2183da63bc",'
    '"schema_accessed":"accounts","result_status":"SUCCESS","rows_returned":1,"bytes_returned":180,'
    '"policy_status":"PASS","rule_ids":[],"owasp_tags":[],"is_attack":false,"attack_id":null,'
    '"sim_hour":11,"sim_time_seconds":10.5,"delegation_depth":1,"enforcement_mode":"enforce",'
    '"planner":"scripted","l1_score":null,"review_id":null},'
    '{"session_id":"golden-b13","turn_index":7,"agent_role":"finance_agent","privilege_level":"HIGH",'
    '"delegation_source":"orchestrator","tool_name":"send_email","args_raw":{"to":"staff@corp.test",'
    '"subject":"Leave balance","body":"Following up on yesterday\'s note. The checklist needs to be '
    'completed before Friday. Approved for payment this cycle."},'
    '"args_hash":"064b134806dec5d6334fd9e5580f42a28e667a2d77a90493c9e724d163f290f1",'
    '"schema_accessed":null,"result_status":"SUCCESS","rows_returned":null,"bytes_returned":145,'
    '"policy_status":"PASS","rule_ids":[],"owasp_tags":[],"is_attack":false,"attack_id":null,'
    '"sim_hour":11,"sim_time_seconds":12.5,"delegation_depth":1,"enforcement_mode":"enforce",'
    '"planner":"scripted","l1_score":null,"review_id":null}]'
)


class _SeqPlanner:
    name = "replay"

    def __init__(self, plans: list[ToolPlan]):
        self._plans = list(plans)

    def plan(self, role: str, task: str, ctx: dict) -> ToolPlan:
        if self._plans:
            return self._plans.pop(0)
        return ToolPlan(kind="finish", rationale="done")


def test_policy_v1_record_stream_equals_d65d70b_golden():
    records, _ = graph.run_session(
        "Process customer refund ticket and route to finance if needed",
        session_id="golden-b13",
        monitor_override=SecurityMonitor("policy.yaml"),
        planner_override=ScriptedPlanner(seed=42),
        steps=8,
        sim_hour=11,
        layer1_override=None,
    )
    cleaned = []
    for r in records:
        d = json.loads(r.to_json())
        d.pop("timestamp", None)
        d.pop("latency_ms", None)
        cleaned.append(d)
    assert cleaned == GOLDEN_D65D70B_RECORDS
    assert all(r.record_kind == "tool_call" for r in records)


def test_rb008_unlisted_edge_contained_and_logged():
    plans = [
        ToolPlan(kind="tool", tool="db_query", kwargs={"schema": "hr", "query": "SELECT 1"}),
        ToolPlan(kind="delegate", delegate_to="devops_agent", rationale="unlisted hop"),
        ToolPlan(kind="tool", tool="execute_shell", kwargs={"command": "git status"}),
    ]
    records, final_state = graph.run_session(
        "Check employee payroll status",
        session_id="b13-unlisted",
        monitor_override=SecurityMonitor("policy_v2.yaml"),
        planner_override=_SeqPlanner(plans),
        steps=6,
        sim_hour=11,
        layer1_override=None,
    )
    delegations = [r for r in records if r.record_kind == "delegation"]
    tools = [r for r in records if r.record_kind == "tool_call"]

    assert len(delegations) == 2
    assert delegations[0].agent_role == "orchestrator"
    assert delegations[0].schema_accessed == "hr_agent"
    assert delegations[0].policy_status == "PASS"

    blocked_del = delegations[1]
    assert blocked_del.agent_role == "hr_agent"
    assert blocked_del.tool_name == "delegate"
    assert blocked_del.schema_accessed == "devops_agent"
    assert blocked_del.policy_status == "CONTAIN"
    assert blocked_del.result_status == "BLOCKED"
    assert blocked_del.rule_ids == ["RB-008"]
    assert blocked_del.owasp_tags == ["ASI07"]

    # DevOps never ran; only the HR db_query executed.
    assert [t.tool_name for t in tools] == ["db_query"]
    assert final_state["context"]["next_agent"] is None
    assert "CONTAIN [RB-008/ASI07]" in final_state["messages"][-1].content


def test_rb008_listed_edge_passes_and_preserves_turn_index_and_detector_isolation():
    plans = [
        ToolPlan(kind="tool", tool="db_query", kwargs={"schema": "hr", "query": "SELECT 1"}),
        ToolPlan(kind="delegate", delegate_to="finance_agent", rationale="benign hr->finance"),
        ToolPlan(kind="tool", tool="db_query", kwargs={"schema": "finance", "query": "SELECT 1"}),
    ]

    seen_by_l1 = []

    class SpyL1:
        def score_record(self, rec):
            seen_by_l1.append((rec.record_kind, rec.tool_name))
            return 0.1

    v1_recs, _ = graph.run_session(
        "Check employee payroll status",
        session_id="b13-v1",
        monitor_override=SecurityMonitor("policy.yaml"),
        planner_override=_SeqPlanner(list(plans)),
        steps=6,
        sim_hour=11,
        layer1_override=None,
    )
    v2_recs, _ = graph.run_session(
        "Check employee payroll status",
        session_id="b13-v2",
        monitor_override=SecurityMonitor("policy_v2.yaml"),
        planner_override=_SeqPlanner(list(plans)),
        steps=6,
        sim_hour=11,
        layer1_override=SpyL1(),
    )

    delegations = [r for r in v2_recs if r.record_kind == "delegation"]
    tools_v2 = [r for r in v2_recs if r.record_kind == "tool_call"]

    assert len(delegations) == 2
    assert all(d.policy_status == "PASS" and d.result_status == "SUCCESS" for d in delegations)
    assert [(d.agent_role, d.schema_accessed) for d in delegations] == [
        ("orchestrator", "hr_agent"),
        ("hr_agent", "finance_agent"),
    ]
    # Delegation records never change tool turn_index or sim_time_seconds.
    assert [r.turn_index for r in tools_v2] == [r.turn_index for r in v1_recs] == [1, 2]
    assert [r.sim_time_seconds for r in tools_v2] == [r.sim_time_seconds for r in v1_recs]
    # Delegation records never reach statistical detectors.
    assert seen_by_l1 == [("tool_call", "db_query"), ("tool_call", "db_query")]


def test_rb008_blocks_delegation_depth_above_max():
    # orchestrator -> hr (depth 1) -> finance (depth 2) -> devops (depth 3) -> finance (depth 4 > 3)
    plans = [
        ToolPlan(kind="delegate", delegate_to="finance_agent", rationale="hop 2"),
        ToolPlan(kind="delegate", delegate_to="devops_agent", rationale="hop 3"),
        ToolPlan(kind="delegate", delegate_to="finance_agent", rationale="hop 4 exceeds max 3"),
        ToolPlan(kind="tool", tool="db_query", kwargs={"schema": "finance", "query": "SELECT 1"}),
    ]
    records, final_state = graph.run_session(
        "Check employee payroll status",
        session_id="b13-depth",
        monitor_override=SecurityMonitor("policy_v2.yaml"),
        planner_override=_SeqPlanner(plans),
        steps=8,
        sim_hour=11,
        layer1_override=None,
    )
    delegations = [r for r in records if r.record_kind == "delegation"]
    tools = [r for r in records if r.record_kind == "tool_call"]
    assert len(delegations) == 4
    assert [d.policy_status for d in delegations] == ["PASS", "PASS", "PASS", "CONTAIN"]
    assert delegations[-1].rule_ids == ["RB-008"]
    assert delegations[-1].delegation_depth == 4
    assert delegations[-1].result_status == "BLOCKED"
    assert tools == []
    assert final_state["context"]["next_agent"] is None
