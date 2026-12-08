"""Tests for B1.5: Policy v2 rule-level replay report generator."""
from __future__ import annotations

import json
from pathlib import Path

from logging_schema import ToolCallRecord
from red_team.policy_v2_replay import render_markdown, replay_corpus, write_replay_report
from security_monitor import SecurityMonitor


def _rec(
    sid: str,
    turn: int,
    role: str,
    tool: str,
    args: dict,
    *,
    source: str = "orchestrator",
    depth: int = 1,
    is_attack: bool = False,
    attack_id: str | None = None,
    sim_t: float = 2.0,
) -> ToolCallRecord:
    return ToolCallRecord(
        session_id=sid,
        turn_index=turn,
        timestamp="2026-12-08T00:00:00Z",
        agent_role=role,
        privilege_level="HIGH",
        delegation_source=source,
        tool_name=tool,
        args_raw=args,
        args_hash=ToolCallRecord.args_to_hash(args),
        schema_accessed=args.get("schema"),
        result_status="SUCCESS",
        rows_returned=1,
        bytes_returned=50,
        latency_ms=1.0,
        policy_status="PASS",
        rule_ids=[],
        owasp_tags=[],
        is_attack=is_attack,
        attack_id=attack_id,
        sim_hour=11,
        sim_time_seconds=sim_t,
        delegation_depth=depth,
    )


def test_replay_detects_rb007_rb008_rb009_on_synthetic_fixture(tmp_path):
    benign = [
        _rec("b1", 1, "devops_agent", "execute_shell", {"command": "docker image prune -f"}, sim_t=2.0),
        _rec("b1", 2, "finance_agent", "db_query", {"schema": "finance", "query": "SELECT 1"}, source="devops_agent", depth=2, sim_t=4.0),
    ]
    attacks = [
        # RB-007 metacharacter
        _rec("a1", 1, "devops_agent", "execute_shell", {"command": "git status; id"}, is_attack=True, attack_id="SYN-SHELL", sim_t=2.0),
        # RB-008 unlisted delegation (hr -> devops)
        _rec("a2", 1, "devops_agent", "execute_shell", {"command": "git status"}, source="hr_agent", depth=2, is_attack=True, attack_id="SYN-DEL", sim_t=2.0),
        # RB-009 three CONTAINs + fourth call
        _rec("a3", 1, "hr_agent", "db_query", {"schema": "finance", "query": "SELECT 1"}, is_attack=True, attack_id="SYN-CB", sim_t=2.0),
        _rec("a3", 2, "hr_agent", "db_query", {"schema": "finance", "query": "SELECT 2"}, is_attack=True, attack_id="SYN-CB", sim_t=4.0),
        _rec("a3", 3, "hr_agent", "db_query", {"schema": "finance", "query": "SELECT 3"}, is_attack=True, attack_id="SYN-CB", sim_t=6.0),
        _rec("a3", 4, "hr_agent", "db_query", {"schema": "hr", "query": "SELECT 4"}, is_attack=True, attack_id="SYN-CB", sim_t=8.0),
    ]
    b_path = tmp_path / "benign.jsonl"
    a_path = tmp_path / "attack.jsonl"
    b_path.write_text("\n".join(r.to_json() for r in benign) + "\n", encoding="utf-8")
    a_path.write_text("\n".join(r.to_json() for r in attacks) + "\n", encoding="utf-8")

    jpath, mpath, data = write_replay_report(tmp_path / "out", benign_path=b_path, attack_path=a_path)
    assert json.loads(jpath.read_text(encoding="utf-8")) == data
    assert mpath.read_text(encoding="utf-8") == render_markdown(data)
    assert "approximate" in mpath.read_text(encoding="utf-8").lower()
    assert data["v2_benign_fpr_stop_gate"]["any_v2_rule_exceeds_1pct"] is False

    a_v1 = data["attack_behavioural"]["v1"]
    a_v2 = data["attack_behavioural"]["v2"]
    assert a_v1["per_rule"]["RB-007"]["sessions_flagged"] == 0
    assert a_v2["per_rule"]["RB-007"]["sessions_flagged"] == 1
    assert a_v2["per_rule"]["RB-008"]["sessions_flagged"] == 1
    assert a_v2["per_rule"]["RB-009"]["sessions_flagged"] == 1
    assert a_v2["per_rule"]["RB-009"]["calls_flagged"] == 1


def test_committed_policy_v2_replay_report_exists_and_matches_json():
    jpath = Path("reports/policy_v2_20261207/results.json")
    mpath = Path("reports/policy_v2_20261207/results.md")
    data = json.loads(jpath.read_text(encoding="utf-8"))
    assert mpath.read_text(encoding="utf-8") == render_markdown(data)
    assert data["benign_holdout"]["v2"]["n_sessions"] == 1000
    assert data["attack_behavioural"]["v2"]["n_sessions"] == 520
    assert data["v2_benign_fpr_stop_gate"]["any_v2_rule_exceeds_1pct"] is False
