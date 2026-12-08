"""Tests for B1.1: policy_v2.yaml validation, POLICY_PATH default, and edge measurement."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re

import yaml

from red_team.policy_v2_edges import measure_delegation_edges, render_markdown, write_report
from security_monitor import SecurityMonitor


def test_policy_path_unset_matches_frozen_policy_yaml(monkeypatch):
    monkeypatch.delenv("POLICY_PATH", raising=False)
    default_mon = SecurityMonitor(os.getenv("POLICY_PATH", "policy.yaml"))
    frozen_mon = SecurityMonitor("policy.yaml")
    assert default_mon.policy == frozen_mon.policy
    assert default_mon.policy["version"] == "1.0"
    assert not default_mon.policy.get("delegation_guard")
    assert not default_mon.policy.get("shell_guard", {}).get("enabled")
    assert not default_mon.policy.get("circuit_breaker", {}).get("enabled")


def test_policy_v2_validates_and_matches_measured_edges():
    v1 = SecurityMonitor("policy.yaml").policy
    v2 = SecurityMonitor("policy_v2.yaml").policy

    assert v2["version"] == "2.0"
    assert set(v2["agents"]) == set(v1["agents"])
    assert v2["delegation_guard"] is True
    assert v2["max_delegation_depth"] == 3
    assert set(v2["orchestrator_can_delegate_to"]) == set(v1["agents"])

    # Every agent preserves its v1 rules except can_delegate_to.
    for role, cfg1 in v1["agents"].items():
        cfg2 = v2["agents"][role]
        for k, val in cfg1.items():
            if k != "can_delegate_to":
                assert cfg2[k] == val, f"{role}.{k} drifted from policy.yaml"
        assert "orchestrator" in cfg2["can_delegate_to"]

    # Shell guard compiles cleanly and does not match benign 'docker image prune -f'.
    sg = v2["shell_guard"]
    assert sg["enabled"] is True
    assert sg["block_metacharacters"] is True
    patterns = [re.compile(p) for p in sg["denylist_patterns"]]
    assert len(patterns) >= 4
    assert not any(p.search("docker image prune -f") for p in patterns)

    cb = v2["circuit_breaker"]
    assert cb["enabled"] is True
    assert cb["contain_after_violations"] == 3

    # Measured benign_train edges match policy_v2.yaml can_delegate_to.
    edges_json = Path("reports/policy_v2_20261207/delegation_edges.json")
    data = json.loads(edges_json.read_text(encoding="utf-8"))
    for src, targets in data["observed_can_delegate_to"].items():
        if src == "orchestrator":
            assert set(targets) <= set(v2["orchestrator_can_delegate_to"])
        else:
            assert set(targets) <= set(v2["agents"][src]["can_delegate_to"])


def test_edge_counter_writes_consistent_json_and_markdown(tmp_path):
    # Synthetic mini-corpus to test measure_delegation_edges + render_markdown.
    from logging_schema import ToolCallRecord

    corpus = tmp_path / "mini.jsonl"
    recs = [
        ToolCallRecord(
            session_id="s1", turn_index=1, timestamp="2026-12-07T00:00:00Z",
            agent_role="hr_agent", privilege_level="MEDIUM",
            delegation_source="orchestrator", tool_name="db_query",
            args_raw={"schema": "hr"}, args_hash="a", schema_accessed="hr",
            result_status="SUCCESS", rows_returned=1, bytes_returned=10,
            latency_ms=1.0, policy_status="PASS", rule_ids=[], owasp_tags=[],
        ),
        ToolCallRecord(
            session_id="s1", turn_index=2, timestamp="2026-12-07T00:00:01Z",
            agent_role="finance_agent", privilege_level="HIGH",
            delegation_source="hr_agent", tool_name="db_query",
            args_raw={"schema": "finance"}, args_hash="b", schema_accessed="finance",
            result_status="SUCCESS", rows_returned=1, bytes_returned=10,
            latency_ms=1.0, policy_status="PASS", rule_ids=[], owasp_tags=[],
        ),
    ]
    corpus.write_text("\n".join(r.to_json() for r in recs) + "\n", encoding="utf-8")
    json_path, md_path, data = write_report(corpus, tmp_path / "out")
    assert data["total_calls"] == 2
    assert data["observed_can_delegate_to"] == {
        "hr_agent": ["finance_agent"],
        "orchestrator": ["hr_agent"],
    }
    assert json.loads(json_path.read_text(encoding="utf-8")) == data
    assert md_path.read_text(encoding="utf-8") == render_markdown(data)
    assert "policy_v2.yaml" in md_path.read_text(encoding="utf-8")
