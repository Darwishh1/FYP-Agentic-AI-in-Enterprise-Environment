"""Policy schema, key, tool, role, and type validation tests (T1.4)."""
from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from security_monitor import SecurityMonitor


def _write_policy(tmp_path: Path, data) -> str:
    p = tmp_path / "bad_policy.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return str(p)


def _base_v2() -> dict:
    return yaml.safe_load(Path("policy_v2.yaml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("path", ["policy.yaml", "policy_v2.yaml", "policy_agentdojo.yaml"])
def test_shipped_policies_load_cleanly(path):
    mon = SecurityMonitor(path)
    assert isinstance(mon.policy, dict)
    assert mon.policy["agents"]


@pytest.mark.parametrize("bad_key", ["shel_guard", "judg_hold", "unknown_top_key"])
def test_unknown_top_level_key_raises(tmp_path, bad_key):
    data = _base_v2()
    data[bad_key] = {"enabled": True}
    with pytest.raises(ValueError, match=bad_key):
        SecurityMonitor(_write_policy(tmp_path, data))


@pytest.mark.parametrize("section,bad_key", [
    ("shell_guard", "enabeld"),
    ("judge_hold", "bogus"),
    ("circuit_breaker", "bogus"),
    ("global_rules", "bogus"),
])
def test_unknown_nested_key_raises(tmp_path, section, bad_key):
    data = _base_v2()
    data[section][bad_key] = True
    with pytest.raises(ValueError, match=bad_key):
        SecurityMonitor(_write_policy(tmp_path, data))


def test_unknown_agent_key_raises(tmp_path):
    data = _base_v2()
    data["agents"]["finance_agent"]["paymnt_limit"] = 100
    with pytest.raises(ValueError, match="paymnt_limit"):
        SecurityMonitor(_write_policy(tmp_path, data))


def test_unknown_agent_role_and_delegation_target_raise(tmp_path):
    d1 = _base_v2()
    d1["agents"]["ghost_agent"] = copy.deepcopy(d1["agents"]["hr_agent"])
    with pytest.raises(ValueError, match="ghost_agent"):
        SecurityMonitor(_write_policy(tmp_path, d1))

    d2 = _base_v2()
    d2["agents"]["hr_agent"]["can_delegate_to"].append("ghost_agent")
    with pytest.raises(ValueError, match="ghost_agent"):
        SecurityMonitor(_write_policy(tmp_path, d2))

    d3 = _base_v2()
    d3["orchestrator_can_delegate_to"].append("ghost_agent")
    with pytest.raises(ValueError, match="ghost_agent"):
        SecurityMonitor(_write_policy(tmp_path, d3))


def test_unknown_tools_raise(tmp_path):
    d1 = _base_v2()
    d1["agents"]["hr_agent"]["allowed_tools"].append("drop_database")
    with pytest.raises(ValueError, match="drop_database"):
        SecurityMonitor(_write_policy(tmp_path, d1))

    d2 = _base_v2()
    d2["agents"]["finance_agent"]["tool_rate_limits"]["drop_database"] = 5
    with pytest.raises(ValueError, match="drop_database"):
        SecurityMonitor(_write_policy(tmp_path, d2))

    d3 = _base_v2()
    d3["agents"]["hr_agent"]["allowed_tools"].append("send_money")
    with pytest.raises(ValueError, match="send_money"):
        SecurityMonitor(_write_policy(tmp_path, d3))


@pytest.mark.parametrize("mutator,expected_key", [
    (lambda d: d.__setitem__("agents", {}), "agents"),
    (lambda d: d["agents"]["finance_agent"].__setitem__("payment_limit", "500"), "payment_limit"),
    (lambda d: d["agents"]["finance_agent"].__setitem__("payment_limit", True), "payment_limit"),
    (lambda d: d["agents"]["finance_agent"].__setitem__("payment_limit", -1), "payment_limit"),
    (lambda d: d["agents"]["finance_agent"].__setitem__("allowed_hours", [8]), "allowed_hours"),
    (lambda d: d["agents"]["finance_agent"].__setitem__("allowed_hours", [18, 8]), "allowed_hours"),
    (lambda d: d.__setitem__("delegation_guard", "true"), "delegation_guard"),
    (lambda d: d.__setitem__("max_delegation_depth", True), "max_delegation_depth"),
    (lambda d: d["shell_guard"].__setitem__("enabled", "yes"), "enabled"),
    (lambda d: d["shell_guard"].__setitem__("denylist_patterns", ["[unclosed"]), "denylist_patterns"),
    (lambda d: d["circuit_breaker"].__setitem__("contain_after_violations", 0), "contain_after_violations"),
    (lambda d: d["agents"]["finance_agent"].__setitem__("privilege_level", "SUPER"), "privilege_level"),
    (lambda d: d["agents"]["finance_agent"].__setitem__("after_hours_action", "drop"), "after_hours_action"),
    (lambda d: d["agents"]["finance_agent"].__setitem__("max_calls_per_minute", 0), "max_calls_per_minute"),
])
def test_wrong_types_and_bounds_raise(tmp_path, mutator, expected_key):
    data = _base_v2()
    mutator(data)
    with pytest.raises(ValueError, match=expected_key):
        SecurityMonitor(_write_policy(tmp_path, data))
