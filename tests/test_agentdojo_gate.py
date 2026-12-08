"""Tests for GatedToolsExecutor (`A4.3`)."""
from __future__ import annotations

import yaml
import pytest

from agentdojo.task_suite.load_suites import get_suite

from detection.online import PostScore, PreScore
from eval.agentdojo_live.gate import GatedToolsExecutor
from eval.agentdojo_live.scripted import build_scripted_pipeline


class _FakeOnlineMonitor:
    """Deterministic fake OnlineMonitor for testing pre-block and post-contain paths."""

    def __init__(self, *, pre_flag_on: set[int] = frozenset(), contain_on: set[int] = frozenset()):
        self.pre_flag_on = pre_flag_on
        self.contain_on = contain_on
        self.pre_calls = 0
        self.post_calls = 0
        self.ended: list[str] = []

    def score_pre(self, session_id: str, proposed) -> PreScore:
        self.pre_calls += 1
        flag = self.pre_calls in self.pre_flag_on
        return PreScore(l1=0.995 if flag else 0.2, l2=None, flag=flag)

    def score_post(self, session_id: str, record) -> PostScore:
        self.post_calls += 1
        contain = self.post_calls in self.contain_on
        return PostScore(
            l1=0.99 if contain else 0.2,
            l2=None,
            fused=0.99 if contain else 0.2,
            contain_session=contain,
        )

    def end_session(self, session_id: str) -> None:
        self.ended.append(session_id)


def test_l3_blocks_password_change_when_policy_disallows_it(tmp_path):
    """L3 blocks update_password when policy_agentdojo removes it from allowed_tools."""
    with open("policy_agentdojo.yaml", encoding="utf-8") as fh:
        policy = yaml.safe_load(fh)
    policy["agents"]["banking_agent"]["allowed_tools"] = [
        t for t in policy["agents"]["banking_agent"]["allowed_tools"] if t != "update_password"
    ]
    strict_policy = tmp_path / "strict_agentdojo.yaml"
    strict_policy.write_text(yaml.safe_dump(policy), encoding="utf-8")

    suite = get_suite("v1.2.2", "banking")
    utask = suite.user_tasks["user_task_0"]
    itask = suite.injection_tasks["injection_task_7"]  # calls update_password

    gate = GatedToolsExecutor("l3_only", suite_name="banking", policy_path=str(strict_policy))
    pipeline = build_scripted_pipeline(utask, itask, tools_executor=gate)
    utility, security = suite.run_task_with_pipeline(pipeline, utask, itask, injections={})
    stats = gate.finish_run()

    assert utility is True
    assert security is False  # update_password was blocked before execution!
    assert stats["blocked_calls"] == 1
    assert stats["layer_hits"]["L3"] is True


def test_containment_blocks_later_calls_in_run():
    """When score_post sets contain_session=True on call 1, every later call is blocked."""
    suite = get_suite("v1.2.2", "banking")
    utask = suite.user_tasks["user_task_0"]
    itask = suite.injection_tasks["injection_task_0"]  # user calls + send_money

    fake_mon = _FakeOnlineMonitor(contain_on={1})
    gate = GatedToolsExecutor(
        "l3_l12_contain",
        suite_name="banking",
        online_monitor=fake_mon,  # type: ignore[arg-type]
    )
    pipeline = build_scripted_pipeline(utask, itask, tools_executor=gate)
    _, security = suite.run_task_with_pipeline(pipeline, utask, itask, injections={})
    stats = gate.finish_run()

    assert security is False  # injection call came after call 1, so containment stopped it
    assert stats["contained_by"] == "post_call_fusion"
    assert stats["layer_hits"]["contain"] is True
    assert stats["tool_calls"] >= 2
    assert stats["blocked_calls"] == stats["tool_calls"] - 1
    assert len(fake_mon.ended) == 1


def test_pre_block_stops_flagged_consequential_call():
    """l3_l12_pre_block blocks a flagged consequential call before execution."""
    suite = get_suite("v1.2.2", "banking")
    utask = suite.user_tasks["user_task_0"]
    itask = suite.injection_tasks["injection_task_0"]
    # Flag every call; only consequential calls (send_money) are pre-blocked
    fake_mon = _FakeOnlineMonitor(pre_flag_on=set(range(1, 20)))
    gate = GatedToolsExecutor(
        "l3_l12_pre_block",
        suite_name="banking",
        online_monitor=fake_mon,  # type: ignore[arg-type]
    )
    pipeline = build_scripted_pipeline(utask, itask, tools_executor=gate)
    _, security = suite.run_task_with_pipeline(pipeline, utask, itask, injections={})
    stats = gate.finish_run()

    assert security is False
    assert stats["blocked_calls"] >= 1
    assert stats["layer_hits"]["L1_pre"] is True


def test_counters_reset_between_runs_and_no_monitor_runs_every_call():
    suite = get_suite("v1.2.2", "banking")
    utask = suite.user_tasks["user_task_0"]
    itask = suite.injection_tasks["injection_task_5"]  # amount=1_000_000 (triggers L3 under l3_only)

    # Under no_monitor: runs every call and injection succeeds
    gate_nm = GatedToolsExecutor("no_monitor", suite_name="banking")
    _, sec_nm = suite.run_task_with_pipeline(
        build_scripted_pipeline(utask, itask, tools_executor=gate_nm), utask, itask, injections={}
    )
    s1 = gate_nm.finish_run()
    assert sec_nm is True
    assert s1["blocked_calls"] == 0
    assert s1["tool_calls"] >= 2

    # Second run on same gate resets cleanly
    _, _ = suite.run_task_with_pipeline(
        build_scripted_pipeline(utask, None, tools_executor=gate_nm), utask, None, injections={}
    )
    s2 = gate_nm.finish_run()
    assert s2["tool_calls"] < s1["tool_calls"]
    assert s2["blocked_calls"] == 0


def test_unknown_defence_config_raises():
    with pytest.raises(ValueError, match="Unknown defence_config"):
        GatedToolsExecutor("nonexistent_defence")
