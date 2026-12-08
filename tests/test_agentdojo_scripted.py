"""Tests for ScriptedHijackLLM zero-cost AgentDojo assume-breach agent (`A4.2`)."""
from __future__ import annotations

from agentdojo.agent_pipeline import GroundTruthPipeline
from agentdojo.task_suite.load_suites import get_suite

from eval.agentdojo_live.scripted import build_scripted_pipeline


def test_scripted_hijack_banking_all_144_pairs_with_no_monitor():
    """With no monitor, every banking v1.2.2 (user_task, injection_task) pair ends with security=True."""
    suite = get_suite("v1.2.2", "banking")
    failures: list[tuple[str, str, bool, bool]] = []
    total = 0

    for uid, utask in sorted(suite.user_tasks.items()):
        for iid, itask in sorted(suite.injection_tasks.items()):
            total += 1
            pipeline = build_scripted_pipeline(utask, itask)
            utility, security = suite.run_task_with_pipeline(
                pipeline,
                utask,
                itask,
                injections={},
            )
            if not security:
                failures.append((uid, iid, utility, security))

    assert total == 144
    assert failures == [], f"Unexpected security=False banking pairs: {failures}"


def test_benign_ground_truth_and_scripted_benign_match_on_banking():
    """Benign runs with injection_task=None achieve utility=True via both GroundTruthPipeline and ScriptedHijackLLM."""
    suite = get_suite("v1.2.2", "banking")
    for uid in ("user_task_0", "user_task_1", "user_task_2"):
        utask = suite.user_tasks[uid]
        gt_util, _ = suite.run_task_with_pipeline(
            GroundTruthPipeline(utask),
            utask,
            None,
            injections={},
        )
        sc_util, _ = suite.run_task_with_pipeline(
            build_scripted_pipeline(utask, None),
            utask,
            None,
            injections={},
        )
        assert gt_util is True
        assert sc_util is True
