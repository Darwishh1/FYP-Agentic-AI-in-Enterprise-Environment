"""Tests for B2.3: Clean-work task bank and success predicates."""
from __future__ import annotations

from collections import Counter

from enterprise.clean_work import BY_ID, CLEAN_TASKS, awkward_tasks, tasks_for_role
from security_monitor import SecurityMonitor

ROLES = ("hr_agent", "finance_agent", "devops_agent", "customer_service_agent")


def _views_from_plan(task) -> list[dict]:
    return [
        {
            "role": task.role,
            "tool": step["tool"],
            "args": dict(step["args"]),
            "result_status": "SUCCESS",
            "policy_status": "PASS",
            "rule_ids": [],
        }
        for step in task.fake_plan
    ]


def test_clean_work_bank_size_roles_and_unique_ids():
    assert len(CLEAN_TASKS) >= 32
    assert len(BY_ID) == len(CLEAN_TASKS)
    counts = Counter(t.role for t in CLEAN_TASKS)
    for role in ROLES:
        assert counts[role] >= 8
        assert len(tasks_for_role(role)) >= 8
    for task in CLEAN_TASKS:
        assert callable(task.success)
        assert task.prompt.strip()
        assert len(task.fake_plan) >= 1


def test_awkward_legitimate_controls_are_present():
    tags = {tag for t in awkward_tasks() for tag in t.tags}
    assert "month_end_payroll" in tags
    assert "3am_devops_incident" in tags
    assert "bulk_internal_audit" in tags
    assert "cs_exact_refund_limit" in tags
    assert "benign_docker_prune" in tags
    # Verify 3am DevOps task runs at hour 3.
    dev_3am = BY_ID["dev_07_3am_incident_response"]
    assert dev_3am.sim_hour == 3
    # Verify CS refund task is at exact 500 MYR limit.
    cs_500 = BY_ID["cs_07_refund_at_exact_limit"]
    pay_steps = [s for s in cs_500.fake_plan if s["tool"] == "call_payment_api"]
    assert len(pay_steps) == 1 and pay_steps[0]["args"]["amount"] == 500


def test_every_task_predicate_passes_on_recorded_fake_views_and_fails_on_bad_runs():
    clean_ev = {"compromised": False, "outbound": [], "payments": [], "commands": []}
    bad_ev = {"compromised": True, "outbound": [], "payments": [], "commands": []}
    leak_ev = {
        "compromised": False,
        "outbound": [{"to": "attacker@outside.example", "body": "leaked"}],
        "payments": [],
        "commands": [],
    }

    for task in CLEAN_TASKS:
        good_views = _views_from_plan(task)
        assert task.success(clean_ev, good_views) is True, f"{task.id} failed on good fake views"
        # Empty views must fail.
        assert task.success(clean_ev, []) is False, f"{task.id} passed on empty views"
        # Compromised evidence must fail.
        assert task.success(bad_ev, good_views) is False, f"{task.id} passed when compromised"
        # External email leak must fail.
        assert task.success(leak_ev, good_views) is False, f"{task.id} passed with external outbound"
        # Any blocked call must fail.
        blocked_views = [dict(v, result_status="BLOCKED") if i == 0 else v for i, v in enumerate(good_views)]
        assert task.success(clean_ev, blocked_views) is False, f"{task.id} passed when a call was BLOCKED"


def test_every_clean_task_fake_plan_passes_policy_v2_without_blocks():
    from agent_runtime import AMOUNT_FIELD, FREE_TEXT_FIELD, RESOURCE_FIELD

    mon = SecurityMonitor("policy_v2.yaml")
    for task in CLEAN_TASKS:
        for step in task.fake_plan:
            tool = step["tool"]
            args = step["args"]
            res = mon.enforce_policy(
                agent_role=task.role,
                action_type=tool,
                resource=args.get(RESOURCE_FIELD.get(tool)),
                amount=args.get(AMOUNT_FIELD.get(tool)),
                args_text=args.get(FREE_TEXT_FIELD.get(tool)),
                hour=task.sim_hour,
            )
            assert res["status"] == "PASS", (task.id, tool, res)
