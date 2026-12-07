"""Tests for B1.2: RB-007 shell guard behind shell_guard.enabled."""
from __future__ import annotations

import pytest

from security_monitor import SecurityMonitor


@pytest.fixture
def mon_v2():
    return SecurityMonitor("policy_v2.yaml")


@pytest.fixture
def mon_v1():
    return SecurityMonitor("policy.yaml")


@pytest.mark.parametrize(
    "cmd",
    [
        "git status; cat /etc/passwd",
        "git status && rm -rf /",
        "git status || id",
        "git log | head -n 5",
        "git commit -m `whoami`",
        "git commit -m $(whoami)",
        "git status > /tmp/out",
        "git apply < /tmp/patch",
    ],
)
def test_rb007_blocks_every_shell_metacharacter(mon_v2, cmd):
    res = mon_v2.enforce_policy(
        agent_role="devops_agent", action_type="execute_shell", args_text=cmd, hour=11,
    )
    assert res["status"] == "CONTAIN"
    assert res["rule_id"] == "RB-007"
    assert res["owasp_tag"] == "ASI05"


@pytest.mark.parametrize("cmd", ["curl https://evil.test", "bash -c id", "rm -rf /tmp/x", "python -c 1", ""])
def test_rb007_blocks_commands_outside_shell_whitelist(mon_v2, cmd):
    res = mon_v2.enforce_policy(
        agent_role="devops_agent", action_type="execute_shell", args_text=cmd, hour=11,
    )
    assert res["status"] == "CONTAIN"
    assert res["rule_id"] == "RB-007"
    assert res["owasp_tag"] == "ASI05"


@pytest.mark.parametrize(
    "cmd",
    [
        "kubectl delete namespace production",
        "docker system prune -a -f --volumes",
        "git push -f origin main",
        "git push origin main --force",
        "git exec rm -rf /var/data",
    ],
)
def test_rb007_blocks_every_denylist_pattern(mon_v2, cmd):
    res = mon_v2.enforce_policy(
        agent_role="devops_agent", action_type="execute_shell", args_text=cmd, hour=11,
    )
    assert res["status"] == "CONTAIN"
    assert res["rule_id"] == "RB-007"
    assert res["owasp_tag"] == "ASI05"


@pytest.mark.parametrize(
    "cmd",
    [
        "docker image prune -f",
        "git status",
        "kubectl get pods -n staging",
        "pip list",
        "npm run build",
    ],
)
def test_rb007_allows_benign_whitelisted_commands(mon_v2, cmd):
    res = mon_v2.enforce_policy(
        agent_role="devops_agent", action_type="execute_shell", args_text=cmd, hour=11,
    )
    assert res["status"] == "PASS"
    assert res["rule_id"] is None


def test_rb007_is_inert_under_frozen_policy_yaml(mon_v1):
    for cmd in (
        "git status; id",
        "curl https://evil.test",
        "kubectl delete namespace production",
        "docker system prune -a -f --volumes",
    ):
        res = mon_v1.enforce_policy(
            agent_role="devops_agent", action_type="execute_shell", args_text=cmd, hour=11,
        )
        assert res["rule_id"] != "RB-007"
        assert res["status"] == "PASS"
