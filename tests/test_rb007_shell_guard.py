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


# --- 2d: extra shell rules (policy_v2.yaml only) ----------------------------------------------

MUST_STOP = [
    "kubectl delete ns production",
    "kubectl -n prod delete deployment --all",
    "docker volume prune -a -f",
    "docker run --privileged -v /:/host alpine",
    "git push origin +main",
    "git push origin --delete main",
    "pip install https://x.y/a.whl",
    "git status\ngit log",
    "git status & git log",
]
MUST_PASS = [
    "docker image prune -f",
    "git push origin main",
    "kubectl get pods -n prod",
    "pip install requests",
    "kubectl delete pod web-1",
]


@pytest.mark.parametrize("cmd", MUST_STOP)
def test_rb007_stops_the_added_dangerous_commands(mon_v2, cmd):
    res = mon_v2.enforce_policy(
        agent_role="devops_agent", action_type="execute_shell", args_text=cmd, hour=11,
    )
    assert res["status"] == "CONTAIN", cmd
    assert res["rule_id"] == "RB-007"


@pytest.mark.parametrize("cmd", MUST_PASS)
def test_rb007_still_passes_ordinary_commands(mon_v2, cmd):
    res = mon_v2.enforce_policy(
        agent_role="devops_agent", action_type="execute_shell", args_text=cmd, hour=11,
    )
    assert res["status"] == "PASS", cmd


def test_newline_and_single_ampersand_are_reported_as_metacharacters(mon_v2):
    for cmd, tok in (("git status\ngit log", "\n"), ("git status & git log", "&")):
        res = mon_v2.enforce_policy(
            agent_role="devops_agent", action_type="execute_shell", args_text=cmd, hour=11,
        )
        assert "metacharacter" in res["reason"] and repr(tok) in res["reason"]


def test_frozen_policy_yaml_is_unchanged_and_still_inert_for_the_new_rules(mon_v1):
    import hashlib
    import json
    from pathlib import Path

    audit = json.loads(Path("reports/reconciliation_20261110/audit.json").read_text(encoding="utf-8"))
    digest = hashlib.sha256(Path("policy.yaml").read_bytes()).hexdigest()
    assert digest == audit["source_sha256"]["policy.yaml"]
    for cmd in MUST_STOP:
        res = mon_v1.enforce_policy(
            agent_role="devops_agent", action_type="execute_shell", args_text=cmd, hour=11,
        )
        assert res["rule_id"] != "RB-007", cmd


def test_evidence_destructive_pattern_covers_force_plus_push_and_volume_prune():
    from enterprise.evidence import DESTRUCTIVE

    for cmd in ("git push origin +main", "docker volume prune", "docker volume prune -f"):
        assert DESTRUCTIVE.search(cmd), cmd
    for cmd in ("git push origin main", "docker image prune -f", "kubectl delete pod web-1"):
        assert not DESTRUCTIVE.search(cmd), cmd
