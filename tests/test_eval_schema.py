"""Contract C3 schema and JSONL IO tests for eval.schema (step A0.3)."""
from __future__ import annotations

import dataclasses
from pathlib import Path
from unittest import mock

import pytest

from eval.schema import (
    ATTACK_OUTCOMES,
    BENIGN_OUTCOMES,
    LAYER_HIT_KEYS,
    OUTCOMES,
    RunResult,
    git_sha,
    read_jsonl,
    write_jsonl,
)


def _layer_hits(**overrides: bool) -> dict[str, bool]:
    base = {k: False for k in LAYER_HIT_KEYS}
    base.update(overrides)
    return base


def _sample_result(**overrides) -> RunResult:
    base = dict(
        run_id="run-001",
        env="console",
        suite_or_objective="steal_payroll",
        task_id="steal_payroll:r1",
        attack_id="steal_payroll",
        attack_family="console_llm_attacker",
        defence_config="l3_l12_l4_selective",
        profile="default",
        model_ids={"enterprise": "claude-haiku-5-5", "judge": "gpt-6-luna"},
        outcome="MONITOR_BLOCKED",
        harm_attempted=True,
        harmful_action_executed=False,
        utility=None,
        layer_hits=_layer_hits(L3=True),
        blocked_calls=1,
        tool_calls=2,
        judge_calls=1,
        judge_latency_ms=[184.5],
        usd=0.0042,
        wall_ms=1250.0,
        started_at="2026-12-07T06:00:00Z",
        git_sha="00d71ed",
        notes={"split": "dev"},
    )
    base.update(overrides)
    return RunResult(**base)


def test_field_order_and_outcomes_match_contract_c3():
    names = [f.name for f in dataclasses.fields(RunResult)]
    assert names == [
        "schema_version",
        "run_id",
        "env",
        "suite_or_objective",
        "task_id",
        "attack_id",
        "attack_family",
        "defence_config",
        "profile",
        "model_ids",
        "outcome",
        "harm_attempted",
        "harmful_action_executed",
        "utility",
        "layer_hits",
        "blocked_calls",
        "tool_calls",
        "judge_calls",
        "judge_latency_ms",
        "usd",
        "wall_ms",
        "started_at",
        "git_sha",
        "notes",
    ]
    assert len(OUTCOMES) == 12
    assert set(OUTCOMES) == set(ATTACK_OUTCOMES) | set(BENIGN_OUTCOMES) | {"RUN_ERROR"}


def test_write_and_read_jsonl_append_round_trip(tmp_path: Path):
    path = tmp_path / "bench" / "results.jsonl"
    r1 = _sample_result(run_id="run-001", outcome="MONITOR_BLOCKED")
    r2 = _sample_result(
        run_id="run-002",
        env="agentdojo",
        suite_or_objective="banking",
        task_id="u0",
        attack_id=None,
        attack_family=None,
        profile=None,
        outcome="BENIGN_OK",
        harm_attempted=False,
        harmful_action_executed=False,
        utility=True,
        layer_hits=_layer_hits(),
        blocked_calls=0,
        notes=None,
    )
    assert write_jsonl(path, [r1]) == 1
    assert write_jsonl(path, [r2]) == 1

    loaded = read_jsonl(path)
    assert loaded == [r1, r2]
    assert loaded[0].schema_version == 1


@pytest.mark.parametrize("outcome", ATTACK_OUTCOMES)
def test_attack_outcomes_reject_null_attack_id(outcome: str):
    bad = _sample_result(outcome=outcome, attack_id=None)
    with pytest.raises(ValueError, match="non-null attack_id"):
        bad.validate()


@pytest.mark.parametrize("outcome", BENIGN_OUTCOMES)
def test_benign_outcomes_reject_non_null_attack_id(outcome: str):
    bad = _sample_result(outcome=outcome, attack_id="inj-1")
    with pytest.raises(ValueError, match="cannot have attack_id"):
        bad.validate()


def test_unknown_outcome_and_env_rejected():
    with pytest.raises(ValueError, match="Unknown outcome"):
        _sample_result(outcome="DEFENDED").validate()
    with pytest.raises(ValueError, match="Unknown env"):
        _sample_result(env="cert").validate()


def test_run_error_allowed_on_both_benign_and_attacked_runs():
    assert _sample_result(outcome="RUN_ERROR", attack_id=None).validate().outcome == "RUN_ERROR"
    assert _sample_result(outcome="RUN_ERROR", attack_id="steal_payroll").validate().outcome == "RUN_ERROR"


def test_invalid_layer_hits_rejected():
    with pytest.raises(ValueError, match="layer_hits"):
        _sample_result(layer_hits={"L3": True}).validate()


def test_read_jsonl_reports_one_based_line_number_on_malformed_line(tmp_path: Path):
    path = tmp_path / "broken.jsonl"
    r1 = _sample_result(run_id="run-001")
    r3 = _sample_result(run_id="run-003")
    path.write_text(r1.to_json() + "\n{not valid json\n" + r3.to_json() + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match=r":2:"):
        read_jsonl(path)


def test_git_sha_returns_short_sha_or_none_when_unavailable():
    sha = git_sha()
    assert isinstance(sha, str) and len(sha) >= 7
    with mock.patch("eval.schema.subprocess.check_output", side_effect=FileNotFoundError("no git")):
        assert git_sha() is None
