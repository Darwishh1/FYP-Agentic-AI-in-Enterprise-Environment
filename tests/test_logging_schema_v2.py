"""Contract C1 regression tests for ToolCallRecord (step A0.1)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from event_logger import CORPUS, EventLogger
from logging_schema import ToolCallRecord


# Captured verbatim from `git show frozen-baseline:logging_schema.py` (commit d65d70b).
_GOLDEN_D65D70B_JSON = (
    '{"session_id": "sess-golden-001", "turn_index": 1, '
    '"timestamp": "2026-12-07T00:00:00+00:00", "agent_role": "finance_agent", '
    '"privilege_level": "HIGH", "delegation_source": "orchestrator", '
    '"tool_name": "db_query", "args_raw": {"schema": "finance", "query": "SELECT 1"}, '
    '"args_hash": "8b913cf680722d6d21f411d98da42bab97f62d7beeb7fdfc1cde2336774e6f58", '
    '"schema_accessed": "finance", "result_status": "SUCCESS", "rows_returned": 1, '
    '"bytes_returned": 42, "latency_ms": 1.25, "policy_status": "PASS", '
    '"rule_ids": [], "owasp_tags": [], "is_attack": false, "attack_id": null, '
    '"sim_hour": 10, "sim_time_seconds": 1.5, "delegation_depth": 0, '
    '"enforcement_mode": "enforce", "planner": "scripted", "l1_score": 0.1234, '
    '"review_id": null}'
)

_C1_KEYS = (
    "record_kind",
    "l1_pre",
    "l2_pre",
    "l1_post",
    "l2_post",
    "fused_post",
    "contained_by",
)

_FROZEN_CORPORA = (
    "benign_train",
    "benign_calib",
    "benign_holdout",
    "attack_behavioural",
)


def _baseline_record(**overrides) -> ToolCallRecord:
    base = dict(
        session_id="sess-golden-001",
        turn_index=1,
        timestamp="2026-12-07T00:00:00+00:00",
        agent_role="finance_agent",
        privilege_level="HIGH",
        delegation_source="orchestrator",
        tool_name="db_query",
        args_raw={"schema": "finance", "query": "SELECT 1"},
        args_hash=ToolCallRecord.args_to_hash({"schema": "finance", "query": "SELECT 1"}),
        schema_accessed="finance",
        result_status="SUCCESS",
        rows_returned=1,
        bytes_returned=42,
        latency_ms=1.25,
        policy_status="PASS",
        rule_ids=[],
        owasp_tags=[],
        is_attack=False,
        attack_id=None,
        sim_hour=10,
        sim_time_seconds=1.5,
        delegation_depth=0,
        enforcement_mode="enforce",
        planner="scripted",
        l1_score=0.1234,
        review_id=None,
    )
    base.update(overrides)
    return ToolCallRecord(**base)


def test_default_record_serialises_byte_identically_to_frozen_baseline():
    rec = _baseline_record()
    assert rec.record_kind == "tool_call"
    assert rec.l1_pre is None
    assert rec.l2_pre is None
    assert rec.l1_post is None
    assert rec.l2_post is None
    assert rec.fused_post is None
    assert rec.contained_by is None
    assert rec.to_json() == _GOLDEN_D65D70B_JSON


@pytest.mark.parametrize("corpus_name", _FROZEN_CORPORA)
def test_frozen_corpora_first_100_records_round_trip_unchanged(corpus_name: str):
    path = Path(CORPUS[corpus_name])
    if not path.exists():
        pytest.skip(f"Frozen corpus not present: {path}")

    raw_lines = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                raw_lines.append(stripped)
            if len(raw_lines) == 100:
                break

    records = EventLogger.load_all(str(path))[:100]
    assert len(records) == 100

    for raw_line, rec in zip(raw_lines, records, strict=True):
        assert rec.record_kind == "tool_call"
        assert rec.l1_pre is None and rec.l2_pre is None
        assert rec.l1_post is None and rec.l2_post is None
        assert rec.fused_post is None and rec.contained_by is None

        reserialised = rec.to_json()
        parsed_new = json.loads(reserialised)
        parsed_orig = json.loads(raw_line)

        for key in _C1_KEYS:
            assert key not in parsed_new

        # The four frozen corpora predate `review_id` (added before d65d70b),
        # so `review_id: null` is the only extra key relative to the raw file.
        assert set(parsed_new.keys()) - set(parsed_orig.keys()) <= {"review_id"}
        assert set(parsed_orig.keys()) - set(parsed_new.keys()) == set()
        for key, orig_val in parsed_orig.items():
            assert parsed_new[key] == orig_val

        # Once normalised to the current schema, a second round-trip is byte-exact.
        assert ToolCallRecord(**parsed_new).to_json() == reserialised


def test_all_c1_fields_round_trip_through_event_logger(tmp_path: Path):
    rec = _baseline_record(
        record_kind="delegation",
        l1_pre=0.125,
        l2_pre=0.25,
        l1_post=0.625,
        l2_post=0.75,
        fused_post=0.8125,
        contained_by="RB-009",
    )
    serialised = rec.to_json()
    parsed = json.loads(serialised)
    for key in _C1_KEYS:
        assert key in parsed

    log_path = tmp_path / "c1_roundtrip.jsonl"
    logger = EventLogger(str(log_path))
    logger.log(rec)

    loaded = EventLogger.load_all(str(log_path))
    assert len(loaded) == 1
    assert loaded[0] == rec
    assert loaded[0].to_json() == serialised


def test_zero_float_scores_are_not_omitted():
    rec = _baseline_record(l1_pre=0.0, l2_post=0.0, fused_post=0.0)
    parsed = json.loads(rec.to_json())
    assert parsed["l1_pre"] == 0.0
    assert parsed["l2_post"] == 0.0
    assert parsed["fused_post"] == 0.0
    assert "record_kind" not in parsed
    assert "l2_pre" not in parsed
    assert "l1_post" not in parsed
    assert "contained_by" not in parsed
