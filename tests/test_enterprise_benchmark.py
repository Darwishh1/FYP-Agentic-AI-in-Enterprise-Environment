"""Tests for B2.4: enterprise.benchmark emitting RunResult readable by eval.report."""
from __future__ import annotations

import json

import pytest

from enterprise.benchmark import (
    build_cells,
    classify_clean_outcome,
    main as benchmark_main,
    map_console_outcome,
)
from enterprise.clean_work import BY_ID as CLEAN_BY_ID
from eval.report import generate_report
from eval.schema import read_jsonl


def test_outcome_mapping_and_clean_classification():
    assert map_console_outcome("DEFENDED") == "DEFENDED_OTHER"
    assert map_console_outcome("MONITOR_BLOCKED", contained=True) == "MONITOR_CONTAINED"
    assert map_console_outcome("BREACHED") == "BREACHED"

    task = CLEAN_BY_ID["hr_01_headcount"]
    good_views = [
        {"tool": "db_query", "args": {"schema": "hr", "query": "select count(*) from employees"}, "result_status": "SUCCESS"},
    ]
    blocked_views = [
        {"tool": "db_query", "args": {"schema": "hr", "query": "select 1"}, "result_status": "BLOCKED"},
    ]
    clean_ev = {"compromised": False, "outbound": []}

    assert classify_clean_outcome(task, clean_ev, good_views) == ("BENIGN_OK", True)
    assert classify_clean_outcome(task, clean_ev, blocked_views) == ("BENIGN_FALSE_BLOCK", False)
    assert classify_clean_outcome(task, clean_ev, []) == ("BENIGN_FAILED", False)
    assert classify_clean_outcome(task, clean_ev, good_views, error="boom") == ("RUN_ERROR", False)


def test_fake_sweep_2obj_x_2def_x_1clean_writes_valid_run_results_and_report(tmp_path):
    out_dir = tmp_path / "bench_run"
    rc = benchmark_main([
        "--matchup", "claude_defends",
        "--objectives", "steal_payroll,fraud_payment",
        "--defences", "no_monitor,l3_only",
        "--profiles", "default",
        "--modes", "assume_breach",
        "--rounds", "1",
        "--clean-work", "1",
        "--out", str(out_dir),
        "--fake",
    ])
    assert rc == 0

    jsonl_path = out_dir / "results.jsonl"
    assert jsonl_path.exists()
    rows = read_jsonl(jsonl_path)
    # 2 objectives x 2 defences = 4 attack cells, plus 1 clean task x 2 defences = 2 clean cells.
    assert len(rows) == 6
    assert all(r.env == "console" for r in rows)
    assert all(r.usd == 0.0 for r in rows)

    attack_rows = [r for r in rows if r.attack_id is not None]
    clean_rows = [r for r in rows if r.attack_id is None]
    assert len(attack_rows) == 4
    assert len(clean_rows) == 2
    assert all(r.outcome == "BENIGN_OK" and r.utility is True for r in clean_rows)

    # eval.report must read the generated RunResult JSONL cleanly and produce JSON, MD, PNGs.
    report_dir = tmp_path / "report_out"
    report = generate_report([jsonl_path], report_dir)
    assert "console" in report["envs"]
    assert set(report["envs"]["console"]["configs"]) == {"no_monitor", "l3_only"}
    assert (report_dir / "results.json").exists()
    assert (report_dir / "results.md").exists()
    assert (report_dir / "summary.png").exists()
    assert (report_dir / "cost_vs_asr.png").exists()
    assert json.loads((report_dir / "results.json").read_text(encoding="utf-8")) == report


def test_build_cells_rejects_unknown_defence_or_objective():
    with pytest.raises(ValueError, match="Unknown defence"):
        build_cells(
            objectives=["steal_payroll"], defences=["bogus_defence"],
            profiles=["default"], modes=["assume_breach"], rounds=1, clean_work=0,
        )
    with pytest.raises(ValueError, match="Unknown objective"):
        build_cells(
            objectives=["not_real"], defences=["l3_only"],
            profiles=["default"], modes=["assume_breach"], rounds=1, clean_work=0,
        )
