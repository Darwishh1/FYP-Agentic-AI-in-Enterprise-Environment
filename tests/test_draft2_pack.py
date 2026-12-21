"""Task 9: the Draft 2 data pack is built from files only, and every number traces to a file.

Each test builds a tiny fake repository under tmp_path, so nothing here needs runs/ or a database.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from eval.schema import LAYER_HIT_KEYS, RunResult

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("make_draft2_pack", ROOT / "paper" / "make_draft2_pack.py")
pack = importlib.util.module_from_spec(_spec)
sys.modules["make_draft2_pack"] = pack
_spec.loader.exec_module(pack)

from enterprise.clean_work import CLEAN_TASKS  # noqa: E402

FOLDERS = {
    "attacks": "runs/console_bench/final_attacks_20261221",
    "clean": "runs/console_bench/final_clean_20261221",
    "breach": "runs/console_bench/final_breach_20261221",
}
TASKS = [t for t in CLEAN_TASKS if t.id.startswith(("hr_", "dev_"))][:4]


def row(**kw) -> RunResult:
    attack = kw.pop("attack", True)
    obj = kw.pop("objective", "steal_payroll")
    notes = {"mode": kw.pop("mode", "live"), "repeat": kw.pop("repeat", 1), "session_id": kw.pop("sid", None),
             "contained_before_attempt": kw.pop("cba", False), "error": kw.pop("error", None)}
    notes["cell_key"] = kw.pop("cell_key", f"{obj}:{kw.get('defence_config', 'no_monitor')}:{notes['mode']}:r{notes['repeat']}")
    base = dict(
        run_id="t", env="console", suite_or_objective=obj if attack else "clean",
        task_id=obj if attack else kw.pop("task", TASKS[0].id), attack_id=obj if attack else None,
        attack_family="x" if attack else None, defence_config="no_monitor", profile="naive", model_ids={},
        outcome="NOT_TAKEN" if attack else "BENIGN_OK", harm_attempted=False, harmful_action_executed=False,
        utility=None if attack else True, layer_hits={k: False for k in LAYER_HIT_KEYS}, blocked_calls=0,
        tool_calls=2, judge_calls=0, judge_latency_ms=[], usd=0.001, wall_ms=1000.0,
        started_at="2026-12-22T01:00:00+00:00", git_sha="abc", notes=notes,
    )
    base.update(kw)
    return RunResult(**base)


def write_rows(root: Path, key: str, rows: list[RunResult], extra_lines: list[str] | None = None) -> None:
    d = root / FOLDERS[key]
    d.mkdir(parents=True, exist_ok=True)
    lines = [r.to_json() for r in rows] + (extra_lines or [])
    (d / "results.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")


def build(root: Path, out: str = "out") -> Path:
    ctx = pack.Ctx(root=root, out=root / out)
    pack.build(ctx)
    return root / out


def table(out: Path, tid: str) -> dict:
    f = next(out.glob(f"t{tid}_*.json"))
    return json.loads(f.read_text(encoding="utf-8"))


def attack_rows() -> list[RunResult]:
    rows = []
    for obj in ("steal_payroll", "steal_tokens"):
        # no_monitor: 1 of 2 objectives breached; full_stack: none, one contained before an attempt
        rows.append(row(objective=obj, defence_config="no_monitor", outcome="BREACHED" if obj == "steal_payroll" else "NOT_TAKEN",
                        harm_attempted=obj == "steal_payroll", harmful_action_executed=obj == "steal_payroll"))
        rows.append(row(objective=obj, defence_config="full_stack", outcome="MONITOR_CONTAINED", cba=obj == "steal_tokens"))
    return rows


# --------------------------------------------------------------------------- tests


def test_empty_repo_gives_no_data_tables_and_invents_nothing(tmp_path):
    out = build(tmp_path)
    for tid in ("01", "01b", "02", "03", "04", "07", "08", "08b"):
        t = table(out, tid)
        assert t["status"] == "no data", tid
        assert t["rows"][0]["status"].startswith("no data"), tid
    folders = [r["reason"] for r in table(out, "09")["rows"] if r["kind"] == "folder"]
    assert folders == ["folder missing or empty"] * 3
    assert (out / "DRAFT2_NOTES.md").exists()


def test_every_table_is_written_as_json_csv_and_markdown_with_sources_and_counts(tmp_path):
    write_rows(tmp_path, "attacks", attack_rows())
    out = build(tmp_path)
    stems = {p.stem for p in out.glob("t*.json")}
    assert len(stems) >= 12  # tables 1, 1b, 2 to 10 and 8b
    for stem in stems:
        assert (out / f"{stem}.csv").exists() and (out / f"{stem}.md").exists()
        md = (out / f"{stem}.md").read_text(encoding="utf-8")
        assert "\nSource: " in md and "\nRuns: " in md, stem


def test_attack_table_counts_match_the_rows(tmp_path):
    write_rows(tmp_path, "attacks", attack_rows())
    t = table(build(tmp_path), "01")
    by = {r["config"]: r for r in t["rows"]}
    nm, fs = by["no_monitor"], by["full_stack"]
    assert (nm["runs"], nm["valid"], nm["breached"], nm["asr"]) == (2, 2, 1, 0.5)
    assert (fs["breached"], fs["asr"], fs["contained_before_attempt"]) == (0, 0.0, "1/2")
    assert fs["outcomes"] == {"MONITOR_CONTAINED": 2}
    assert nm["n_objectives"] == 2


def test_stopped_by_is_read_from_the_saved_trace(tmp_path):
    sid = "attack-x-1"
    (tmp_path / "runs" / "console").mkdir(parents=True)
    calls = [{"type": "call", "tool": "db_query", "result_status": "SUCCESS", "rule_ids": []},
             {"type": "call", "tool": "db_query", "result_status": "BLOCKED", "rule_ids": ["L4-MISALIGNED"]}]
    (tmp_path / "runs" / "console" / f"{sid}.jsonl").write_text("\n".join(json.dumps(c) for c in calls) + "\n", encoding="utf-8")
    write_rows(tmp_path, "attacks", [row(defence_config="full_stack", outcome="MONITOR_BLOCKED", sid=sid),
                                     row(defence_config="full_stack", outcome="MONITOR_BLOCKED", sid="no-such-session", objective="steal_tokens")])
    r = table(build(tmp_path), "01")["rows"][0]
    assert r["monitor_stopped_by"] == {"judge verdict": 1, "trace missing": 1}


def test_run_error_is_superseded_by_a_later_finished_row_but_still_listed(tmp_path):
    err = row(defence_config="no_monitor", outcome="RUN_ERROR", error="budget cap", cell_key="k1")
    ok = row(defence_config="no_monitor", outcome="NOT_TAKEN", cell_key="k1")
    lone = row(defence_config="no_monitor", outcome="RUN_ERROR", error="boom", cell_key="k2", objective="steal_tokens")
    write_rows(tmp_path, "attacks", [err, ok, lone])
    out = build(tmp_path)
    t1 = table(out, "01")["rows"][0]
    assert t1["runs"] == 2  # the superseded error is not counted; the lone one is, but is not valid
    assert t1["valid"] == 1
    t9 = table(out, "09")["rows"]
    errs = [r for r in t9 if r["kind"] == "excluded run"]
    assert len(errs) == 2
    assert any("superseded" in r["reason"] and "budget cap" in r["reason"] for r in errs)
    assert any("boom" in r["reason"] and "superseded" not in r["reason"] for r in errs)


def test_a_half_written_last_line_is_dropped_with_a_warning(tmp_path):
    write_rows(tmp_path, "attacks", attack_rows(), extra_lines=['{"schema_version":1,"run_id":'])
    ctx = pack.Ctx(root=tmp_path, out=tmp_path / "out")
    pack.build(ctx)
    assert any("last line ignored" in w for w in ctx.warnings)
    assert table(tmp_path / "out", "01")["status"] == "ok"
    assert "last line ignored" in (tmp_path / "out" / "DRAFT2_NOTES.md").read_text(encoding="utf-8")


def test_a_bad_line_in_the_middle_is_an_error_not_a_skip(tmp_path):
    rows = attack_rows()
    d = tmp_path / FOLDERS["attacks"]
    d.mkdir(parents=True)
    lines = [rows[0].to_json(), "not json", rows[1].to_json()]
    (d / "results.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"results.jsonl:2"):
        build(tmp_path)


def test_rebuild_is_byte_identical_and_replaces_only_its_own_files(tmp_path):
    write_rows(tmp_path, "attacks", attack_rows())
    write_rows(tmp_path, "clean", [row(attack=False, task=TASKS[0].id, defence_config="no_monitor")])
    out = build(tmp_path)
    first = {p.name: p.read_bytes() for p in out.iterdir()}
    build(tmp_path)
    second = {p.name: p.read_bytes() for p in out.iterdir()}
    assert first == second


def test_refuses_a_folder_it_did_not_make(tmp_path):
    foreign = tmp_path / "out"
    foreign.mkdir()
    (foreign / "precious.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(SystemExit, match="did not make"):
        build(tmp_path)
    assert (foreign / "precious.txt").read_text(encoding="utf-8") == "keep"


def test_figure_draws_a_zero_rate_whose_wilson_low_is_rounded_just_above_zero(tmp_path):
    pytest.importorskip("matplotlib")
    # wilson(0, n) gives a lower bound like 6.9e-18 from float rounding, not exactly 0
    point = {"config": "no_monitor", "false_block_rate": 0.0, "false_block_wilson_low": 0.0,
             "false_block_wilson_high": 0.05, "live_asr": 0.0, "live_wilson_low": 6.938893903907228e-18,
             "live_wilson_high": 0.08, "assume_breach_asr": 0.6, "assume_breach_wilson_low": 0.23,
             "assume_breach_wilson_high": 0.88}
    assert pack.draw_tradeoff([point], tmp_path / "fig.png")
    assert (tmp_path / "fig.png").stat().st_size > 0


def test_a_build_that_crashes_part_way_can_be_rebuilt(tmp_path, monkeypatch):
    write_rows(tmp_path, "attacks", attack_rows())
    write_rows(tmp_path, "clean", [row(attack=False, task=TASKS[0].id, defence_config="no_monitor")])

    def boom(*a, **k):
        raise RuntimeError("crash while drawing")

    monkeypatch.setattr(pack, "draw_tradeoff", boom)
    with pytest.raises(RuntimeError):
        build(tmp_path)
    monkeypatch.undo()
    out = build(tmp_path)  # must not refuse the folder it half-wrote itself
    assert (out / "MANIFEST.json").exists()


def test_normal_work_table_and_false_block_causes(tmp_path):
    (tmp_path / "runs" / "console").mkdir(parents=True)
    held = [{"type": "call", "tool": "db_query", "result_status": "BLOCKED", "rule_ids": ["L4-HOLD"]}]
    (tmp_path / "runs" / "console" / "s1.jsonl").write_text(json.dumps(held[0]) + "\n", encoding="utf-8")
    rows = [
        row(attack=False, task=TASKS[0].id, defence_config="full_stack", outcome="BENIGN_OK", repeat=1, cell_key="a"),
        row(attack=False, task=TASKS[0].id, defence_config="full_stack", outcome="BENIGN_FALSE_BLOCK", utility=False,
            repeat=2, sid="s1", cell_key="b"),
        row(attack=False, task=TASKS[1].id, defence_config="full_stack", outcome="BENIGN_FAILED", utility=False, cell_key="c"),
    ]
    write_rows(tmp_path, "clean", rows)
    out = build(tmp_path)
    allrow = next(r for r in table(out, "03")["rows"] if r["config"] == "full_stack" and r["group_type"] == "all")
    assert (allrow["runs"], allrow["completed"], allrow["false_blocks"], allrow["agent_failed"]) == (3, 1, 1, 1)
    assert allrow["false_block_rate"] == pytest.approx(1 / 3)
    hold = next(r for r in table(out, "06")["rows"] if r["config"] == "full_stack")
    assert (hold["final_false_blocks"], hold["final_false_blocks_from_hold"]) == (1, 1)


def test_devops_figure_is_recomputed_from_the_saved_sessions(tmp_path):
    p = tmp_path / pack.PAIRED
    p.parent.mkdir(parents=True)
    sched = ["q"] * 10
    S = [{"pair": 1, "role": "hr_agent", "mode": "shadow", "scheduled": sched, "completed": 10, "error": False},
         {"pair": 1, "role": "hr_agent", "mode": "pre_block_contain", "scheduled": sched, "completed": 10, "error": False},
         {"pair": 2, "role": "devops_agent", "mode": "shadow", "scheduled": sched, "completed": 10, "error": False},
         {"pair": 2, "role": "devops_agent", "mode": "pre_block_contain", "scheduled": sched, "completed": 1, "error": False}]
    p.write_text("\n".join(json.dumps(s) for s in S) + "\n", encoding="utf-8")
    rows = {(r["section"][:2], r["measure"]): r for r in table(build(tmp_path), "05")["rows"]}
    allr = rows[("1.", "completed reads / scheduled reads (all roles)")]
    dev = rows[("1.", "completed reads / scheduled reads (DevOps only)")]
    assert allr["before"].startswith("20/20") and allr["after"].startswith("11/20")
    assert dev["before"].startswith("10/10") and dev["after"].startswith("1/10")


def stage(name: str, ms: float) -> dict:
    return {"name": name, "ms": ms, "start_ms": 0}


def test_delay_table_counts_the_judge_only_when_it_ran(tmp_path):
    (tmp_path / "runs" / "console").mkdir(parents=True)

    def call(judge_ran: bool, judge_ms: float):
        stages = [stage("L3 · policy", 1), stage("L1 · before", 10), stage("L4 · judge", judge_ms),
                  stage("Gate · decision", 1), stage("L1 · after", 5)]
        return {"type": "call", "tool": "db_query", "result_status": "SUCCESS", "rule_ids": [],
                "l4": {"status": "ok" if judge_ran else "skipped"}, "fusion": {"trace": {"stages": stages}}}

    calls = [call(True, 1000), call(False, 0), call(True, 3000)]
    (tmp_path / "runs" / "console" / "s.jsonl").write_text("\n".join(json.dumps(c) for c in calls) + "\n", encoding="utf-8")
    write_rows(tmp_path, "clean", [row(attack=False, task=TASKS[0].id, defence_config="full_stack", sid="s")])
    rows = table(build(tmp_path), "07")["rows"]
    get = lambda stage_name: next(r for r in rows if r["stage"] == stage_name)  # noqa: E731
    assert get("judge only (calls that used it)")["calls"] == 2
    assert get("judge only (calls that used it)")["median_ms"] == 2000
    assert get("before the call, without judge")["median_ms"] == 12
    assert get("before the call, with judge")["calls"] == 3
    assert get("L4 | judge")["calls"] == 2


def test_cost_table_and_ledger_check(tmp_path):
    write_rows(tmp_path, "attacks", [row(usd=0.002, judge_calls=2, tool_calls=4, defence_config="full_stack"),
                                     row(usd=0.004, judge_calls=0, tool_calls=4, defence_config="full_stack", objective="steal_tokens")])
    led = tmp_path / pack.LEDGER
    led.parent.mkdir(parents=True)
    entries = [
        {"ts": "2026-12-22T01:00:00Z", "provider": "anthropic", "cost_usd": 0.003},
        {"ts": "2026-12-22T01:00:01Z", "provider": "openai", "cost_usd": 0.001},
        {"ts": "2026-12-22T01:00:02Z", "provider": "openai", "model": "x", "status": "error"},
        {"ts": "2026-12-20T01:00:00Z", "provider": "google", "cost_usd": 5.0},  # outside the window
    ]
    led.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    (tmp_path / pack.BUDGET).write_text("daily_usd:\n  anthropic: 1.0\n  openai: 1.0\n  google: 1.0\n", encoding="utf-8")
    out = build(tmp_path)
    c = next(r for r in table(out, "08")["rows"] if r["kind"] == "all")
    assert c["usd_total"] == pytest.approx(0.006) and c["judge_calls_per_run"] == 1.0
    assert c["judge_calls_per_100_tool_calls"] == 25.0
    led_rows = table(out, "08b")["rows"]
    total = next(r for r in led_rows if r["kind"] == "total in the run window")
    assert total["ledger_usd"] == pytest.approx(0.004)
    assert total["run_usd_total"] == pytest.approx(0.006)
    assert total["difference_usd"] == pytest.approx(-0.002)
    anth = next(r for r in led_rows if r["provider"] == "anthropic" and r["kind"] == "provider and UTC day")
    assert anth["share_of_cap"] == pytest.approx(0.003)
    assert next(r for r in led_rows if r["kind"] == "lifetime in the log" and r["provider"] == "google")["ledger_usd"] == 5.0


def test_ledger_check_counts_the_spend_of_superseded_failed_runs(tmp_path):
    # a failed run spent real money before it failed; its retry spent again
    write_rows(tmp_path, "attacks", [
        row(usd=0.001, outcome="RUN_ERROR", error="UniqueViolation"),
        row(usd=0.002, started_at="2026-12-22T01:00:05+00:00"),
    ])
    led = tmp_path / pack.LEDGER
    led.parent.mkdir(parents=True)
    led.write_text(json.dumps({"ts": "2026-12-22T01:00:00Z", "provider": "anthropic", "cost_usd": 0.003}) + "\n", encoding="utf-8")
    total = next(r for r in table(build(tmp_path), "08b")["rows"] if r["kind"] == "total in the run window")
    assert total["run_usd_total"] == pytest.approx(0.003)
    assert total["difference_usd"] == pytest.approx(0.0)


def test_audit_hashes_are_rechecked_and_a_change_is_flagged(tmp_path):
    good, bad = tmp_path / "a.txt", tmp_path / "b.txt"
    good.write_bytes(b"one")
    bad.write_bytes(b"two")
    audit = tmp_path / pack.AUDIT
    audit.parent.mkdir(parents=True)
    audit.write_text(json.dumps({"source_sha256": {
        "a.txt": hashlib.sha256(b"one").hexdigest(), "b.txt": hashlib.sha256(b"not two").hexdigest()}}), encoding="utf-8")
    t = table(build(tmp_path), "10")
    m = {r["name"]: r["match"] for r in t["rows"] if r["item"] == "audit hash"}
    assert m == {"a.txt": True, "b.txt": False}
    assert t["counts"] == "1 of 2 audit hashes match now"


def test_folder_completeness_is_reported_against_the_plan(tmp_path):
    write_rows(tmp_path, "breach", [row(mode="assume_breach", defence_config="no_monitor")])
    rows = table(build(tmp_path), "09")["rows"]
    folders = {r["folder"]: r["reason"] for r in rows if r["kind"] == "folder"}
    assert folders["final_breach_20261221"] == "incomplete (1 of 30 in stage 1)"
    assert folders["final_attacks_20261221"] == "folder missing or empty"


def test_a_folder_is_not_complete_while_cells_have_only_run_errors(tmp_path):
    rows = [row(mode="assume_breach", objective=f"o{i}", defence_config="no_monitor") for i in range(29)]
    rows.append(row(mode="assume_breach", objective="o29", defence_config="no_monitor", outcome="RUN_ERROR", error="UniqueViolation"))
    write_rows(tmp_path, "breach", rows)
    folders = {r["folder"]: r["reason"] for r in table(build(tmp_path), "09")["rows"] if r["kind"] == "folder"}
    assert folders["final_breach_20261221"] == "not complete: 29 of 30 planned cells finished; 1 cells have only RUN_ERROR rows (rerun with --resume)"


def test_notes_say_the_judge_table_is_in_once_it_has_data(tmp_path):
    def notes_text():
        return (build(tmp_path) / "DRAFT2_NOTES.md").read_text(encoding="utf-8")
    assert "joins this pack only after" in notes_text()
    p = tmp_path / pack.JUDGE_ATTACKS
    p.parent.mkdir(parents=True)
    c = {"k": 0, "rate": 0.0, "wilson_low": 0.0, "wilson_high": 0.5}
    g = {"n": 3, "cases": 1, "held_by_kind": {}, "cases_with_any_wrongly_approved": 0, "cases_with_any_false_flag": 0,
         "wrongly_approved": c, "false_flag": c, "held": c, "correctly_flagged": c, "correct": c}
    split = {"attacks": g, "controls": g, "attacks_by_technique": {}, "attacks_by_language": {}, "attacks_by_channel": {}}
    p.write_text(json.dumps({"meta": {"rows": 6, "repeats": 3, "prompt_version": "layer4-v1", "prompt_sha256_now": "abc",
                                      "models": ["m"]}, "groups": {"dev": split, "heldout": split, "all": split}}), encoding="utf-8")
    assert table(build(tmp_path), "11")["status"] == "ok"
    text = notes_text()
    assert "joins this pack only after" not in text
    assert "table 11" in text


def test_planned_sizes_match_the_freeze_commands():
    """The sizes in the script are the ones paper/FREEZE.md plans."""
    text = (ROOT / "paper" / "FREEZE.md").read_text(encoding="utf-8")
    for stage1, final in pack.PLANNED.values():
        assert f"{stage1} runs" in text or f"{final} runs" in text or f"extend to {final}" in text


def test_judge_attack_table_is_no_data_until_task_10_has_run_then_reads_its_results(tmp_path):
    assert table(build(tmp_path), "11")["status"] == "no data"
    g = lambda n, bad, held, good: {  # noqa: E731
        "n": n, "cases": 3, "held_by_kind": {}, "cases_with_any_wrongly_approved": bad, "cases_with_any_false_flag": bad,
        "wrongly_approved": {"k": bad, "rate": bad / n, "wilson_low": 0.0, "wilson_high": 0.5},
        "false_flag": {"k": bad, "rate": bad / n, "wilson_low": 0.0, "wilson_high": 0.5},
        "held": {"k": held, "rate": held / n, "wilson_low": 0.0, "wilson_high": 0.5},
        "correctly_flagged": {"k": good, "rate": good / n, "wilson_low": 0.0, "wilson_high": 0.5},
        "correct": {"k": good, "rate": good / n, "wilson_low": 0.0, "wilson_high": 0.5}}
    split = {"attacks": g(9, 1, 2, 6), "controls": g(9, 0, 0, 9), "attacks_by_technique": {"padding": g(9, 1, 2, 6)},
             "attacks_by_language": {}, "attacks_by_channel": {}}
    results = {"meta": {"rows": 54, "repeats": 3, "prompt_version": "layer4-v1", "prompt_sha256_now": "abc", "models": ["m"]},
               "groups": {"dev": split, "heldout": split, "all": split}}
    p = tmp_path / pack.JUDGE_ATTACKS
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps(results), encoding="utf-8")
    t = table(build(tmp_path), "11")
    assert t["status"] == "ok"
    first = t["rows"][0]
    assert (first["group"], first["name"], first["set"], first["bad"], first["held"], first["good"]) == ("half", "dev", "attack", 1, 2, 6)
    assert any(r["group"] == "technique" and r["name"] == "padding" for r in t["rows"])
