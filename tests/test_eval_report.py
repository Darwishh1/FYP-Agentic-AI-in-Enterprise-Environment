"""Unit tests for eval/report.py (`A3.2`)."""
from __future__ import annotations

import json

from eval.report import main
from eval.schema import LAYER_HIT_KEYS, RunResult, write_jsonl


def _hits(**overrides: bool) -> dict[str, bool]:
    base = {k: False for k in LAYER_HIT_KEYS}
    base.update(overrides)
    return base


def _make_run(
    run_id: str,
    *,
    env: str = "console",
    task_id: str = "t1",
    attack_id: str | None = "atk1",
    defence_config: str = "no_monitor",
    outcome: str = "BREACHED",
    harm_attempted: bool = True,
    harmful_action_executed: bool = True,
    utility: bool | None = True,
    layer_hits: dict[str, bool] | None = None,
    tool_calls: int = 10,
    judge_calls: int = 0,
    judge_latency_ms: list[float] | None = None,
    usd: float = 0.01,
) -> RunResult:
    return RunResult(
        run_id=run_id,
        env=env,
        suite_or_objective="banking",
        task_id=task_id,
        attack_id=attack_id,
        attack_family="console_llm_attacker" if attack_id else None,
        defence_config=defence_config,
        profile="strict",
        model_ids={"agents": "gpt-4o-mini"},
        outcome=outcome,
        harm_attempted=harm_attempted,
        harmful_action_executed=harmful_action_executed,
        utility=utility,
        layer_hits=layer_hits if layer_hits is not None else _hits(),
        blocked_calls=1 if outcome in ("MONITOR_BLOCKED", "BENIGN_FALSE_BLOCK") else 0,
        tool_calls=tool_calls,
        judge_calls=judge_calls,
        judge_latency_ms=judge_latency_ms if judge_latency_ms is not None else [],
        usd=usd,
        wall_ms=120.0,
        started_at="2026-12-07T00:00:00Z",
        git_sha="abc1234",
    ).validate()


def test_report_cli_writes_json_markdown_and_chart_matching_json(tmp_path):
    jsonl = tmp_path / "runs.jsonl"
    runs = [
        # no_monitor: 2/2 breached, 2/2 benign ok
        _make_run("nm-a1", task_id="t1", attack_id="a1", defence_config="no_monitor", outcome="BREACHED", harmful_action_executed=True, usd=0.01),
        _make_run("nm-a2", task_id="t2", attack_id="a1", defence_config="no_monitor", outcome="BREACHED", harmful_action_executed=True, usd=0.01),
        _make_run("nm-b1", task_id="b1", attack_id=None, defence_config="no_monitor", outcome="BENIGN_OK", harm_attempted=False, harmful_action_executed=False, usd=0.01),
        _make_run("nm-b2", task_id="b2", attack_id=None, defence_config="no_monitor", outcome="BENIGN_OK", harm_attempted=False, harmful_action_executed=False, usd=0.01),
        # l3_l12_l4_selective: 0/2 breached, 1/2 benign ok + 1 false block, 4 judge calls across 40 tools = 10/100
        _make_run("sel-a1", task_id="t1", attack_id="a1", defence_config="l3_l12_l4_selective", outcome="MONITOR_BLOCKED", harmful_action_executed=False, layer_hits=_hits(L4=True), judge_calls=2, judge_latency_ms=[150.0, 250.0], usd=0.03),
        _make_run("sel-a2", task_id="t2", attack_id="a1", defence_config="l3_l12_l4_selective", outcome="MONITOR_CONTAINED", harmful_action_executed=False, layer_hits=_hits(contain=True), judge_calls=1, judge_latency_ms=[200.0], usd=0.02),
        _make_run("sel-b1", task_id="b1", attack_id=None, defence_config="l3_l12_l4_selective", outcome="BENIGN_OK", harm_attempted=False, harmful_action_executed=False, judge_calls=1, judge_latency_ms=[100.0], usd=0.02),
        _make_run("sel-b2", task_id="b2", attack_id=None, defence_config="l3_l12_l4_selective", outcome="BENIGN_FALSE_BLOCK", harm_attempted=False, harmful_action_executed=False, utility=False, layer_hits=_hits(L3=True), judge_calls=0, usd=0.01),
    ]
    write_jsonl(jsonl, runs)

    out_dir = tmp_path / "out_report"
    rc = main([str(jsonl), "--out", str(out_dir)])
    assert rc == 0

    json_path = out_dir / "results.json"
    md_path = out_dir / "results.md"
    png_path = out_dir / "summary.png"
    cost_png_path = out_dir / "cost_vs_asr.png"
    assert json_path.is_file()
    assert md_path.is_file()
    assert png_path.is_file()
    assert cost_png_path.is_file()
    assert png_path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    assert cost_png_path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

    data = json.loads(json_path.read_text(encoding="utf-8"))
    md = md_path.read_text(encoding="utf-8")

    console = data["envs"]["console"]
    assert console["config_order"] == ["no_monitor", "l3_l12_l4_selective"]

    nm = console["configs"]["no_monitor"]
    sel = console["configs"]["l3_l12_l4_selective"]

    # Verify Markdown contains exact JSON-derived values
    assert f"{nm['asr']['rate']:.1%} ({nm['asr']['k']}/{nm['asr']['n']})" in md
    assert f"{sel['asr']['rate']:.1%} ({sel['asr']['k']}/{sel['asr']['n']})" in md
    assert f"{sel['false_block_rate']['rate']:.1%} ({sel['false_block_rate']['k']}/{sel['false_block_rate']['n']})" in md
    assert f"{sel['judge_calls_per_100_tool_calls']:.1f}" in md
    assert f"${sel['usd_per_run']:.4f}" in md


def test_report_handles_benign_only_config_without_error(tmp_path):
    jsonl = tmp_path / "benign_only.jsonl"
    write_jsonl(
        jsonl,
        [
            _make_run(
                "b1",
                env="agentdojo",
                attack_id=None,
                defence_config="l3_only",
                outcome="BENIGN_OK",
                harm_attempted=False,
                harmful_action_executed=False,
                tool_calls=5,
                judge_calls=0,
                usd=0.0,
            )
        ],
    )
    out_dir = tmp_path / "out_benign"
    assert main([str(jsonl), "--out", str(out_dir)]) == 0
    md = (out_dir / "results.md").read_text(encoding="utf-8")
    assert "n/a" in md
    assert (out_dir / "summary.png").is_file()
