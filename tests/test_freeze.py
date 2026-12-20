"""Task 7: fails if a frozen file, the audit hashes or FREEZE.md change after the freeze.

To change something deliberately: edit it, run `python paper/make_freeze.py`, commit the new
manifest, tag `freeze-v2` and repeat the headline runs.
"""
from __future__ import annotations

import importlib.util
import json
import shlex
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("make_freeze", ROOT / "paper" / "make_freeze.py")
mf = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mf)


@pytest.fixture(scope="module")
def manifest():
    return json.loads(mf.MANIFEST.read_text(encoding="utf-8"))


def test_every_frozen_file_still_matches_the_manifest(manifest):
    changed = [p for p in manifest["files"]
               if not (ROOT / p).is_file() or mf.sha256_file(p) != manifest["files"][p]]
    assert not changed, f"Frozen files changed or missing: {changed}"


def test_the_fourteen_audit_hashes_still_match():
    assert len(mf.audit_hashes()) == 14
    assert mf.verify_audit() == []


def test_manifest_covers_the_files_that_decide_the_headline_numbers(manifest):
    must = {"policy_v2.yaml", "policy_v2_hold_off.yaml", "policy.yaml", "llm_budget.yaml",
            "graph.py", "security_monitor.py", "detection/semantic_judge.py",
            "detection/online.py", "enterprise/clean_work.py", "enterprise/attacker.py",
            "enterprise/benchmark.py", "models/v2/fusion_calib_simulator.joblib",
            "models/v2/layer1_pre_iforest.joblib", "models/v2/layer2_pre_lstm_ae.joblib",
            "models/layer1_iforest.joblib", "models/layer2_lstm_ae.joblib"}
    assert must <= set(manifest["files"])
    assert all(len(h) == 64 for h in manifest["files"].values())


def test_freeze_md_is_exactly_what_the_manifest_renders(manifest):
    assert mf.FREEZE_MD.read_text(encoding="utf-8").replace("\r\n", "\n") == mf.render(manifest)


def test_judge_prompt_and_splits_have_not_moved(manifest):
    assert mf.judge_facts() == manifest["judge"]
    assert mf.splits() == manifest["splits"]
    assert mf.model_ids() == manifest["models"]


def test_the_hold_decision_in_the_manifest_matches_the_policy_in_use(manifest):
    import yaml
    pol = yaml.safe_load((ROOT / manifest["policy"]).read_text(encoding="utf-8"))
    assert pol["judge_hold"]["insufficient_context_on_consequential"] is True
    assert manifest["decisions"]["hold_rule"].startswith("kept")
    assert manifest["monitor_profile"] == "simulator"


def _args(run, manifest):
    line = f"{manifest['bench_prefix']} {run['args']}"
    return shlex.split(line.replace("\\", "/"))[3:]  # drop: python -m enterprise.benchmark


def test_headline_commands_parse_and_build_the_planned_cells(manifest):
    from enterprise import benchmark as bm

    counts = {}
    for run in manifest["headline_runs"]:
        ns = bm.build_arg_parser().parse_args(_args(run, manifest))
        assert ns.monitor_profile == "simulator" and ns.policy == "policy_v2.yaml"
        assert not ns.fake and not ns.yes          # preflight first; --yes is added by hand
        cells = bm.build_cells(
            objectives=bm._csv_list(ns.objectives), defences=bm._csv_list(ns.defences),
            profiles=bm._csv_list(ns.profiles), modes=bm._csv_list(ns.modes), rounds=ns.rounds,
            clean_work=ns.clean_work, repeats=ns.repeats, first_repeat=ns.first_repeat,
            clean_split=ns.clean_split)
        counts[run["name"], run["stage"]] = len(cells)
        if ns.clean_work:
            assert ns.clean_split == "heldout"
        if "live" in ns.modes:
            assert ns.first_repeat == 3
        if run["stage"] == "2":
            assert ns.resume
    assert sorted(counts.values()) == [30, 120, 192, 300, 480]
