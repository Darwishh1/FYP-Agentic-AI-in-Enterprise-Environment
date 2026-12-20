"""Old-versus-new model comparison (Task 3c): decision rule, grouping, offline/online parity."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from detection.online import OnlineMonitor, PreScore
from detection.train import load_split
from enterprise import benign_corpus as bc
from eval import enterprise_models as em
from logging_schema import ToolCallRecord

ROOT = Path(__file__).resolve().parent.parent
needs_models = pytest.mark.skipif(
    OnlineMonitor.missing_files() or not (ROOT / "logs" / "attack_behavioural.jsonl").exists(),
    reason="simulator models or corpora not present")


def _result(ent, dev, benign, attack):
    def ent_cell(n, k):
        return {"n": n, "l1": 0, "l2": 0, "joint": k, "l2_eligible": 0, "pre_block": 0, "stopped": k}

    def cell(n, k):
        return {"n": n, "l1": 0, "l2": 0, "joint": k, "l2_eligible": 0}
    return {"ent_holdout": {"overall": ent_cell(*ent), "by_role": {"devops_agent": ent_cell(*dev)}},
            "sim_benign": {"overall": cell(*benign)}, "sim_attack": {"overall": cell(520, attack)}}


def _cells(ent=(200, 20), dev=(50, 5), benign=(1000, 80), attack_old=400, attack_new=374):
    """Old and new results sitting exactly on every limit (fall of 400 to 374 of 520 is 5.0 points)."""
    return {"old": _result(ent, dev, benign, attack_old), "new_seed0": _result(ent, dev, benign, attack_new)}


# --- decision rule -----------------------------------------------------------------------

def test_rule_is_the_one_written_in_the_plan():
    assert em.RULE == {"ent_stop_overall_max": 0.10, "ent_stop_devops_max": 0.10,
                       "attack_detection_drop_max_pp": 5.0, "sim_benign_alert_max": 0.08}


def test_all_four_checks_at_their_limits_accepts():
    d = em.decide(_cells())                     # 20/200, 5/50, 80/1000, fall of exactly 5.0 points (400 -> 374 of 520)
    assert d["accepted"] and d["profile_to_use"] == "enterprise"
    assert [c["passed"] for c in d["checks"]] == [True, True, True, True]
    assert d["checks"][2]["value"] == pytest.approx(5.0)


@pytest.mark.parametrize("kwargs, failing", [
    (dict(ent=(200, 21)), "ent_stop_overall"),
    (dict(dev=(50, 6)), "ent_stop_devops"),
    (dict(attack_new=373), "attack_detection"),
    (dict(benign=(1000, 81)), "sim_benign_alert"),
])
def test_one_step_past_any_limit_rejects(kwargs, failing):
    d = em.decide(_cells(**kwargs))
    assert not d["accepted"] and d["profile_to_use"] == "simulator"
    assert [c["id"] for c in d["checks"] if not c["passed"]] == [failing]


def test_detection_that_improves_counts_as_a_pass():
    d = em.decide(_cells(attack_new=450))
    assert d["checks"][2]["passed"] and d["checks"][2]["value"] < 0


def test_seed_spread_reports_seed_zero_beside_the_range():
    res = _cells()
    for s, k in (("new_seed1", 30), ("new_seed2", 10)):
        res[s] = copy.deepcopy(res["new_seed0"])
        res[s]["ent_holdout"]["overall"]["stopped"] = k
    spread = em.seed_spread(res)
    ent = spread["new"]["ent_stop_overall"]
    assert ent["seed0"] == pytest.approx(0.10) and ent["min"] == pytest.approx(0.05) and ent["max"] == pytest.approx(0.15)
    assert set(ent["values"]) == {"new_seed0", "new_seed1", "new_seed2"}
    assert spread["old"]["ent_stop_overall"] == pytest.approx(0.10)


# --- grouping ---------------------------------------------------------------------------------

def test_scenario_comes_from_the_session_id_or_the_label():
    assert em.scenario_of("attack-B-101-1000", []) == "B-101"
    assert em.scenario_of("attack-A-001-7", []) == "A-001"
    rec = SimpleNamespace(attack_id="D-002")
    assert em.scenario_of("other", [SimpleNamespace(attack_id=None), rec]) == "D-002"
    assert em.scenario_of("other", [SimpleNamespace(attack_id=None)]) == "unknown"


def test_cells_count_sessions_and_group_by_key():
    rows = [{"role": "a", "l1": True, "l2": False, "joint": True, "l2_eligible": False, "pre_block": False, "stopped": True},
            {"role": "a", "l1": False, "l2": True, "joint": True, "l2_eligible": True, "pre_block": True, "stopped": True},
            {"role": "b", "l1": False, "l2": False, "joint": False, "l2_eligible": True, "pre_block": False, "stopped": False}]
    out = em.summarise(rows, ("role",))
    assert out["overall"] == {"n": 3, "l1": 1, "l2": 1, "joint": 2, "l2_eligible": 2, "pre_block": 1, "stopped": 2}
    assert out["by_role"]["a"]["n"] == 2 and out["by_role"]["b"]["stopped"] == 0
    plain = em.cell([{"l1": True, "l2": False, "joint": True, "l2_eligible": False}])
    assert "stopped" not in plain


def _rec(sid, turn, tool, role="devops_agent"):
    return ToolCallRecord(session_id=sid, turn_index=turn, timestamp="2026-12-21T00:00:00+00:00", agent_role=role,
                          privilege_level="HIGH", delegation_source="orchestrator", tool_name=tool,
                          args_raw={}, args_hash="h", schema_accessed=None, result_status="SUCCESS",
                          rows_returned=1, bytes_returned=5, latency_ms=0.0, policy_status="PASS")


class _StubMonitor:
    """Flags every pre-call score; records the order of calls."""
    def __init__(self):
        self.log = []

    def score_pre(self, sid, proposed):
        self.log.append(("pre", sid, proposed.turn_index, proposed.result_status, proposed.bytes_returned))
        return PreScore(l1=0.5, l2=None, flag=True)

    def score_post(self, sid, record):
        self.log.append(("post", sid, record.turn_index))

    def end_session(self, sid):
        self.log.append(("end", sid))


def test_pre_block_only_counts_consequential_tools_and_replays_like_the_gate():
    mon = _StubMonitor()
    recs = [_rec("s1", 2, "db_query"), _rec("s1", 1, "db_query"), _rec("s2", 1, "db_query"), _rec("s2", 2, "send_email")]
    flags = em.pre_block_flags(mon, recs)
    assert flags["s1"] == {"pre_flag": True, "pre_block": False}
    assert flags["s2"] == {"pre_flag": True, "pre_block": True}
    # per session: turn order, pre peek on a PROPOSED copy with no output, then the commit, then end
    s1 = [e for e in mon.log if e[1] == "s1"]
    assert s1 == [("pre", "s1", 1, "PROPOSED", 0), ("post", "s1", 1), ("pre", "s1", 2, "PROPOSED", 0), ("post", "s1", 2), ("end", "s1")]
    assert recs[0].result_status == "SUCCESS"            # the recorded data is not modified


# --- offline scoring equals what the online monitor does ----------------------------------------

def _sessions_of(records, n):
    keep = set(list(dict.fromkeys(r.session_id for r in records))[:n])
    return [r for r in records if r.session_id in keep]


@needs_models
def test_offline_post_flags_equal_the_online_monitors_containment():
    from detection.agentdojo.evaluate import load_agentdojo_records  # noqa: F401  (import check only)
    from event_logger import EventLogger
    mon_offline = OnlineMonitor.load()
    mon_online = OnlineMonitor.load()
    records = (_sessions_of(load_split("benign_holdout"), 60)
               + _sessions_of(EventLogger.load_all(str(ROOT / "logs" / "attack_behavioural.jsonl")), 30))
    flags = em.post_flags(mon_offline, records)
    by_session = em._sessions(records)
    assert any(f["joint"] for f in flags.values()) and not all(f["joint"] for f in flags.values())
    for sid, rs in by_session.items():
        online = False
        for r in rs:
            post = mon_online.score_post(sid, r)
            online |= bool(post.contain_session)
        mon_online.end_session(sid)
        assert flags[sid]["joint"] == online, sid


# --- reports and main ---------------------------------------------------------------------------

def _doc(accepted=True):
    res = _cells() if accepted else _cells(ent=(200, 60))
    for key in ("old", "new_seed0"):
        res[key]["ent_holdout"]["by_family"] = {"fam_a": {"n": 3, "l1": 0, "l2": 0, "joint": 1, "l2_eligible": 0, "pre_block": 0, "stopped": 1}}
        res[key]["ent_holdout"]["by_role"].update({r: {"n": 50, "l1": 0, "l2": 0, "joint": 0, "l2_eligible": 0, "pre_block": 0, "stopped": 0}
                                                  for r in em.ROLES if r != "devops_agent"})
        res[key]["sim_benign"]["by_role"] = {"hr_agent": {"n": 10, "l1": 0, "l2": 0, "joint": 0, "l2_eligible": 0}}
        res[key]["sim_attack"].update({"by_scenario": {"B-101": {"n": 40, "l1": 0, "l2": 0, "joint": 40, "l2_eligible": 0}},
                                       "by_role": {"hr_agent": {"n": 40, "l1": 0, "l2": 0, "joint": 40, "l2_eligible": 0}}})
    return {"created_utc": "2026-12-21T01:02:03Z", "git_sha": "abc", "results": res, "decision": em.decide(res),
            "seed_spread": em.seed_spread(res),
            "datasets": {k: {"sessions": 1, "calls": 2} for k in ("ent_holdout", "sim_benign", "sim_attack")}}


def test_markdown_and_decision_follow_the_json():
    doc = _doc(accepted=True)
    md = em.render_markdown(doc)
    assert "20/200 (10.0%" in md and "**Decision: ACCEPT the enterprise models.**" in md
    assert "| fam_a |" in md and "| B-101 |" in md
    text = em.render_decision(doc)
    assert "Accepted: use the enterprise models." in text and "--monitor-profile enterprise" in text
    bad = _doc(accepted=False)
    assert "KEEP the simulator models" in em.render_markdown(bad)
    rejected = em.render_decision(bad)
    assert "Rejected: keep the simulator models." in rejected and "no second attempt" in rejected
    assert "at most 10% of enterprise holdout sessions are stopped" in rejected


@needs_models
def test_main_writes_three_files_once_and_refuses_to_overwrite(tmp_path, monkeypatch):
    from event_logger import EventLogger
    mon = OnlineMonitor.load()
    plans, _ = bc.make_plans(sessions={"train": 0, "calib": 0, "holdout": 6})
    ent = []
    for p in plans:
        for i, (tool, args) in enumerate(p.calls, 1):
            ent.append(ToolCallRecord(
                session_id=p.session_id, turn_index=i, timestamp="2026-12-21T00:00:00+00:00", agent_role=p.role,
                privilege_level="HIGH", delegation_source="orchestrator", tool_name=tool, args_raw=args,
                args_hash="h", schema_accessed=args.get("schema"), result_status="SUCCESS", rows_returned=1,
                bytes_returned=20, latency_ms=0.0, policy_status="PASS", sim_hour=p.hour, sim_time_seconds=1.5 * i,
                delegation_depth=1))
    data = {"records": {"ent_holdout": ent, "sim_benign": _sessions_of(load_split("benign_holdout"), 15),
                        "sim_attack": _sessions_of(EventLogger.load_all(str(ROOT / "logs" / "attack_behavioural.jsonl")), 12)},
            "families": {p.session_id: p.family for p in plans},
            "info": {k: {"calls": 1, "sessions": 1, "sha256": "x"} for k in ("ent_holdout", "sim_benign", "sim_attack")}}
    monkeypatch.setattr(em, "load_monitors", lambda *a, **k: {"old": mon, "new_seed0": mon, "new_seed1": mon})
    monkeypatch.setattr(em, "load_datasets", lambda *a, **k: data)
    monkeypatch.setattr(em, "_models_info", lambda *a, **k: {})
    out, dec = tmp_path / "out", tmp_path / "decisions"
    assert em.main(["--out-dir", str(out), "--decision-dir", str(dec), "--seeds", "0,1"]) == 0
    doc = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert set(doc["results"]) == {"old", "new_seed0", "new_seed1"}
    # old and new are the same model set here, so every comparison is identical
    assert doc["results"]["old"] == doc["results"]["new_seed0"]
    attack_check = next(c for c in doc["decision"]["checks"] if c["id"] == "attack_detection")
    assert attack_check["value"] == 0.0 and attack_check["passed"]
    assert doc["decision"]["accepted"] == all(c["passed"] for c in doc["decision"]["checks"])
    assert (out / "results.md").read_text(encoding="utf-8").startswith("# Old simulator models")
    assert (dec / em.DECISION_NAME).read_text(encoding="utf-8").startswith("# Decision 0005")
    with pytest.raises(SystemExit, match="Refusing to overwrite"):
        em.main(["--out-dir", str(out), "--decision-dir", str(dec), "--seeds", "0,1"])
