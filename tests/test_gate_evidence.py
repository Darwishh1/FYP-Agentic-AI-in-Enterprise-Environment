"""Offline gate attribution, with an actual simulator model and isolated queue."""
import json

import graph
from detection.online import OnlineMonitor, PostScore, PreScore
from event_logger import CapturingLogger
from security_monitor import SecurityMonitor


def _run(mon, *, calls=1, mode="shadow", judge_blocks=False, payment=False, hour=11):
    sink = CapturingLogger()
    ctx = {"agent_role": "finance_agent", "session_id": "gate-evidence"}
    with graph.use_components(monitor_override=SecurityMonitor("policy_v2.yaml"),
                              logger_override=sink, online_override=mon, online_mode=mode,
                              judge_override=None, sim_hour=hour, enforce=True,
                              layer1_override=None), graph.judge_enforcement(judge_blocks):
        for _ in range(calls):
            if payment:
                graph.guarded_tool_call(ctx, "call_payment_api",
                                        tool_kwargs={"amount": 25, "recipient": "vendor-100"})
            else:
                graph.guarded_tool_call(ctx, "db_query",
                                        tool_kwargs={"schema": "finance", "query": "SELECT 1"})
    return [json.loads(r.to_json()) for r in sink.records]


def test_real_scores_and_joint_threshold_are_attributable():
    mon = OnlineMonitor.load()
    assert mon is not None
    rows = _run(mon, calls=5)
    assert rows[0]["fusion"]["layers"]["l2"]["pre_status"] == "warming_up"
    assert rows[-1]["fusion"]["layers"]["l2"]["post_status"] == "scored"
    for row in rows:
        detail = row["fusion"]
        models = [detail["layers"][k] for k in ("l1", "l2")]
        assert detail["pre_alert"] == any(m["pre_alert"] for m in models)
        assert detail["post_alert"] == any(m["post_alert"] for m in models)
        assert row["fused_post"] == max(m["post_rank"] for m in models if m["post_rank"] is not None)
        assert detail["contained_by"] is None


def test_missing_judge_uses_existing_review_policy(tmp_path, monkeypatch):
    monkeypatch.setenv("REVIEW_QUEUE_PATH", str(tmp_path / "queue.db"))
    row, = _run(None, judge_blocks=True, payment=True)
    assert row["fusion"]["layers"]["l4"]["status"] == "unavailable"
    assert row["fusion"]["source"] == "judge"
    assert row["fusion"]["action"] == "REVIEW"
    assert row["result_status"] == "QUEUED"
    assert row["review_id"]


class _Monitor:
    def score_pre(self, sid, proposal):
        return PreScore(0.99, None, True)

    def score_post(self, sid, record):
        return PostScore(0.8, None, 0.99, True)


def test_policy_priority_and_shadow_alert(tmp_path, monkeypatch):
    monkeypatch.setenv("REVIEW_QUEUE_PATH", str(tmp_path / "queue.db"))
    row, = _run(_Monitor(), payment=True, hour=22, mode="pre_block", judge_blocks=True)
    assert row["fusion"]["source"] == "policy"
    assert row["fusion"]["pre_alert"] is True
    assert row["fusion"]["action"] == "REVIEW"
    assert row["fusion"]["contained_by"] is None


def test_post_containment_is_separate_from_call_blocking():
    first, second = _run(_Monitor(), calls=2, mode="contain")
    assert first["fusion"]["action"] == "ALLOW"
    assert first["fusion"]["contained_by"] == "post_call_fusion"
    assert second["fusion"]["action"] == "BLOCK"
    assert second["fusion"]["source"] == "session"
    assert second["fusion"]["layers"]["l1"]["pre_status"] == "skipped"


def test_failure_is_never_reported_as_clean_or_warmup():
    class Broken(_Monitor):
        def score_pre(self, sid, proposal):
            raise RuntimeError("scorer unavailable")

    row, = _run(Broken())
    assert row["fusion"]["pre_alert"] is None
    assert row["fusion"]["layers"]["l2"]["pre_status"] == "error"
    assert row["fusion"]["action"] == "ALLOW"
