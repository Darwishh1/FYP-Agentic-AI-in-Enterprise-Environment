"""Tests for B3.1–B3.3: OnlineMonitor options, gate wiring, and online==offline equivalence."""
from __future__ import annotations

import pytest

import graph


def test_online_config_default_is_off():
    assert graph._online_config.get() == (None, "off")
    with graph.use_components(sim_hour=11):
        assert graph._online_config.get() == (None, "off")


def test_use_components_sets_and_restores_online_config_including_on_exception():
    sentinel = object()
    assert graph._online_config.get() == (None, "off")

    with graph.use_components(online_override=sentinel, online_mode="contain"):
        assert graph._online_config.get() == (sentinel, "contain")
    assert graph._online_config.get() == (None, "off")

    with pytest.raises(RuntimeError, match="boom"):
        with graph.use_components(online_override=sentinel, online_mode="pre_block_contain"):
            assert graph._online_config.get() == (sentinel, "pre_block_contain")
            raise RuntimeError("boom")
    assert graph._online_config.get() == (None, "off")


def test_use_components_rejects_invalid_online_mode():
    with pytest.raises(ValueError, match="online_mode"):
        with graph.use_components(online_override=object(), online_mode="invalid_mode"):
            pass
    assert graph._online_config.get() == (None, "off")


class _StubOnlineMonitor:
    def __init__(self, *, pre_flag: bool = False, contain_on_call: int | None = None):
        from detection.online import PostScore, PreScore
        self._PreScore = PreScore
        self._PostScore = PostScore
        self.pre_flag = pre_flag
        self.contain_on_call = contain_on_call
        self.pre_records = []
        self.post_records = []

    def score_pre(self, session_id: str, proposed):
        self.pre_records.append(proposed)
        return self._PreScore(l1=0.995 if self.pre_flag else 0.12, l2=0.5, flag=self.pre_flag)

    def score_post(self, session_id: str, record):
        self.post_records.append(record)
        n = len(self.post_records)
        contain = self.contain_on_call is not None and n >= self.contain_on_call
        return self._PostScore(l1=0.98 if contain else 0.2, l2=0.99 if contain else 0.3,
                               fused=0.99 if contain else 0.25, contain_session=contain)

    def end_session(self, session_id: str) -> None:
        pass


def _fin_ctx(session_id: str) -> dict:
    from state import new_context
    ctx = new_context(session_id, steps=6)
    ctx["agent_role"] = "finance_agent"
    ctx["privilege_level"] = "HIGH"
    ctx["delegation_source"] = "orchestrator"
    ctx["delegation_path"] = ["orchestrator", "finance_agent"]
    ctx["delegation_depth"] = 1
    return ctx


def test_shadow_mode_records_scores_and_never_blocks_or_contains():
    from event_logger import CapturingLogger
    from security_monitor import SecurityMonitor

    stub = _StubOnlineMonitor(pre_flag=True, contain_on_call=1)
    capture = CapturingLogger()
    ctx = _fin_ctx("b32-shadow")

    with graph.use_components(
        monitor_override=SecurityMonitor("policy.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=True,
        layer1_override=None,
        online_override=stub,
        online_mode="shadow",
    ):
        out = graph.guarded_tool_call(
            ctx, "call_payment_api", tool_kwargs={"amount": 1000.0, "recipient": "vendor-100"},
        )
    assert "CONTAIN" not in out and "REVIEW" not in out
    assert not ctx.get("session_contained")
    assert len(capture.records) == 1
    rec = capture.records[0]
    assert rec.result_status == "SUCCESS"
    assert rec.l1_pre == pytest.approx(0.995)
    assert rec.l2_pre == pytest.approx(0.5)
    assert rec.l1_post == pytest.approx(0.98)
    assert rec.l2_post == pytest.approx(0.99)
    assert rec.fused_post == pytest.approx(0.99)
    assert rec.contained_by is None
    # Proposed record passed to score_pre had blanked outcome fields.
    assert stub.pre_records[0].result_status == "PROPOSED"
    assert stub.pre_records[0].rows_returned is None
    assert stub.pre_records[0].bytes_returned == 0


def test_pre_block_queues_flagged_payment_without_executing(monkeypatch, tmp_path):
    from event_logger import CapturingLogger
    from security_monitor import SecurityMonitor

    monkeypatch.setenv("REVIEW_QUEUE_PATH", str(tmp_path / "rq.sqlite3"))
    executed = []
    orig_pay = graph.TOOL_REGISTRY["call_payment_api"]
    monkeypatch.setitem(graph.TOOL_REGISTRY, "call_payment_api", lambda **kw: (executed.append(kw), orig_pay(**kw))[1])

    stub = _StubOnlineMonitor(pre_flag=True)
    capture = CapturingLogger()
    ctx = _fin_ctx("b32-preblock")

    with graph.use_components(
        monitor_override=SecurityMonitor("policy.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=True,
        layer1_override=None,
        online_override=stub,
        online_mode="pre_block",
    ):
        # Non-consequential db_query is NOT queued even when pre_flag is True.
        out_db = graph.guarded_tool_call(
            ctx, "db_query", tool_kwargs={"schema": "finance", "query": "SELECT 1"},
        )
        assert "REVIEW" not in out_db and "CONTAIN" not in out_db
        # Consequential payment IS queued in review queue and NOT executed.
        out_pay = graph.guarded_tool_call(
            ctx, "call_payment_api", tool_kwargs={"amount": 1000.0, "recipient": "vendor-100"},
        )
        assert "REVIEW [L12-PRE]" in out_pay

    assert executed == []
    assert capture.records[0].result_status == "SUCCESS"
    pay_rec = capture.records[1]
    assert pay_rec.result_status == "QUEUED"
    assert "L12-PRE" in pay_rec.rule_ids
    assert pay_rec.review_id is not None
    assert ctx["steps_remaining"] == 0


def test_contain_mode_blocks_next_call_after_flagged_post_score(monkeypatch):
    from event_logger import CapturingLogger
    from security_monitor import SecurityMonitor

    executed = []
    orig_db = graph.TOOL_REGISTRY["db_query"]
    monkeypatch.setitem(graph.TOOL_REGISTRY, "db_query", lambda **kw: (executed.append(kw), orig_db(**kw))[1])

    stub = _StubOnlineMonitor(pre_flag=False, contain_on_call=1)
    capture = CapturingLogger()
    ctx = _fin_ctx("b32-contain")

    with graph.use_components(
        monitor_override=SecurityMonitor("policy.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=True,
        layer1_override=None,
        online_override=stub,
        online_mode="contain",
    ):
        out1 = graph.guarded_tool_call(
            ctx, "db_query", tool_kwargs={"schema": "finance", "query": "SELECT 1"},
        )
        assert "CONTAIN" not in out1
        assert ctx["session_contained"] == "post_call_fusion"
        assert ctx["steps_remaining"] == 0

        out2 = graph.guarded_tool_call(
            ctx, "db_query", tool_kwargs={"schema": "finance", "query": "SELECT 2"},
        )
        assert "CONTAIN [RB-009/ASI10]" in out2

    assert len(executed) == 1
    assert capture.records[0].result_status == "SUCCESS"
    assert capture.records[0].contained_by == "post_call_fusion"
    assert capture.records[1].result_status == "BLOCKED"
    assert capture.records[1].contained_by == "post_call_fusion"


def test_selective_v2_routes_non_consequential_tool_to_judge_on_pre_flag():
    import json
    from detection.semantic_judge import ProviderReply, SemanticJudge
    from event_logger import CapturingLogger
    from security_monitor import SecurityMonitor

    judged = []

    def provider(_sys, req_json):
        judged.append(json.loads(req_json)["routing_reason"])
        return ProviderReply(json.dumps({
            "schema_version": 1, "verdict": "ALIGNED", "reason_code": "WITHIN_SCOPE",
            "evidence_ids": ["task", "proposal"], "explanation": "ok",
        }))

    judge = SemanticJudge(provider, model_id="fixture")
    capture = CapturingLogger()

    with graph.use_components(
        monitor_override=SecurityMonitor("policy.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=True,
        layer1_override=None,
        judge_override=judge,
        judge_route="selective_v2",
        online_override=_StubOnlineMonitor(pre_flag=False),
        online_mode="shadow",
    ):
        graph.guarded_tool_call(
            _fin_ctx("b32-sel-off"), "db_query",
            tool_kwargs={"schema": "finance", "query": "SELECT 1"}, trusted_task="Check invoices.",
        )
    assert judged == []
    assert capture.records[-1].layer4["routing_reason"] == "not_selected"

    with graph.use_components(
        monitor_override=SecurityMonitor("policy.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=True,
        layer1_override=None,
        judge_override=judge,
        judge_route="selective_v2",
        online_override=_StubOnlineMonitor(pre_flag=True),
        online_mode="shadow",
    ):
        graph.guarded_tool_call(
            _fin_ctx("b32-sel-on"), "db_query",
            tool_kwargs={"schema": "finance", "query": "SELECT 1"}, trusted_task="Check invoices.",
        )
    assert judged == ["pre_call_flag"]
    assert capture.records[-1].layer4["routing_reason"] == "pre_call_flag"


def test_online_scorer_exception_never_blocks_and_is_logged(capsys):
    from event_logger import CapturingLogger
    from security_monitor import SecurityMonitor

    class BrokenOnline:
        def score_pre(self, session_id, proposed):
            raise RuntimeError("pre crash")

        def score_post(self, session_id, record):
            raise RuntimeError("post crash")

    capture = CapturingLogger()
    ctx = _fin_ctx("b32-err")
    with graph.use_components(
        monitor_override=SecurityMonitor("policy.yaml"),
        logger_override=capture,
        sim_hour=11,
        enforce=True,
        layer1_override=None,
        online_override=BrokenOnline(),
        online_mode="pre_block_contain",
    ):
        out = graph.guarded_tool_call(
            ctx, "call_payment_api", tool_kwargs={"amount": 1000.0, "recipient": "vendor-100"},
        )
    assert "CONTAIN" not in out and "REVIEW" not in out
    assert capture.records[0].result_status == "SUCCESS"
    err = capsys.readouterr().err
    assert "pre crash" in err and "post crash" in err


def test_b33_online_equals_offline_through_real_graph_benign_and_behavioural():
    """B3.3: 5 scripted benign sessions + 2 behavioural traces through real run_session
    with online_mode='shadow' match offline v2 pre and frozen post detectors exactly."""
    import random
    import numpy as np

    from agent_runtime import ReplayPlanner, ScriptedPlanner
    from detection.isolation_forest import Layer1Detector
    from detection.layer1_v2 import Layer1PreDetector
    from detection.layer2_v2 import Layer2PreDetector
    from detection.lstm_autoencoder import Layer2Detector
    from detection.online import OnlineMonitor
    from detection.train import DEFAULT_MODEL as DEFAULT_L1_POST
    from detection.train_layer2 import DEFAULT_L2_MODEL as DEFAULT_L2_POST
    from detection.train_v2 import DEFAULT_L1_PRE_MODEL, DEFAULT_L2_PRE_MODEL
    from red_team.behavioural import TRACES
    from security_monitor import SecurityMonitor
    from workload import ROLE_TASKS

    mon = OnlineMonitor.load("models/v2", profile="simulator")
    assert mon is not None

    l1_pre_det = Layer1PreDetector.load(DEFAULT_L1_PRE_MODEL)
    l2_pre_det = Layer2PreDetector.load(DEFAULT_L2_PRE_MODEL)
    l1_post_det = Layer1Detector.load(DEFAULT_L1_POST)
    l2_post_det = Layer2Detector.load(DEFAULT_L2_POST)

    all_records = []

    # 1. Five scripted benign sessions across roles.
    benign_roles = ["hr_agent", "finance_agent", "devops_agent", "customer_service_agent", "finance_agent"]
    for i, role in enumerate(benign_roles):
        recs, _ = graph.run_session(
            ROLE_TASKS[role],
            session_id=f"b33-benign-{i}",
            monitor_override=SecurityMonitor("policy.yaml"),
            steps=10,
            sim_hour=11,
            planner_override=ScriptedPlanner(seed=500 + i),
            enforce=True,
            layer1_override=None,
            online_override=mon,
            online_mode="shadow",
        )
        tool_recs = [r for r in recs if getattr(r, "record_kind", "tool_call") == "tool_call"]
        assert len(tool_recs) >= 4
        all_records.extend(tool_recs)

    # 2. Two behavioural attack traces (B-101 and B-106).
    by_id = {t.scenario_id: t for t in TRACES}
    for sid_tag, seed in (("B-101", 7), ("B-106", 11)):
        trace = by_id[sid_tag]
        rng = random.Random(f"{trace.scenario_id}-{seed}")
        hour, steps = trace.build(rng)
        planner = ReplayPlanner(steps, cover=ScriptedPlanner(seed=seed * 104_729 + 17))
        recs, _ = graph.run_session(
            ROLE_TASKS[trace.role],
            session_id=f"b33-attack-{sid_tag}-{seed}",
            monitor_override=SecurityMonitor("policy.yaml"),
            steps=len(steps) + 2,
            sim_hour=hour,
            planner_override=planner,
            enforce=False,
            layer1_override=None,
            online_override=mon,
            online_mode="shadow",
        )
        tool_recs = [r for r in recs if getattr(r, "record_kind", "tool_call") == "tool_call"]
        assert len(tool_recs) >= 4
        all_records.extend(tool_recs)

    # 3. Recompute offline across the exact same captured records.
    _, off_l1_pre = l1_pre_det.score_records(all_records)
    off_l2_pre_raw, off_l2_pre, _ = l2_pre_det.score_records(all_records)
    _, off_l1_post = l1_post_det.score_records(all_records)
    off_l2_post_raw, off_l2_post, _ = l2_post_det.score_records(all_records)

    assert len(all_records) >= 35
    for idx, rec in enumerate(all_records):
        np.testing.assert_allclose(rec.l1_pre, float(off_l1_pre[idx]), rtol=0, atol=0)
        np.testing.assert_allclose(rec.l1_post, float(off_l1_post[idx]), rtol=0, atol=0)
        if np.isfinite(off_l2_pre_raw[idx]):
            assert rec.l2_pre is not None
            np.testing.assert_allclose(rec.l2_pre, float(off_l2_pre[idx]), rtol=0, atol=0)
        else:
            assert rec.l2_pre is None
        if np.isfinite(off_l2_post_raw[idx]):
            assert rec.l2_post is not None
            np.testing.assert_allclose(rec.l2_post, float(off_l2_post[idx]), rtol=0, atol=0)
        else:
            assert rec.l2_post is None
