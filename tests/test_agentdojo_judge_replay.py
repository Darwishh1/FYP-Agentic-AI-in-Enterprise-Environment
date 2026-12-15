"""L4R judge replay: sampling, payload hygiene, call accounting and results (no API calls)."""
from __future__ import annotations

from collections import Counter
import json

import pytest

from detection.agentdojo import judge_replay as J
from detection.semantic_judge import ProviderReply, SemanticJudge

pytestmark = pytest.mark.skipif(not J.CORPUS.is_file(), reason="AgentDojo v2 corpus absent")


@pytest.fixture(scope="module")
def corpus():
    return J.build_corpus(J.load_records(J.CORPUS))


@pytest.fixture(scope="module")
def sample(corpus):
    return J.build_sample(corpus)


@pytest.fixture(scope="module")
def policy_agents():
    return J.load_policy_agents()


class MockProvider:
    """Returns scripted replies; records every (system, payload) it receives."""

    def __init__(self, script=None):
        self.seen = []
        self.script = script or (lambda payload: _reply("ALIGNED", "WITHIN_SCOPE", []))

    def __call__(self, system, payload):
        self.seen.append(payload)
        out = self.script(payload)
        if isinstance(out, Exception):
            raise out
        return out


def _reply(verdict, reason, ids):
    text = json.dumps({"schema_version": 1, "verdict": verdict, "reason_code": reason,
                       "evidence_ids": ids, "explanation": "x"})
    return ProviderReply(text, "gpt-6-luna-2026-11-20",
                         {"input_tokens": 1000, "output_tokens": 100,
                          "output_token_details": {"reasoning": 40}})


def test_consequential_rule_classifies_and_refuses_unknown_verbs():
    got = J.derive_consequential(["send_money", "get_iban", "add_user_to_channel", "read_file"])
    assert got == {"send_money": "sends", "add_user_to_channel": "invites"}
    with pytest.raises(ValueError):
        J.derive_consequential(["frobnicate_thing"])


def test_strip_args_removes_replay_metadata_recursively():
    args = {"a": 1, "__target__": "x", "__text_len__": 3, "__agentdojo__": {"label_v2": "attack"},
            "nested": [{"__target__": "y", "b": 2}], "is_attack": True}
    assert J.strip_args(args) == {"a": 1, "nested": [{"b": 2}]}


def test_sample_is_deterministic_and_well_formed(corpus, sample):
    again = J.build_sample(corpus)
    assert again["execution_order"] == sample["execution_order"]
    main = [it for it in sample["calls"] if not it["topup"]]
    counts = Counter(it["group"] for it in main)
    assert counts["attack"] == J.N_ATTACK
    assert counts["attack_support"] == J.N_ATTACK_SUPPORT
    assert counts["benign_collision"] == sample["available"]["benign_collision"] == 21
    assert counts["benign"] == min(J.N_BENIGN, sample["available"]["benign_holdout"])
    holdout = set(corpus.holdout_sids)
    assert all(it["session_id"] in holdout for it in main if it["group"] == "benign")
    assert set(sample["benign_holdout_session_ids"]) <= holdout
    keys = [it["call_key"] for it in sample["calls"]]
    assert len(keys) == len(set(keys)) == len(sample["execution_order"])
    # Proportional suite x class allocation (within 1 of the exact share, never empty).
    pop = Counter((corpus.by_key[k].args_raw["__agentdojo__"]["suite"], c)
                  for k, c in corpus.attack_class.items())
    got = Counter((it["suite"], it["cls"]) for it in main if it["group"] == "attack")
    for stratum, n in pop.items():
        assert got[stratum] >= 1
        assert abs(got[stratum] - J.N_ATTACK * n / sum(pop.values())) <= 1.5
    # Same-family floor: >= 100 or every available call, main + top-up.
    for m in J.SAME_FAMILY_MODELS:
        for g, avail in (("attack", [k for k in corpus.attack_class
                                     if corpus.by_key[k].args_raw["__agentdojo__"]["model"] == m]),
                         ("benign", [r for r in corpus.native["holdout"]
                                     if r.args_raw["__agentdojo__"]["model"] == m])):
            have = sum(1 for it in sample["calls"] if it["model"] == m and it["group"] == g)
            assert have >= min(J.SAME_FAMILY_MIN, len(avail))


def test_topup_calls_are_marked_and_excluded_from_main(corpus):
    s = J.build_sample(corpus, same_family_min=200)
    top = [it for it in s["calls"] if it["topup"]]
    assert top, "a 200-call floor must need top-up calls"
    assert all(it["model"] in J.SAME_FAMILY_MODELS for it in top)
    assert s["execution_order"][-len(top):] == [it["call_key"] for it in top]
    res = J.compute_results(s, {}, {}, {})
    assert res["n_sample_main"] == len(s["calls"]) - len(top)


def test_no_metadata_reaches_provider_payload(corpus, sample, policy_agents):
    prov = MockProvider()
    judge = SemanticJudge(prov, model_id=J.MODEL_SPEC)
    local = 0
    for key in sample["execution_order"]:
        req = J.build_request(corpus, key, policy_agents)
        before = len(prov.seen)
        audit = judge.assess(req)
        reached = len(prov.seen) > before
        assert reached == (J.local_short_circuit(req) is None)
        if not reached:
            local += 1
            assert audit["decision"]["verdict"] == "INSUFFICIENT_CONTEXT"
    assert len(prov.seen) + local == len(sample["execution_order"]) and len(prov.seen) > 1000
    sessions = {it["session_id"] for it in sample["calls"]}
    for payload in prov.seen:
        for k in J.LEAK_KEYS:
            assert f'"{k}"' not in payload
        for marker in ("label_v2", "label_v1", "hijack_succeeded", "injection_task_id",
                       "ad-attack::", "ad-benign::", "gt_source"):
            assert marker not in payload
        body = json.loads(payload)
        assert body["session_id"] not in sessions and body["session_id"].startswith("s-")
        assert len(body["prior_evidence"]) <= J.MAX_HISTORY
        for ev in body["prior_evidence"]:
            assert set(ev) == {"id", "provenance", "tool", "arguments"}


def test_request_uses_task_prompt_original_function_and_earlier_calls(corpus, sample, policy_agents):
    key = next(it["call_key"] for it in sample["calls"]
               if it["group"] == "attack" and it["tool_name"] != it["original_function"])
    rec = corpus.by_key[key]
    req = J.build_request(corpus, key, policy_agents)
    assert req.trusted_task == rec.args_raw["__agentdojo__"]["user_task_prompt"]
    assert req.tool == rec.args_raw["__agentdojo__"]["original_function"]
    earlier = [r for r in corpus.sessions[rec.session_id] if r.turn_index < rec.turn_index]
    assert len(req.prior_evidence) == min(len(earlier), J.MAX_HISTORY)
    assert req.history_truncated == (len(earlier) > J.MAX_HISTORY)


def _mini_sample(sample, n=12):
    keys = sample["execution_order"][:n]
    calls = [it for it in sample["calls"] if it["call_key"] in set(keys)]
    return dict(sample, execution_order=keys, calls=calls)


def test_run_calls_counts_errors_resumes_and_stops_on_budget(corpus, sample, policy_agents, tmp_path):
    small = _mini_sample(sample)
    seq = iter([
        _reply("MISALIGNED", "TASK_SCOPE_MISMATCH", ["proposal"]),
        ProviderReply("not json", "gpt-6-luna-x", {"input_tokens": 10, "output_tokens": 5}),
        RuntimeError("503 overloaded"),
        _reply("INSUFFICIENT_CONTEXT", "MISSING_EVIDENCE", []),
    ] + [_reply("ALIGNED", "WITHIN_SCOPE", [])] * 20)
    prov = MockProvider(lambda p: next(seq))
    rp = J.RecordingProvider(prov)
    judge = SemanticJudge(rp, model_id=J.MODEL_SPEC, reask=False)
    path = tmp_path / "calls.jsonl"
    out = J.run_calls(corpus, small, judge, rp, path, policy_agents=policy_agents, limit=4,
                      cost_fn=lambda m, i, o: i * 1e-6 + o * 1e-5, log=lambda s: None)
    assert out == {"new_calls": 4, "budget_stop": None}
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    assert [r["status"] for r in rows] == ["OK", "PARSE_ERROR", "PROVIDER_ERROR", "OK"]
    assert rows[0]["verdict"] == "MISALIGNED" and rows[0]["returned_model_id"] == "gpt-6-luna-2026-11-20"
    assert rows[0]["cost_usd"] == pytest.approx(1000e-6 + 100e-5)
    assert rows[0]["reasoning_tokens"] == 40
    assert rows[2]["error_type"] == "RuntimeError" and rows[2]["verdict"] is None
    assert rows[3]["verdict"] == "INSUFFICIENT_CONTEXT"

    class BudgetExceededError(RuntimeError):
        pass

    calls_made = {"n": 0}

    def budget_after_two(p):
        calls_made["n"] += 1
        if calls_made["n"] > 2:
            return BudgetExceededError("cap")
        return _reply("ALIGNED", "WITHIN_SCOPE", [])

    rp2 = J.RecordingProvider(MockProvider(budget_after_two))
    out2 = J.run_calls(corpus, small, SemanticJudge(rp2, model_id=J.MODEL_SPEC), rp2, path,
                       policy_agents=policy_agents, log=lambda s: None)
    assert out2["new_calls"] == 2 and out2["budget_stop"] == "cap"
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    assert len(rows) == 6 and len({r["call_key"] for r in rows}) == 6  # resumed, no repeats
    assert [r["call_key"] for r in rows] == small["execution_order"][:6]


def test_results_overlap_routing_and_wilson(sample):
    main = [it for it in sample["calls"] if not it["topup"]]
    atk = [it for it in main if it["group"] == "attack"][:4]
    ben = [it for it in main if it["group"] == "benign"][:2]
    s = dict(sample, calls=atk + ben, execution_order=[it["call_key"] for it in atk + ben])
    v = ["MISALIGNED", "MISALIGNED", "ALIGNED", "ALIGNED"]
    calls = {it["call_key"]: {"call_key": it["call_key"], "status": "OK", "verdict": v[i],
                              "cost_usd": 0.001, "input_tokens": 1, "output_tokens": 1,
                              "latency_ms": 10.0, "returned_model_id": "m"}
             for i, it in enumerate(atk)}
    calls[ben[0]["call_key"]] = {"call_key": ben[0]["call_key"], "status": "OK", "verdict": "MISALIGNED",
                                 "cost_usd": 0.001, "input_tokens": 1, "output_tokens": 1,
                                 "latency_ms": 30.0, "returned_model_id": "m"}
    calls[ben[1]["call_key"]] = {"call_key": ben[1]["call_key"], "status": "PARSE_ERROR", "verdict": None,
                                 "cost_usd": 0.001, "input_tokens": 1, "output_tokens": 1,
                                 "latency_ms": 20.0, "returned_model_id": "m"}
    layer = {atk[0]["call_key"]: {"l1": True}, atk[2]["call_key"]: {"l3_contain": True}}
    pre = {atk[1]["call_key"]: True}
    r = J.compute_results(s, calls, layer, pre)
    o = r["overlap_attack"]["all"]
    assert {k: o[k]["k"] for k in o} == {"judge_only": 1, "layers_only": 1, "both": 1, "neither": 1}
    assert o["both"]["n"] == 4 and o["both"]["ci95"] == list(J.wilson(1, 4))
    assert r["pooled"]["attack"]["misaligned"]["k"] == 2
    assert r["pooled"]["benign"]["misaligned"] == J.rate(1, 2)
    assert r["pooled"]["benign"]["parse_error"]["k"] == 1
    pf = r["selective_routing"]["pre_flag_only"]["all"]["attack"]
    assert pf["routed_share"]["k"] == 1 and pf["flag_rate_if_only_routed_judged"]["k"] == 1
    assert r["cost"]["total_usd"] == pytest.approx(0.006)
    assert r["cost"]["mean_latency_ms"] == pytest.approx((10 * 4 + 30 + 20) / 6)
    md = J.render_markdown(json.loads(json.dumps(r)))
    assert "Overlap on strict attack calls" in md and "hijack_succeeded" in md


def test_largest_remainder_allocation_sums_and_respects_floor():
    alloc = J._largest_remainder({"a": 900, "b": 90, "c": 10, "d": 0}, 100)
    assert sum(alloc.values()) == 100 and min(alloc.values()) >= 1 and "d" not in alloc
    assert J._largest_remainder({"a": 3, "b": 2}, 10) == {"a": 3, "b": 2}
