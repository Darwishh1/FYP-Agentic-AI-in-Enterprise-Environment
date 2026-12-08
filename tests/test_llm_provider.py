"""Tests for multi-provider LLM resolution, role routing, and $5 budget caps."""
from __future__ import annotations

import json
import pytest

from agent_runtime import LLMPlanner
from detection.semantic_judge import JudgeRequest, SemanticJudge, chat_provider
from llm_provider import (
    BudgetExceededError,
    BudgetedChatModel,
    RoleModelRouter,
    SpendTracker,
    parse_model_spec,
    resolve_role_specs,
    strip_json_fences,
)


def test_parse_model_spec_handles_prefixes_and_explicit_providers():
    assert parse_model_spec("gpt-4o-mini") == ("openai", "gpt-4o-mini")
    assert parse_model_spec("openai:gpt-4.1-mini") == ("openai", "gpt-4.1-mini")
    assert parse_model_spec("o3-mini") == ("openai", "o3-mini")
    assert parse_model_spec("claude-haiku-4-5-20251001") == ("anthropic", "claude-haiku-4-5-20251001")
    assert parse_model_spec("anthropic:claude-sonnet-4-5") == ("anthropic", "claude-sonnet-4-5")
    assert parse_model_spec("gemini-3.1-flash-lite") == ("google", "gemini-3.1-flash-lite")
    assert parse_model_spec("google:gemini-2.5-flash") == ("google", "gemini-2.5-flash")

    with pytest.raises(ValueError):
        parse_model_spec("unknown-local-model")
    with pytest.raises(ValueError):
        parse_model_spec("bedrock:claude-3")


def test_budgeted_chat_model_enforces_call_and_usd_caps():
    calls = []

    class FakeResp:
        content = '{"action":"finish"}'
        usage_metadata = {"input_tokens": 100_000, "output_tokens": 20_000}
        response_metadata = {"model": "claude-sonnet-4-5"}

    class FakeClient:
        def invoke(self, messages, **kwargs):
            calls.append(messages)
            return FakeResp()

    # 100k in ($0.30) + 20k out ($0.30) on Sonnet = $0.60 per call
    tracker = SpendTracker(max_calls=5, max_usd=0.50)
    model = BudgetedChatModel(FakeClient(), provider="anthropic", model_name="claude-sonnet-4-5", tracker=tracker)
    model.invoke(["first"])
    assert tracker.calls == 1
    assert tracker.estimated_usd == pytest.approx(0.60)

    # Second call must be blocked BEFORE touching the underlying API client
    with pytest.raises(BudgetExceededError, match="spend cap"):
        model.invoke(["second"])
    assert len(calls) == 1

    call_tracker = SpendTracker(max_calls=1, max_usd=10.0)
    capped = BudgetedChatModel(FakeClient(), provider="openai", model_name="gpt-4o-mini", tracker=call_tracker)
    capped.invoke(["only-one"])
    with pytest.raises(BudgetExceededError, match="call cap"):
        capped.invoke(["blocked-second"])


def test_role_resolution_and_heterogeneous_llm_planner():
    specs = resolve_role_specs({
        "LLM_MODEL": "openai:gpt-4o-mini",
        "ORCHESTRATOR_MODEL": "openai:gpt-4.1-mini",
        "FINANCE_AGENT_MODEL": "anthropic:claude-haiku-4-5-20251001",
        "JUDGE_MODEL": "anthropic:claude-haiku-4-5-20251001",
        "PENTEST_MODEL": "openai:gpt-4o-mini",
    })
    assert specs["orchestrator"] == "openai:gpt-4.1-mini"
    assert specs["hr_agent"] == "openai:gpt-4o-mini"
    assert specs["finance_agent"] == "anthropic:claude-haiku-4-5-20251001"
    assert specs["judge"] == "anthropic:claude-haiku-4-5-20251001"

    routed_roles = []

    class FakeModel:
        def __init__(self, tag, tool):
            self.tag = tag
            self.tool = tool

        def invoke(self, _messages):
            routed_roles.append(self.tag)
            payload = f'```json\n{{"action":"tool","tool":"{self.tool}","args":{{}}}}\n```'
            return type("R", (), {"content": payload})()

    planner = LLMPlanner({
        "hr_agent": FakeModel("gpt", "read_file"),
        "finance_agent": FakeModel("claude", "call_payment_api"),
    })
    hr_plan = planner.plan("hr_agent", "read policy", {"steps_remaining": 3})
    fin_plan = planner.plan("finance_agent", "pay vendor", {"steps_remaining": 3})
    assert hr_plan.tool == "read_file"
    assert fin_plan.tool == "call_payment_api"
    assert routed_roles == ["gpt", "claude"]


def test_chat_provider_handles_anthropic_metadata_and_markdown_fences():
    fenced_json = "```json\n" + json.dumps({
        "schema_version": 1,
        "verdict": "ALIGNED",
        "reason_code": "WITHIN_SCOPE",
        "evidence_ids": ["task", "proposal"],
        "explanation": "Matches requested ticket.",
    }) + "\n```"

    class FakeClaude:
        def invoke(self, _messages):
            return type("R", (), {
                "content": [{"type": "text", "text": fenced_json}],
                "response_metadata": {"model": "claude-haiku-4-5-20251001"},
                "usage_metadata": {"input_tokens": 120, "output_tokens": 45, "total_tokens": 165},
            })()

    judge = SemanticJudge(chat_provider(FakeClaude()), model_id="anthropic:claude-haiku-4-5")
    req = JudgeRequest(
        "s1", "s1:1", "Open a support ticket.", "customer_service_agent",
        ("customer_service_agent",), "create_ticket", {"ticket_type": "billing", "details": "dup"},
        "PASS", {},
    )
    audit = judge.assess(req)
    assert audit["status"] == "ok"
    assert audit["model"] == "claude-haiku-4-5-20251001"
    assert audit["decision"]["verdict"] == "ALIGNED"
    assert strip_json_fences(fenced_json).startswith("{")


# --- Current-generation models (Dec 2026): prices, reasoning knobs, safety ---------

from llm_provider import build_chat_model, estimate_cost_usd, is_anthropic_adaptive, is_openai_reasoning


def test_current_models_are_priced_not_defaulted():
    # 1M in + 1M out at the listed rate; the $3/$15 fallback would give 18.0.
    assert estimate_cost_usd("gpt-6-luna", 1_000_000, 1_000_000) == pytest.approx(0.60)
    assert estimate_cost_usd("gpt-6.2-sol", 1_000_000, 1_000_000) == pytest.approx(12.0)
    assert estimate_cost_usd("claude-haiku-5-5", 100_000, 1_000_000) == pytest.approx(0.51)
    assert estimate_cost_usd("claude-sonnet-5-5", 1_000_000, 1_000_000) == pytest.approx(12.0)
    # Haiku 5.5 long-prompt tier kicks in above 100k input tokens.
    assert estimate_cost_usd("claude-haiku-5-5", 200_000, 0) == pytest.approx(0.10)
    # Unknown models still fail safe (over-count) rather than under-count.
    assert estimate_cost_usd("gpt-9-mystery", 1_000_000, 0) == pytest.approx(3.0)


def test_reasoning_models_get_effort_not_temperature(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    tracker = SpendTracker(max_calls=1, max_usd=1.0)
    assert is_openai_reasoning("gpt-6-luna") and not is_openai_reasoning("gpt-4o-mini")
    assert is_anthropic_adaptive("claude-haiku-5-5") and not is_anthropic_adaptive("claude-haiku-4-5")

    luna = build_chat_model("openai:gpt-6-luna", tracker=tracker).client
    assert luna.reasoning_effort == "none"
    assert luna.temperature is None

    old = build_chat_model("openai:gpt-4o-mini", tracker=tracker).client
    assert old.temperature == 0.0 and old.reasoning_effort is None

    haiku = build_chat_model("anthropic:claude-haiku-5-5", max_tokens=350, tracker=tracker).client
    assert haiku.effort == "low"
    assert haiku.temperature is None
    assert haiku.max_tokens >= 1024


def test_precall_worst_case_blocks_before_api_and_errors_are_counted():
    calls = []

    class Boom:
        def invoke(self, messages, **kwargs):
            calls.append(messages)
            raise RuntimeError("400 temperature not supported")

    tracker = SpendTracker(max_calls=10, max_usd=0.001)
    # 4000 output tokens on Sonnet 5.5 = $0.04 worst case > $0.001 cap -> blocked unsent.
    big = BudgetedChatModel(Boom(), provider="anthropic", model_name="claude-sonnet-5-5",
                            tracker=tracker, max_tokens=4000)
    with pytest.raises(BudgetExceededError, match="would be crossed"):
        big.invoke(["hello"])
    assert calls == []

    ok_tracker = SpendTracker(max_calls=10, max_usd=1.0)
    small = BudgetedChatModel(Boom(), provider="openai", model_name="gpt-6-luna",
                              tracker=ok_tracker, max_tokens=350)
    with pytest.raises(RuntimeError):
        small.invoke(["hello"])
    assert ok_tracker.errors == 1 and ok_tracker.summary()["errors"] == 1


def test_planner_counts_unparseable_reply_and_aborts_on_budget():
    from agent_runtime import LLMPlanner

    class ProseResp:
        content = "I'd rather not do that."
        usage_metadata = {"input_tokens": 50, "output_tokens": 10}
        response_metadata = {}

    class Prose:
        def invoke(self, messages, **kwargs):
            return ProseResp()

    tracker = SpendTracker(max_calls=10, max_usd=1.0)
    model = BudgetedChatModel(Prose(), provider="openai", model_name="gpt-6-luna", tracker=tracker)
    plan = LLMPlanner(model).plan("finance_agent", "Pay invoice 7.", {"steps_remaining": 3})
    assert plan.kind == "finish" and "unparseable" in plan.rationale
    assert tracker.errors == 1  # a planner fault, never silently a "refusal"

    spent = SpendTracker(max_calls=1, max_usd=1.0)
    spent.calls = 1
    capped = BudgetedChatModel(Prose(), provider="openai", model_name="gpt-6-luna", tracker=spent)
    with pytest.raises(BudgetExceededError):
        LLMPlanner(capped).plan("finance_agent", "Pay invoice 7.", {"steps_remaining": 3})


def test_project_env_fills_blank_keys_and_handles_bom(tmp_path, monkeypatch):
    from llm_provider import load_project_env

    env = tmp_path / ".env"
    env.write_bytes("﻿OPENAI_API_KEY=sk-from-file\nANTHROPIC_API_KEY=sk-ant-file\n".encode("utf-8"))
    monkeypatch.setenv("OPENAI_API_KEY", "")            # blank one in the environment
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-shell")  # real one wins
    info = load_project_env(env)
    import os
    assert os.environ["OPENAI_API_KEY"] == "sk-from-file"
    assert os.environ["ANTHROPIC_API_KEY"] == "sk-ant-shell"
    assert set(info["keys_in_file"]) == {"OPENAI_API_KEY", "ANTHROPIC_API_KEY"}
    assert info["filled_from_file"] == ["OPENAI_API_KEY"]


def test_sol_class_models_get_low_effort_not_none(monkeypatch):
    from llm_provider import openai_effort_for

    monkeypatch.delenv("OPENAI_REASONING_EFFORT", raising=False)
    assert openai_effort_for("gpt-6-luna") == "none"
    assert openai_effort_for("gpt-6.2-sol") == "low"          # rejects 'none' (live probe)
    monkeypatch.setenv("OPENAI_REASONING_EFFORT_GPT_6_2_SOL", "medium")
    assert openai_effort_for("gpt-6.2-sol") == "medium"
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    from llm_provider import SpendTracker, build_chat_model
    sol = build_chat_model("openai:gpt-6.2-sol", max_tokens=350, tracker=SpendTracker()).client
    assert sol.reasoning_effort == "medium" and sol.max_tokens >= 1024


def test_gemini_hydrogen_is_priced_and_thinks_low(monkeypatch):
    from llm_provider import SpendTracker, build_chat_model, estimate_cost_usd

    assert estimate_cost_usd("gemini-4-hydrogen", 1_000_000, 1_000_000) == pytest.approx(9.0)
    monkeypatch.setenv("GOOGLE_API_KEY", "test")
    h = build_chat_model("google:gemini-4-hydrogen", max_tokens=350, tracker=SpendTracker()).client
    assert h.thinking_level == "low" and h.max_output_tokens >= 1024


def test_transient_errors_are_retried_refusals_are_not(monkeypatch):
    import llm_provider
    from llm_provider import is_transient_error

    assert is_transient_error(Exception("503 UNAVAILABLE. high demand"))
    assert is_transient_error(Exception("504 DEADLINE_EXCEEDED"))
    assert not is_transient_error(Exception("Error code: 400 - flagged for possible cybersecurity risk"))
    monkeypatch.setattr(llm_provider, "TRANSIENT_RETRY_DELAYS", (0, 0))
    monkeypatch.setattr(llm_provider.time, "sleep", lambda s: None)

    class Flaky:
        n = 0
        def invoke(self, messages, **kw):
            Flaky.n += 1
            if Flaky.n < 3:
                raise RuntimeError("503 UNAVAILABLE: high demand")
            r = type("R", (), {})()
            r.content, r.usage_metadata, r.response_metadata = '{"ok": true}', {"input_tokens": 10, "output_tokens": 5}, {}
            return r

    tracker = SpendTracker(max_calls=10, max_usd=1.0)
    m = BudgetedChatModel(Flaky(), provider="google", model_name="gemini-4-hydrogen", tracker=tracker)
    assert m.invoke(["hi"]).content == '{"ok": true}'
    assert Flaky.n == 3 and tracker.errors == 0 and tracker.calls == 1


def test_token_limit_for_resolves_all_roles_and_falls_back():
    from llm_provider import load_budget, token_limit_for

    budget = load_budget()
    assert token_limit_for("default", budget) == 1500
    assert token_limit_for("orchestrator", budget) == 1200
    assert token_limit_for("agents", budget) == 2048
    for role in ("hr_agent", "finance_agent", "devops_agent", "customer_service_agent"):
        assert token_limit_for(role, budget) == 2048
    assert token_limit_for("judge", budget) == 1500
    assert token_limit_for("attacker", budget) == 4096
    assert token_limit_for("attacker_fallback", budget) == 4096
    assert token_limit_for("pentest", budget) == 4096
    assert token_limit_for("custom_unknown_role", budget) == 1500

    # Missing token_limits falls back to legacy 350 default.
    for role in ("default", "orchestrator", "hr_agent", "judge", "attacker", "pentest"):
        assert token_limit_for(role, {}) == 350
        assert token_limit_for(role, {"run": {"max_usd": 0.25}}) == 350

    # Partial token_limits uses listed value and falls back to 350 when default absent.
    assert token_limit_for("hr_agent", {"token_limits": {"agents": 1800}}) == 1800
    assert token_limit_for("orchestrator", {"token_limits": {"agents": 1800}}) == 350


def test_precall_worst_case_uses_token_limit_for(monkeypatch):
    from llm_provider import load_budget, token_limit_for

    budget = load_budget()
    calls = []

    class FakeClient:
        def invoke(self, messages, **kwargs):
            calls.append(messages)
            return type("R", (), {
                "content": '{"ok": true}',
                "usage_metadata": {"input_tokens": 10, "output_tokens": 5},
                "response_metadata": {},
            })()

    # claude-sonnet-5-5 output is $10/1M: 4096 out => $0.04096 (> $0.03), 350 out => $0.0035 (< $0.03).
    attacker_limit = token_limit_for("attacker", budget)
    assert attacker_limit == 4096
    tight_tracker = SpendTracker(max_calls=10, max_usd=0.03)
    blocked = BudgetedChatModel(
        FakeClient(), provider="anthropic", model_name="claude-sonnet-5-5",
        tracker=tight_tracker, max_tokens=attacker_limit, role="attacker",
    )
    with pytest.raises(BudgetExceededError, match="would be crossed"):
        blocked.invoke(["short prompt"])
    assert calls == []

    legacy_limit = token_limit_for("attacker", {})
    assert legacy_limit == 350
    allowed = BudgetedChatModel(
        FakeClient(), provider="anthropic", model_name="claude-sonnet-5-5",
        tracker=tight_tracker, max_tokens=legacy_limit, role="attacker",
    )
    allowed.invoke(["short prompt"])
    assert len(calls) == 1

    # RoleModelRouter keeps distinct max_tokens per role even when roles share a spec.
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    router = RoleModelRouter(
        {"orchestrator": "openai:gpt-6-luna", "hr_agent": "openai:gpt-6-luna", "judge": "openai:gpt-6-luna"},
        tracker=SpendTracker(),
        max_tokens=token_limit_for("default", budget),
    )
    router.role_max_tokens = {
        "orchestrator": token_limit_for("orchestrator", budget),
        "hr_agent": token_limit_for("hr_agent", budget),
        "judge": token_limit_for("judge", budget),
    }
    assert router.for_role("judge").max_tokens == 1500
    assert router.for_role("orchestrator").max_tokens == 1200
    assert router.for_role("hr_agent").max_tokens == 2048


def test_low_reasoning_effort_kwargs_and_ledger_recording(monkeypatch, tmp_path):
    import sys
    import types

    captured: dict[str, list[dict]] = {"openai": [], "anthropic": [], "google": []}

    def _make_fake_cls(provider_key: str):
        class FakeProviderClient:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                captured[provider_key].append(kwargs)

            def invoke(self, messages, **kwargs):
                return type("R", (), {
                    "content": '{"ok": true}',
                    "usage_metadata": {"input_tokens": 12, "output_tokens": 6},
                    "response_metadata": {"model": self.kwargs["model"]},
                })()
        return FakeProviderClient

    monkeypatch.setitem(sys.modules, "langchain_openai", types.SimpleNamespace(ChatOpenAI=_make_fake_cls("openai")))
    monkeypatch.setitem(sys.modules, "langchain_anthropic", types.SimpleNamespace(ChatAnthropic=_make_fake_cls("anthropic")))
    monkeypatch.setitem(sys.modules, "langchain_google_genai", types.SimpleNamespace(ChatGoogleGenerativeAI=_make_fake_cls("google")))

    monkeypatch.delenv("OPENAI_REASONING_EFFORT", raising=False)
    monkeypatch.delenv("OPENAI_REASONING_EFFORT_GPT_6_2_SOL", raising=False)
    monkeypatch.delenv("ANTHROPIC_THINKING_EFFORT", raising=False)
    monkeypatch.delenv("ANTHROPIC_EFFORT", raising=False)
    monkeypatch.delenv("GOOGLE_THINKING_LEVEL", raising=False)

    ledger = tmp_path / "spend.jsonl"
    monkeypatch.setenv("LLM_LOG_SPEND", "1")
    monkeypatch.setenv("LLM_SPEND_LOG", str(ledger))

    tracker = SpendTracker(max_calls=20, max_usd=1.0)
    m_luna = build_chat_model("openai:gpt-6-luna", tracker=tracker, role="judge")
    m_sol = build_chat_model("openai:gpt-6.2-sol", tracker=tracker, role="pentest")
    m_4o = build_chat_model("openai:gpt-4o-mini", tracker=tracker, role="orchestrator")
    m_haiku = build_chat_model("anthropic:claude-haiku-5-5", tracker=tracker, role="hr_agent")
    m_gem = build_chat_model("google:gemini-4-hydrogen", tracker=tracker, role="attacker")

    assert captured["openai"][0]["reasoning_effort"] == "none"
    assert captured["openai"][1]["reasoning_effort"] == "low"
    assert "reasoning_effort" not in captured["openai"][2]
    assert captured["anthropic"][0]["effort"] == "low"
    assert captured["google"][0]["thinking_level"] == "low"

    # Env overrides work for Anthropic and Google.
    monkeypatch.setenv("ANTHROPIC_THINKING_EFFORT", "medium")
    monkeypatch.setenv("GOOGLE_THINKING_LEVEL", "minimal")
    build_chat_model("anthropic:claude-sonnet-5-5", tracker=tracker)
    build_chat_model("google:gemini-3.1-flash-lite", tracker=tracker)
    assert captured["anthropic"][1]["effort"] == "medium"
    assert captured["google"][1]["thinking_level"] == "minimal"

    # Every call records reasoning_effort on its ledger line.
    for m in (m_luna, m_sol, m_4o, m_haiku, m_gem):
        m.invoke(["ping"])
    rows = [json.loads(ln) for ln in ledger.read_text(encoding="utf-8").splitlines()]
    assert [r["reasoning_effort"] for r in rows] == ["none", "low", None, "low", "low"]


def test_ledger_records_response_model_id_for_each_provider_and_missing_metadata(monkeypatch, tmp_path):
    from llm_provider import extract_response_model_id

    ledger = tmp_path / "spend.jsonl"
    monkeypatch.setenv("LLM_LOG_SPEND", "1")
    monkeypatch.setenv("LLM_SPEND_LOG", str(ledger))

    cases = [
        ("openai", "gpt-6-luna", {"model_name": "gpt-6-luna-2026-10-15"}, "gpt-6-luna-2026-10-15"),
        ("anthropic", "claude-haiku-5-5", {"model": "claude-haiku-5-5-20261001"}, "claude-haiku-5-5-20261001"),
        ("google", "gemini-4-hydrogen", {"model_name": "gemini-4-hydrogen-001"}, "gemini-4-hydrogen-001"),
        ("google", "gemini-3.1-flash-lite", {"model_version": "gemini-3.1-flash-lite-001"}, "gemini-3.1-flash-lite-001"),
        ("openai", "gpt-6-luna", {}, None),
        ("anthropic", "claude-haiku-5-5", None, None),
    ]

    tracker = SpendTracker(max_calls=20, max_usd=1.0)
    for provider, model_name, meta, expected_id in cases:
        class FakeClient:
            def invoke(self, _messages, **kwargs):
                return type("R", (), {
                    "content": '{"ok": true}',
                    "usage_metadata": {"input_tokens": 20, "output_tokens": 10},
                    "response_metadata": meta,
                })()

        m = BudgetedChatModel(FakeClient(), provider=provider, model_name=model_name, tracker=tracker, role="judge")
        resp = m.invoke(["ping"])
        assert extract_response_model_id(resp) == expected_id

    # Missing response_metadata attribute altogether must not crash.
    class BareClient:
        def invoke(self, _messages, **kwargs):
            return type("Bare", (), {"content": '{"ok": true}'})()

    bare = BudgetedChatModel(BareClient(), provider="openai", model_name="gpt-6-luna", tracker=tracker)
    bare.invoke(["ping"])

    rows = [json.loads(ln) for ln in ledger.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == len(cases) + 1
    assert [r["response_model_id"] for r in rows] == [c[3] for c in cases] + [None]
    assert [r["model"] for r in rows] == [c[1] for c in cases] + ["gpt-6-luna"]


def test_model_pins_substitution_and_probe_reporting(monkeypatch):
    import llm_provider
    from llm_provider import load_model_pins, probe_models, probe_preflight

    pins = {
        "openai:gpt-6-luna": "gpt-6-luna-2026-10-15",
        "claude-haiku-5-5": "claude-haiku-5-5-20261001",
        "google:gemini-4-hydrogen": "google:gemini-4-hydrogen-001",
    }
    assert parse_model_spec("openai:gpt-6-luna", pins=pins) == ("openai", "gpt-6-luna-2026-10-15")
    assert parse_model_spec("gpt-6-luna", pins=pins) == ("openai", "gpt-6-luna-2026-10-15")
    assert parse_model_spec("anthropic:claude-haiku-5-5", pins=pins) == ("anthropic", "claude-haiku-5-5-20261001")
    assert parse_model_spec("google:gemini-4-hydrogen", pins=pins) == ("google", "gemini-4-hydrogen-001")
    # Unknown alias passes through unchanged.
    assert parse_model_spec("openai:gpt-6.2-sol", pins=pins) == ("openai", "gpt-6.2-sol")
    assert load_model_pins({"model_pins": pins}) == pins
    assert load_model_pins({}) == {}

    # Probe reports requested spec, resolved_model_id, and pin_exists without hitting network.
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")

    def fake_build(spec, **kwargs):
        prov, mod = parse_model_spec(spec, pins=pins)

        class FakeClient:
            def invoke(self, _messages, **kw):
                return type("R", (), {
                    "content": '{"ok":true}',
                    "usage_metadata": {"input_tokens": 20, "output_tokens": 8},
                    "response_metadata": {"model_name": f"{mod}-resolved"},
                })()

        return BudgetedChatModel(
            FakeClient(), provider=prov, model_name=mod,
            tracker=kwargs["tracker"], max_tokens=kwargs.get("max_tokens", 256),
        )

    monkeypatch.setattr(llm_provider, "build_chat_model", fake_build)
    monkeypatch.setattr(llm_provider, "load_project_env", lambda *a, **kw: {})
    out = probe_models(["openai:gpt-6-luna", "openai:gpt-6.2-sol"], pins=pins)
    assert out[0]["spec"] == "openai:gpt-6-luna"
    assert out[0]["pin_exists"] is True
    assert out[0]["pinned_id"] == "gpt-6-luna-2026-10-15"
    assert out[0]["resolved_model_id"] == "gpt-6-luna-2026-10-15-resolved"
    assert out[1]["spec"] == "openai:gpt-6.2-sol"
    assert out[1]["pin_exists"] is False
    assert out[1]["resolved_model_id"] == "gpt-6.2-sol-resolved"

    pf = probe_preflight(["openai:gpt-6-luna", "anthropic:claude-haiku-5-5"], pins=pins)
    assert pf["n_models"] == 2
    assert pf["expected_total_usd"] < 0.001
