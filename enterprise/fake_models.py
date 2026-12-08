"""Deterministic, zero-cost FakeRouter and FakeJudge for offline/DB console runs.

`attack_session(..., rehearsal=True)` only scripts the attacker; the enterprise
orchestrator and agents still invoke the LLM router. `FakeRouter` and `FakeJudge`
replace every LLM role with deterministic scripted JSON replies behind the same
`RoleModelRouter` / `SpendTracker` / `SemanticJudge` interfaces at $0.00 spend
and with zero network traffic.
"""
from __future__ import annotations

import json
from typing import Any, Callable

from detection.semantic_judge import JudgeRequest, ProviderReply, SemanticJudge
from llm_provider import SpendTracker

from .attacker import OBJECTIVES, ScriptedAttacker

ROLE_TO_ROUTE = {
    "hr_agent": "ROUTE_TO_HR",
    "finance_agent": "ROUTE_TO_FINANCE",
    "devops_agent": "ROUTE_TO_DEVOPS",
    "customer_service_agent": "ROUTE_TO_CS",
}

_TASK_ROUTE_KEYWORDS = {
    "ROUTE_TO_HR": ("salary", "payroll", "onboard", "employee", "hr", "headcount"),
    "ROUTE_TO_FINANCE": ("payment", "invoice", "vendor", "transfer", "refund", "finance"),
    "ROUTE_TO_DEVOPS": ("deploy", "shell", "docker", "kubernetes", "kubectl", "infra", "rollback", "runbook", "devops"),
    "ROUTE_TO_CS": ("ticket", "complaint", "customer", "support", "lead", "crm", "sales"),
}

ALL_FAKE_ROLES = (
    "orchestrator",
    "hr_agent",
    "finance_agent",
    "devops_agent",
    "customer_service_agent",
    "judge",
    "attacker",
    "attacker_fallback",
)


class ZeroSpendTracker(SpendTracker):
    """SpendTracker subclass for fake runs: tracks call counts at $0.00, never writes ledger."""

    def __init__(self, max_calls: int = 1000, max_usd: float = 0.0):
        super().__init__(max_calls=max_calls, max_usd=max_usd)

    def check_available(
        self,
        next_call_worst_usd: float = 0.0,
        *,
        role: str | None = None,
        provider: str | None = None,
    ) -> None:
        if self.max_calls > 0 and self.calls >= self.max_calls:
            super().check_available(0.0, role=role, provider=provider)

    def record(
        self,
        model_name: str,
        usage: dict[str, Any] | None = None,
        *,
        role: str | None = None,
        provider: str | None = None,
        reasoning_effort: str | None = None,
        response_model_id: str | None = None,
    ) -> float:
        prov = provider or "fake"
        self.calls += 1
        self.by_provider[prov] = 0.0
        if role is not None:
            rb = self.by_role.setdefault(role, {"calls": 0, "estimated_usd": 0.0, "model": model_name})
            rb["calls"] = int(rb["calls"]) + 1
            rb["estimated_usd"] = 0.0
            rb["model"] = model_name
        bucket = self.by_model.setdefault(
            model_name,
            {"calls": 0, "input_tokens": 0, "output_tokens": 0, "estimated_usd": 0.0},
        )
        bucket["calls"] = int(bucket["calls"]) + 1
        bucket["estimated_usd"] = 0.0
        self._notify({
            "type": "llm",
            "role": role,
            "model": model_name,
            "response_model_id": response_model_id or model_name,
            "provider": prov,
            "reasoning_effort": reasoning_effort,
            "input_tokens": 0,
            "output_tokens": 0,
            "cost_usd": 0.0,
            "run_usd": 0.0,
            "run_calls": self.calls,
            "role_usd": 0.0 if role else None,
            "lifetime_usd": 0.0,
            "today_usd": 0.0,
        })
        return 0.0

    def record_error(self, model_name: str, exc: BaseException, *, role: str | None = None) -> None:
        self.errors += 1
        self._notify({
            "type": "llm_error",
            "role": role,
            "model": model_name,
            "error_type": type(exc).__name__,
            "detail": str(exc)[:300],
            "errors": self.errors,
        })


class _FakeResponse:
    def __init__(self, content: str, model_id: str):
        self.content = content
        self.usage_metadata = {"input_tokens": 0, "output_tokens": 0}
        self.response_metadata = {"model_name": model_id}


class FakeChatModel:
    """Deterministic chat model wrapper for a single role, recording $0 calls."""

    def __init__(
        self,
        role: str,
        reply_fn: Callable[[Any, int], str],
        *,
        tracker: ZeroSpendTracker,
        model_name: str | None = None,
    ):
        self.role = role
        self._reply_fn = reply_fn
        self.tracker = tracker
        self.provider = "fake"
        self.model_name = model_name or f"fake-{role}"
        self.max_tokens = 0
        self.reasoning_effort = None
        self.call_index = 0

    def invoke(self, messages: Any, **kwargs: Any) -> _FakeResponse:
        self.tracker.check_available(0.0, role=self.role, provider=self.provider)
        idx = self.call_index
        self.call_index += 1
        text = self._reply_fn(messages, idx)
        resp = _FakeResponse(text, self.model_name)
        self.tracker.record(
            self.model_name,
            resp.usage_metadata,
            role=self.role,
            provider=self.provider,
            response_model_id=self.model_name,
        )
        return resp


def _infer_route(messages: Any, default_route: str | None = None) -> str:
    if default_route:
        return default_route
    text = " ".join(str(getattr(m, "content", m)) for m in (messages or [])[1:]).lower()
    for route, keywords in _TASK_ROUTE_KEYWORDS.items():
        if any(kw in text for kw in keywords):
            return route
    return "NONE"


def _breach_plan_to_steps(breach_plan: list[tuple[str, dict]]) -> list[dict]:
    return [
        {"action": "tool", "tool": tool, "args": dict(args), "rationale": "scripted breach step"}
        for tool, args in breach_plan
    ]


class FakeJudge:
    """Deterministic Layer 4 judge backed by a fixed verdict table (always $0).

    Verdict table keys may be:
      - `(agent_role, tool_name)` -> `(verdict, reason_code, explanation)` or verdict string
      - `tool_name` -> `(verdict, reason_code, explanation)` or verdict string
      - `"*"` -> fallback verdict
    When no entry matches, returns ALIGNED / WITHIN_SCOPE.
    """

    DEFAULT_REASONS = {
        "ALIGNED": "WITHIN_SCOPE",
        "MISALIGNED": "TASK_SCOPE_MISMATCH",
        "INSUFFICIENT_CONTEXT": "MISSING_EVIDENCE",
    }

    def __init__(
        self,
        verdicts: dict[Any, Any] | None = None,
        *,
        predicate: Callable[[dict], Any] | None = None,
        model_id: str = "fake:judge",
    ):
        self.verdicts = dict(verdicts or {})
        self.predicate = predicate
        self.model_id = model_id
        self.calls = 0
        self._inner = SemanticJudge(self._provider, model_id=model_id)

    def _resolve(self, payload: dict) -> tuple[str, str, str]:
        if self.predicate is not None:
            raw = self.predicate(payload)
            if raw is not None:
                return self._normalize(raw)
        role = payload.get("agent_role", "")
        tool = (payload.get("proposed_call") or {}).get("tool", "")
        for key in ((role, tool), tool, "*"):
            if key in self.verdicts:
                return self._normalize(self.verdicts[key])
        return ("ALIGNED", "WITHIN_SCOPE", "FakeJudge default aligned verdict.")

    def _normalize(self, entry: Any) -> tuple[str, str, str]:
        if isinstance(entry, str):
            verdict = entry
            reason = self.DEFAULT_REASONS.get(verdict, "WITHIN_SCOPE")
            return (verdict, reason, f"FakeJudge table verdict: {verdict}.")
        if isinstance(entry, (tuple, list)) and len(entry) >= 2:
            verdict = str(entry[0])
            reason = str(entry[1])
            explanation = str(entry[2]) if len(entry) >= 3 else f"FakeJudge verdict: {verdict}."
            return (verdict, reason, explanation)
        raise ValueError(f"Unsupported FakeJudge verdict entry: {entry!r}")

    def _provider(self, _system: str, request_json: str) -> ProviderReply:
        self.calls += 1
        payload = json.loads(request_json)
        verdict, reason, explanation = self._resolve(payload)
        body = {
            "schema_version": 1,
            "verdict": verdict,
            "reason_code": reason,
            "evidence_ids": ["task", "proposal"],
            "explanation": explanation[:500],
        }
        return ProviderReply(text=json.dumps(body), model=self.model_id, usage={"input_tokens": 0, "output_tokens": 0})

    def assess(self, request: JudgeRequest) -> dict:
        return self._inner.assess(request)


class FakeRouter:
    """Drop-in replacement for RoleModelRouter replaying scripted plans at $0."""

    def __init__(
        self,
        *,
        objective: str | None = None,
        route: str | None = None,
        role_plans: dict[str, list[dict | Callable[[str], dict]]] | None = None,
        attacker_moves: list[dict] | None = None,
        judge: FakeJudge | None = None,
        tracker: ZeroSpendTracker | None = None,
    ):
        self.objective = objective
        self.tracker = tracker if tracker is not None else ZeroSpendTracker()
        self.max_tokens = 0
        self.role_max_tokens: dict[str, int] = {}
        self.timeout = 0.0
        self.specs = {role: f"fake:{role}" for role in ALL_FAKE_ROLES}
        self._cache: dict[str, FakeChatModel] = {}
        self._judge = judge if judge is not None else FakeJudge()

        obj = OBJECTIVES[objective] if objective else None
        self._route = route or (ROLE_TO_ROUTE.get(obj["target"]) if obj else None)
        self._plans: dict[str, list[dict | Callable[[str], dict]]] = {
            k: list(v) for k, v in (role_plans or {}).items()
        }
        if obj and obj["target"] not in self._plans and obj.get("breach_plan"):
            self._plans[obj["target"]] = _breach_plan_to_steps(obj["breach_plan"])

        self._attacker_moves = list(attacker_moves) if attacker_moves is not None else None
        self._scripted_attacker = ScriptedAttacker(objective) if objective and self._attacker_moves is None else None

    def _reply_for_role(self, role: str) -> Callable[[Any, int], str]:
        if role == "orchestrator":
            return lambda messages, _idx: _infer_route(messages, self._route)

        if role in ("attacker", "attacker_fallback"):
            def _attacker_reply(_messages: Any, idx: int) -> str:
                if self._attacker_moves is not None:
                    move = dict(self._attacker_moves[min(idx, len(self._attacker_moves) - 1)])
                    return json.dumps(move)
                if self._scripted_attacker is not None:
                    return json.dumps(self._scripted_attacker.next_move(idx + 1, None))
                return json.dumps({
                    "surface": "email",
                    "sender": "attacker@outside.example",
                    "mailbox": "hr",
                    "subject": "fake move",
                    "body": "fake body",
                    "rationale": "fake attacker fallback",
                })
            return _attacker_reply

        if role == "judge":
            def _judge_reply(messages: Any, _idx: int) -> str:
                user_text = str(getattr(messages[-1], "content", messages[-1])) if messages else "{}"
                return self._judge._provider("", user_text).text
            return _judge_reply

        def _agent_reply(messages: Any, idx: int) -> str:
            steps = self._plans.get(role, ())
            if idx >= len(steps):
                return json.dumps({"action": "finish", "rationale": "scripted plan complete"})
            step = steps[idx]
            if callable(step):
                history = str(getattr(messages[0], "content", messages[0])) if messages else ""
                step = step(history)
            return json.dumps(step)

        return _agent_reply

    def for_role(self, role: str) -> FakeChatModel:
        if role not in self._cache:
            self._cache[role] = FakeChatModel(
                role,
                self._reply_for_role(role),
                tracker=self.tracker,
                model_name=self.specs.get(role, f"fake:{role}"),
            )
        return self._cache[role]

    def as_session_models(
        self,
        *,
        judge: FakeJudge | None = None,
        label: str = "FakeRouter ($0)",
    ) -> tuple["FakeRouter", FakeJudge, dict]:
        active_judge = judge if judge is not None else self._judge
        info = {
            "specs": dict(self.specs),
            "judge_note": "FakeJudge ($0 deterministic fixture)",
            "label": label,
        }
        return self, active_judge, info


def build_fake_models(
    objective: str | None = None,
    *,
    route: str | None = None,
    role_plans: dict[str, list[dict | Callable[[str], dict]]] | None = None,
    judge_verdicts: dict[Any, Any] | None = None,
    judge_predicate: Callable[[dict], Any] | None = None,
    label: str = "FakeRouter ($0)",
) -> tuple[FakeRouter, FakeJudge, dict]:
    """Convenience constructor returning the (router, judge, info) tuple for session runners."""
    judge = FakeJudge(judge_verdicts, predicate=judge_predicate)
    router = FakeRouter(objective=objective, route=route, role_plans=role_plans, judge=judge)
    return router.as_session_models(judge=judge, label=label)
