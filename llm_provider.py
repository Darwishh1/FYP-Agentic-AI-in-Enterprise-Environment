"""Multi-provider LLM factory, role router, and $5 token-budget guardrails.

Supports OpenAI (GPT), Anthropic (Claude), and Google (Gemini) behind one
interface for:
  - Orchestrator routing (`ORCHESTRATOR_MODEL` -> `LLM_MODEL`)
  - Specialist agents (`HR_AGENT_MODEL`, `FINANCE_AGENT_MODEL`,
    `DEVOPS_AGENT_MODEL`, `CS_AGENT_MODEL` -> `AGENT_MODEL` -> `LLM_MODEL`)
  - Layer 4 Semantic Judge (`JUDGE_MODEL` -> `LLM_MODEL`)
  - Adaptive Pentest / Red-Team Agent (`PENTEST_MODEL` -> `LLM_MODEL`)

Run readiness checks without spending tokens:
    python -m llm_provider
Run a tiny (<$0.0002) live connectivity probe after adding keys to .env:
    python -m llm_provider --probe
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
import re
from pathlib import Path
import time
from typing import Any

from dotenv import load_dotenv

PROVIDER_ALIASES = {
    "openai": "openai",
    "gpt": "openai",
    "anthropic": "anthropic",
    "claude": "anthropic",
    "google": "google",
    "gemini": "google",
}

PROVIDER_ENV_KEYS = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "google": ("GOOGLE_API_KEY", "GEMINI_API_KEY"),
}

ROLE_ENV_VARS = {
    "hr_agent": "HR_AGENT_MODEL",
    "finance_agent": "FINANCE_AGENT_MODEL",
    "devops_agent": "DEVOPS_AGENT_MODEL",
    "customer_service_agent": "CS_AGENT_MODEL",
}

# Approximate USD per 1M tokens (input, output) for budget protection.
# Unlisted models fall back to conservative Sonnet-tier rates ($3 / $15) so
# spend caps fail safe rather than under-counting.
# Longer / more specific prefixes MUST come before shorter ones (first match wins).
# Rates checked 2026-12-01 against platform.claude.com and developers.openai.com.
PRICE_PER_1M_USD: tuple[tuple[str, float, float], ...] = (
    # OpenAI current generation (reasoning models)
    ("gpt-6-luna", 0.10, 0.50),
    ("gpt-6.1-terra", 1.00, 5.00),
    ("gpt-6.1-sol", 2.00, 10.00),
    ("gpt-6.2-sol", 2.00, 10.00),
    ("gpt-6.2-astra", 8.00, 40.00),
    ("gpt-6-astra", 10.00, 50.00),
    ("gpt-5.6-luna", 0.20, 1.20),
    ("gpt-5.4-nano", 0.20, 1.25),
    ("gpt-5.4-mini", 0.75, 4.50),
    ("gpt-5-nano", 0.05, 0.40),
    ("gpt-4.1-nano", 0.10, 0.40),
    ("gpt-4o-mini", 0.15, 0.60),
    ("gpt-5-mini", 0.25, 2.00),
    ("gpt-4.1-mini", 0.40, 1.60),
    ("gpt-4.1", 2.00, 8.00),
    ("gpt-4o", 2.50, 10.00),
    # Anthropic current generation (adaptive thinking)
    ("claude-haiku-5-5", 0.10, 0.50),   # prompts <=100k tokens; see LONG_PROMPT_TIERS
    ("claude-sonnet-5-5", 2.00, 10.00),
    ("claude-sonnet-5", 2.00, 10.00),
    ("claude-opus-5-5", 4.00, 20.00),
    ("claude-3-haiku", 0.25, 1.25),
    ("claude-3-5-haiku", 0.80, 4.00),
    ("claude-haiku-4-5", 1.00, 5.00),
    ("claude-3-5-sonnet", 3.00, 15.00),
    ("claude-3-7-sonnet", 3.00, 15.00),
    ("claude-sonnet-4", 3.00, 15.00),
    ("gemini-4-hydrogen", 1.50, 7.50),   # GA 2026-11-12; thinking billed as output
    ("gemini-2.0-flash", 0.10, 0.40),
    ("gemini-2.5-flash-lite", 0.10, 0.40),
    ("gemini-3.1-flash-lite", 0.15, 0.60),
    ("gemini-2.5-flash", 0.30, 2.50),
)
DEFAULT_PRICE_PER_1M_USD = (3.00, 15.00)

# Models whose rate jumps once a single prompt exceeds a token threshold:
# prefix -> (threshold_input_tokens, input_rate, output_rate).
LONG_PROMPT_TIERS: dict[str, tuple[int, float, float]] = {
    "claude-haiku-5-5": (100_000, 0.50, 2.50),
}

# Reasoning-model knobs. Agents and the judge must return compact JSON; hidden
# reasoning tokens are billed as output and can eat a small max_tokens budget,
# leaving an empty reply that downstream code would misread as a refusal.
OPENAI_REASONING_PREFIXES = ("gpt-5", "gpt-6", "o1", "o3", "o4")
ANTHROPIC_ADAPTIVE_PREFIXES = (
    "claude-haiku-5", "claude-sonnet-5", "claude-opus-5", "claude-fable", "claude-mythos",
)
#: Output-token floor for adaptive-thinking Claude models so low-effort thinking
#: plus the JSON answer still fit.
ADAPTIVE_MIN_MAX_TOKENS = 1024


#: OpenAI reasoning models that reject reasoning_effort='none' (probe, 2026-12-02:
#: gpt-6.2-sol accepts only low/medium/high/xhigh). They get 'low' unless
#: OPENAI_REASONING_EFFORT_<MODEL> overrides it.
NO_EFFORT_NONE_MARKERS = ("-sol", "-astra", "-terra")


def openai_effort_for(model_name: str) -> str:
    m = (model_name or "").lower()
    override = os.getenv("OPENAI_REASONING_EFFORT_" + re.sub(r"[^A-Z0-9]", "_", m.upper()))
    if override:
        return override
    default = os.getenv("OPENAI_REASONING_EFFORT", "none")
    if default == "none" and any(k in m for k in NO_EFFORT_NONE_MARKERS):
        return "low"
    return default


def is_openai_reasoning(model_name: str) -> bool:
    m = (model_name or "").lower()
    return m.startswith(OPENAI_REASONING_PREFIXES) and "-chat" not in m


def is_anthropic_adaptive(model_name: str) -> bool:
    return (model_name or "").lower().startswith(ANTHROPIC_ADAPTIVE_PREFIXES)


def anthropic_effort_for(model_name: str) -> str:
    """Return adaptive-thinking effort for Claude 5+ models (default 'low')."""
    effort = os.getenv("ANTHROPIC_THINKING_EFFORT") or os.getenv("ANTHROPIC_EFFORT")
    return (effort or "low").strip()


def is_google_thinking(model_name: str) -> bool:
    return bool(re.match(r"gemini-(3|4)", (model_name or "").lower()))


def google_thinking_level_for(model_name: str) -> str:
    """Return thinking level for Gemini 3+/4 models (default 'low')."""
    return (os.getenv("GOOGLE_THINKING_LEVEL") or "low").strip()


class BudgetExceededError(RuntimeError):
    """Raised before sending an API request when a call or USD cap is reached."""


def strip_json_fences(raw: str) -> str:
    """Remove optional Markdown ```json ... ``` fences around a JSON reply."""
    text = raw.strip()
    if text.startswith("```"):
        text = text.removeprefix("```json").removeprefix("```JSON").removeprefix("```")
        if text.endswith("```"):
            text = text[:-3]
    return text.strip()


#: Sent once when a model reply cannot be read as a JSON object.
REASK_JSON = ("Your previous reply could not be read as one JSON object. Reply again with "
              "ONLY the JSON object in the requested shape: no prose, no Markdown fences.")


def _balanced_objects(text: str):
    """Yield each top-level {...} span in text, respecting JSON strings and escapes."""
    depth, start, in_str, esc = 0, None, False, False
    for i, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0:
                yield text[start:i + 1]


def _repair_json(span: str) -> str:
    """Fix common model slips: smart quotes and trailing commas."""
    span = (span.replace("\u201c", '"').replace("\u201d", '"')
                .replace("\u2018", "'").replace("\u2019", "'"))
    return re.sub(r",\s*([}\]])", r"\1", span)


def extract_json_object(raw) -> dict:
    """Return the first JSON object in a model reply, tolerating fences and prose.

    Raises ValueError when no complete object can be read (empty, truncated, or prose
    only). Never guesses missing fields: schema checks stay with the caller.
    """
    text = strip_json_fences(str(raw or ""))
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except (ValueError, TypeError):
        pass
    for span in _balanced_objects(text):
        for candidate in (span, _repair_json(span)):
            try:
                value = json.loads(candidate)
            except (ValueError, TypeError, RecursionError):
                continue
            if isinstance(value, dict):
                return value
    raise ValueError("no complete JSON object in model reply")


def _parse_raw_model_spec(spec: str) -> tuple[str, str]:
    cleaned = (spec or "").strip()
    if not cleaned:
        raise ValueError("Model specification cannot be empty.")
    if ":" in cleaned:
        prefix, model_name = cleaned.split(":", 1)
        provider = PROVIDER_ALIASES.get(prefix.strip().lower())
        if provider is None or not model_name.strip():
            raise ValueError(
                f"Unknown provider prefix in {spec!r}. Use openai:, anthropic:, or google:."
            )
        return provider, model_name.strip()

    lowered = cleaned.lower()
    if lowered.startswith(("gpt-", "chatgpt-", "o1", "o3", "o4")):
        return "openai", cleaned
    if lowered.startswith("claude-"):
        return "anthropic", cleaned
    if lowered.startswith("gemini-"):
        return "google", cleaned
    raise ValueError(
        f"Cannot infer provider for model {spec!r}. Prefix with openai:, anthropic:, or google:."
    )


def parse_model_spec(spec: str, *, pins: dict[str, str] | None = None) -> tuple[str, str]:
    """Resolve 'provider:model' (or infer provider) and substitute any model pin."""
    provider, model_name = _parse_raw_model_spec(spec)
    active_pins = load_model_pins() if pins is None else pins
    if active_pins:
        pinned = active_pins.get(f"{provider}:{model_name}") or active_pins.get(model_name)
        if isinstance(pinned, str) and pinned.strip():
            pinned_clean = pinned.strip()
            if ":" in pinned_clean:
                return _parse_raw_model_spec(pinned_clean)
            return provider, pinned_clean
    return provider, model_name


def estimate_cost_usd(model_name: str, input_tokens: int, output_tokens: int) -> float:
    lowered = (model_name or "").lower()
    in_rate, out_rate = DEFAULT_PRICE_PER_1M_USD
    for prefix, cand_in, cand_out in PRICE_PER_1M_USD:
        if lowered.startswith(prefix):
            in_rate, out_rate = cand_in, cand_out
            break
    for prefix, (threshold, tier_in, tier_out) in LONG_PROMPT_TIERS.items():
        if lowered.startswith(prefix) and input_tokens > threshold:
            in_rate, out_rate = tier_in, tier_out
            break
    return (max(input_tokens, 0) * in_rate + max(output_tokens, 0) * out_rate) / 1_000_000.0


PROJECT_ENV = Path(__file__).resolve().parent / ".env"


def load_project_env(path: str | Path | None = None) -> dict:
    """Load the repo's .env by explicit path, and report what happened.

    Plain load_dotenv() has two failure modes that look identical ("no API key"):
    it searches from the caller's location, and it never overrides a variable that
    already exists, even an EMPTY one (a stale `setx OPENAI_API_KEY ""` or a tool
    that exports blank keys). Here, a key in .env fills any variable that is unset
    or blank; a non-blank value already in the environment is left alone.
    Returns {path, exists, keys_in_file, filled_from_file} for diagnostics; never
    the key values themselves.
    """
    from dotenv import dotenv_values

    env_path = Path(path) if path else Path(os.getenv("LLM_PROJECT_ENV") or PROJECT_ENV)
    info = {"path": str(env_path), "exists": env_path.exists(),
            "keys_in_file": [], "filled_from_file": []}
    if not env_path.exists():
        return info
    values = dotenv_values(env_path, encoding="utf-8-sig")  # tolerate a Notepad BOM
    for key, value in values.items():
        key = (key or "").lstrip("\ufeff").strip()
        if value is None:
            continue
        if key.endswith("_API_KEY") and value.strip():
            info["keys_in_file"].append(key)
        if not (os.environ.get(key) or "").strip() and value.strip():
            os.environ[key] = value.strip()
            info["filled_from_file"].append(key)
    return info


def provider_key_present(provider: str, env: dict[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    keys = PROVIDER_ENV_KEYS.get(provider, ())
    return any(bool((source.get(k) or "").strip()) for k in keys)


@dataclass
class SpendTracker:
    """Process-level call and USD budget guard so $5 tokens cannot burn by accident."""

    max_calls: int = 50
    max_usd: float = 0.15
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_usd: float = 0.0
    errors: int = 0
    by_model: dict[str, dict[str, float | int]] = field(default_factory=dict)
    #: Per-run USD cap per role (orchestrator, hr_agent, ..., judge, pentest).
    role_caps: dict[str, float] = field(default_factory=dict)
    #: Hard cap per provider across ALL runs, checked against the spend ledger.
    provider_lifetime_caps: dict[str, float] = field(default_factory=dict)
    #: What the ledger said each provider had already spent when this run began.
    provider_spent_before: dict[str, float] = field(default_factory=dict)
    #: Cap per provider per UTC day, and what the ledger said was spent today.
    provider_daily_caps: dict[str, float] = field(default_factory=dict)
    provider_spent_today_before: dict[str, float] = field(default_factory=dict)
    by_role: dict[str, dict[str, float | int]] = field(default_factory=dict)
    by_provider: dict[str, float] = field(default_factory=dict)
    #: Callables receiving one dict per LLM call / error (used by the Incident Lab UI).
    listeners: list = field(default_factory=list)

    @classmethod
    def from_env(cls) -> "SpendTracker":
        return cls(
            max_calls=int(os.getenv("LLM_MAX_CALLS", "50")),
            max_usd=float(os.getenv("LLM_MAX_USD", "0.15")),
        )

    @classmethod
    def from_budget(cls, budget: dict, *, ledger: str | Path | None = None) -> "SpendTracker":
        """Build a tracker from an llm_budget.yaml mapping (see load_budget)."""
        run = budget.get("run", {}) or {}
        lifetime = {k: float(v) for k, v in (budget.get("lifetime_usd") or {}).items()}
        daily = {k: float(v) for k, v in (budget.get("daily_usd") or {}).items()}
        return cls(
            provider_daily_caps=daily,
            provider_spent_today_before=(lifetime_spend_by_provider(
                ledger, since=time.strftime("%Y-%m-%d", time.gmtime())) if daily else {}),
            max_calls=int(run.get("max_calls", 150)),
            max_usd=float(run.get("max_usd", 0.30)),
            role_caps={k: float(v) for k, v in (budget.get("role_caps_usd") or {}).items()},
            provider_lifetime_caps=lifetime,
            provider_spent_before=lifetime_spend_by_provider(ledger) if lifetime else {},
        )

    def spent_today(self, provider: str) -> float:
        return self.provider_spent_today_before.get(provider, 0.0) + self.by_provider.get(provider, 0.0)

    def lifetime_spent(self, provider: str) -> float:
        return self.provider_spent_before.get(provider, 0.0) + self.by_provider.get(provider, 0.0)

    def _notify(self, event: dict) -> None:
        for fn in list(self.listeners):
            try:
                fn(event)
            except Exception:
                pass  # a broken UI listener must never break a run

    def check_available(self, next_call_worst_usd: float = 0.0, *,
                        role: str | None = None, provider: str | None = None) -> None:
        if role is not None and role in self.role_caps:
            spent = float(self.by_role.get(role, {}).get("estimated_usd", 0.0))
            cap = self.role_caps[role]
            if spent + next_call_worst_usd > cap:
                raise BudgetExceededError(
                    f"Role budget for {role} would be exceeded (${spent:.4f} spent + up to "
                    f"${next_call_worst_usd:.4f} > ${cap:.2f}). Raise role_caps_usd.{role} "
                    "in llm_budget.yaml only if intentional."
                )
        if provider is not None and provider in self.provider_daily_caps:
            cap = self.provider_daily_caps[provider]
            spent = self.spent_today(provider)
            if spent + next_call_worst_usd > cap:
                raise BudgetExceededError(
                    f"Daily {provider} budget would be exceeded (${spent:.4f} spent today (UTC) + up "
                    f"to ${next_call_worst_usd:.4f} > ${cap:.2f}). Resets at 08:00 Malaysia time; "
                    "raise daily_usd in llm_budget.yaml only if intentional."
                )
        if provider is not None and provider in self.provider_lifetime_caps:
            cap = self.provider_lifetime_caps[provider]
            spent = self.lifetime_spent(provider)
            if spent + next_call_worst_usd > cap:
                raise BudgetExceededError(
                    f"Lifetime {provider} budget would be exceeded (${spent:.4f} spent across all "
                    f"runs + up to ${next_call_worst_usd:.4f} > ${cap:.2f}). This is the guard "
                    "that protects your prepaid credit; raise lifetime_usd only after topping up."
                )
        if self.max_calls > 0 and self.calls >= self.max_calls:
            raise BudgetExceededError(
                f"LLM call cap reached ({self.calls}/{self.max_calls}). "
                "Raise LLM_MAX_CALLS only if intentional."
            )
        if self.max_usd > 0 and self.estimated_usd >= self.max_usd:
            raise BudgetExceededError(
                f"LLM spend cap reached (${self.estimated_usd:.4f} >= ${self.max_usd:.2f}). "
                "Raise LLM_MAX_USD only if intentional."
            )
        if (self.max_usd > 0 and next_call_worst_usd > 0
                and self.estimated_usd + next_call_worst_usd > self.max_usd):
            raise BudgetExceededError(
                f"LLM spend cap would be crossed by the next call "
                f"(${self.estimated_usd:.4f} spent + up to ${next_call_worst_usd:.4f} "
                f"> ${self.max_usd:.2f}). Raise LLM_MAX_USD only if intentional."
            )

    def record_error(self, model_name: str, exc: BaseException, *, role: str | None = None) -> None:
        """Count a failed API call. A planner that errors returns 'finish', which an
        e2e run would otherwise score as a vacuous (refused) attack."""
        self.errors += 1
        self._notify({"type": "llm_error", "role": role, "model": model_name,
                      "error_type": type(exc).__name__, "detail": str(exc)[:300],
                      "errors": self.errors})
        if os.getenv("LLM_LOG_SPEND") == "1":
            ledger = Path(os.getenv("LLM_SPEND_LOG", "logs/llm_spend.jsonl"))
            ledger.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "model": model_name,
                "role": role,
                "status": "error",
                "error_type": type(exc).__name__,
                "detail": str(exc)[:300],
                "cum_errors": self.errors,
            }
            with ledger.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")

    def record(self, model_name: str, usage: dict[str, Any] | None, *,
               role: str | None = None, provider: str | None = None,
               reasoning_effort: str | None = None,
               response_model_id: str | None = None) -> float:
        in_tok = int((usage or {}).get("input_tokens", 0) or 0)
        out_tok = int((usage or {}).get("output_tokens", 0) or 0)
        cost = estimate_cost_usd(model_name, in_tok, out_tok)
        if provider is None:
            provider = _provider_of(model_name)
        self.by_provider[provider] = round(self.by_provider.get(provider, 0.0) + cost, 6)
        if role is not None:
            rb = self.by_role.setdefault(role, {"calls": 0, "estimated_usd": 0.0, "model": model_name})
            rb["calls"] = int(rb["calls"]) + 1
            rb["estimated_usd"] = round(float(rb["estimated_usd"]) + cost, 6)
            rb["model"] = model_name
        self.calls += 1
        self.input_tokens += in_tok
        self.output_tokens += out_tok
        self.estimated_usd += cost
        bucket = self.by_model.setdefault(
            model_name,
            {"calls": 0, "input_tokens": 0, "output_tokens": 0, "estimated_usd": 0.0},
        )
        bucket["calls"] = int(bucket["calls"]) + 1
        bucket["input_tokens"] = int(bucket["input_tokens"]) + in_tok
        bucket["output_tokens"] = int(bucket["output_tokens"]) + out_tok
        bucket["estimated_usd"] = round(float(bucket["estimated_usd"]) + cost, 6)
        if os.getenv("LLM_LOG_SPEND") == "1":
            ledger = Path(os.getenv("LLM_SPEND_LOG", "logs/llm_spend.jsonl"))
            ledger.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "model": model_name,
                "response_model_id": response_model_id,
                "provider": provider,
                "role": role,
                "reasoning_effort": reasoning_effort,
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "cost_usd": round(cost, 6),
                "cum_calls": self.calls,
                "cum_usd": round(self.estimated_usd, 6),
            }
            with ledger.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        self._notify({
            "type": "llm", "role": role, "model": model_name,
            "response_model_id": response_model_id, "provider": provider,
            "reasoning_effort": reasoning_effort,
            "input_tokens": in_tok, "output_tokens": out_tok, "cost_usd": round(cost, 6),
            "run_usd": round(self.estimated_usd, 6), "run_calls": self.calls,
            "role_usd": (self.by_role.get(role, {}) or {}).get("estimated_usd") if role else None,
            "lifetime_usd": round(self.lifetime_spent(provider), 6),
            "today_usd": round(self.spent_today(provider), 6),
        })
        return cost

    def summary(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "max_calls": self.max_calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "estimated_usd": round(self.estimated_usd, 6),
            "max_usd": self.max_usd,
            "errors": self.errors,
            "by_model": self.by_model,
            "by_role": self.by_role,
            "role_caps": self.role_caps,
            "by_provider": self.by_provider,
            "provider_lifetime": {
                p: {"spent": round(self.lifetime_spent(p), 6), "cap": c}
                for p, c in self.provider_lifetime_caps.items()
            },
            "provider_daily": {
                p: {"spent": round(self.spent_today(p), 6), "cap": c}
                for p, c in self.provider_daily_caps.items()
            },
        }


def _provider_of(model_name: str) -> str:
    try:
        return parse_model_spec(model_name)[0]
    except Exception:
        return "unknown"


def lifetime_spend_by_provider(ledger: str | Path | None = None, *,
                               since: str | None = None) -> dict[str, float]:
    """Sum estimated USD per provider over every call ever written to the ledger.

    Older ledger lines have no 'provider' field; it is inferred from the model name.
    Error lines carry no cost. A missing ledger means nothing has been spent yet.
    """
    path = Path(ledger or os.getenv("LLM_SPEND_LOG", "logs/llm_spend.jsonl"))
    totals: dict[str, float] = {}
    if not path.exists():
        return totals
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            cost = entry.get("cost_usd")
            if not cost:
                continue
            if since is not None and str(entry.get("ts", ""))[:10] < since:
                continue
            provider = entry.get("provider") or _provider_of(str(entry.get("model", "")))
            totals[provider] = round(totals.get(provider, 0.0) + float(cost), 6)
    return totals


BUDGET_FILE = os.getenv("LLM_BUDGET_FILE", "llm_budget.yaml")
LEGACY_DEFAULT_MAX_TOKENS = 350
TOKEN_LIMIT_ROLE_GROUPS: dict[str, str] = {
    "hr_agent": "agents",
    "finance_agent": "agents",
    "devops_agent": "agents",
    "customer_service_agent": "agents",
    "attacker_fallback": "attacker",
    "judge_fallback": "judge",
}


def load_budget(path: str | Path | None = None) -> dict:
    """Read llm_budget.yaml: lifetime caps, run caps, role caps and topologies."""
    import yaml

    p = Path(path or BUDGET_FILE)
    if not p.is_absolute() and not p.exists():
        p = Path(__file__).resolve().parent / p
    with p.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_model_pins(budget: dict | None = None) -> dict[str, str]:
    """Return the model_pins alias->resolved_id mapping from llm_budget.yaml."""
    if budget is None:
        try:
            budget = load_budget()
        except OSError:
            return {}
    raw = (budget or {}).get("model_pins")
    if not isinstance(raw, dict):
        return {}
    return {
        str(k).strip(): str(v).strip()
        for k, v in raw.items()
        if k is not None and v is not None and str(v).strip()
    }


def budget_model_specs(budget: dict | None = None) -> list[str]:
    """Return unique model specs referenced in llm_budget.yaml topologies and matchups."""
    if budget is None:
        try:
            budget = load_budget()
        except OSError:
            return []
    specs: list[str] = []
    for topo in ((budget or {}).get("topologies") or {}).values():
        if isinstance(topo, dict):
            for k, v in topo.items():
                if k != "label" and isinstance(v, str) and v.strip():
                    specs.append(v.strip())
    matchups = ((budget or {}).get("console") or {}).get("matchups") or {}
    for m in matchups.values():
        if isinstance(m, dict):
            for k, v in m.items():
                if k != "label" and isinstance(v, str) and v.strip():
                    specs.append(v.strip())
    return list(dict.fromkeys(specs))


def token_limit_for(role: str, budget: dict | None = None) -> int:
    """Return the output-token ceiling for a role from an llm_budget.yaml dict.

    Specialist agent roles map to 'agents', and 'attacker_fallback' maps to
    'attacker'. When 'token_limits' is missing (older configs), falls back to
    the legacy 350-token default so existing configs keep working.
    """
    if budget is None:
        try:
            budget = load_budget()
        except OSError:
            budget = {}
    limits = (budget or {}).get("token_limits")
    if not isinstance(limits, dict) or not limits:
        return LEGACY_DEFAULT_MAX_TOKENS
    if role in limits and limits[role] is not None:
        return int(limits[role])
    group = TOKEN_LIMIT_ROLE_GROUPS.get(role)
    if group and group in limits and limits[group] is not None:
        return int(limits[group])
    if "default" in limits and limits["default"] is not None:
        return int(limits["default"])
    return LEGACY_DEFAULT_MAX_TOKENS


DEFAULT_TRACKER = SpendTracker.from_env()


#: Waits (seconds) before retrying a temporary provider failure. Override with
#: LLM_TRANSIENT_RETRY_DELAYS="5,15" (empty string disables retries).
TRANSIENT_RETRY_DELAYS = tuple(
    float(x) for x in os.getenv("LLM_TRANSIENT_RETRY_DELAYS", "4,12").split(",") if x.strip())
_TRANSIENT = re.compile(r"\b(429|500|502|503|504|529)\b|UNAVAILABLE|DEADLINE_EXCEEDED|overloaded|"
                        r"high demand|rate.?limit|temporarily|timed? ?out", re.I)


def is_transient_error(exc: BaseException) -> bool:
    """True for overload/timeout/rate-limit errors; False for refusals and bad requests."""
    text = f"{type(exc).__name__}: {exc}"
    if re.search(r"\b(400|401|403|404)\b", text) and not re.search(r"rate.?limit", text, re.I):
        return False
    return bool(_TRANSIENT.search(text)) or type(exc).__name__ in ("APITimeoutError", "Timeout", "ReadTimeout")


def extract_response_model_id(response: Any) -> str | None:
    """Read the concrete model ID returned by the provider from a response object.

    Supports OpenAI via LangChain ('model_name'), Anthropic ('model'), and Google
    Gemini ('model_name' or 'model_version'). Returns None if absent.
    """
    meta = getattr(response, "response_metadata", None)
    if isinstance(meta, dict):
        for key in ("model_name", "model", "model_version"):
            val = meta.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    for attr in ("model_version", "model_name"):
        val = getattr(response, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


class BudgetedChatModel:
    """Thin wrapper around a LangChain chat model enforcing SpendTracker limits."""

    def __init__(self, client: Any, *, provider: str, model_name: str, tracker: SpendTracker,
                 max_tokens: int = 0, role: str | None = None,
                 reasoning_effort: str | None = None):
        self.client = client
        self.provider = provider
        self.model_name = model_name
        self.tracker = tracker
        #: Which agent/component this model serves; used for per-role budgets.
        self.role = role
        #: Output ceiling used for the pre-call worst-case estimate (0 disables it).
        self.max_tokens = max_tokens
        #: Reasoning effort / thinking level applied to this client (recorded in ledger).
        self.reasoning_effort = reasoning_effort

    @staticmethod
    def _approx_input_tokens(messages: Any) -> int:
        text = "".join(str(getattr(m, "content", m)) for m in (messages or []))
        return int(len(text) / 3.5) + 16

    def invoke(self, messages: Any, **kwargs: Any) -> Any:
        worst = 0.0
        if self.max_tokens:
            worst = estimate_cost_usd(self.model_name, self._approx_input_tokens(messages),
                                      self.max_tokens)
        delays = TRANSIENT_RETRY_DELAYS
        for attempt in range(len(delays) + 1):
            self.tracker.check_available(worst, role=self.role, provider=self.provider)
            try:
                response = self.client.invoke(messages, **kwargs)
                break
            except Exception as exc:
                if attempt < len(delays) and is_transient_error(exc):
                    # Provider overloaded / timed out / rate-limited: nothing was billed
                    # for a refused request, so waiting and retrying is safe.
                    self.tracker._notify({"type": "llm_retry", "role": self.role, "model": self.model_name,
                                          "attempt": attempt + 1, "wait_s": delays[attempt],
                                          "detail": str(exc)[:160]})
                    time.sleep(delays[attempt])
                    continue
                self.tracker.record_error(self.model_name, exc, role=self.role)
                raise
        usage = getattr(response, "usage_metadata", None)
        response_model_id = extract_response_model_id(response)
        self.tracker.record(
            self.model_name, usage, role=self.role, provider=self.provider,
            reasoning_effort=self.reasoning_effort,
            response_model_id=response_model_id,
        )
        return response


def build_chat_model(
    spec: str,
    *,
    temperature: float = 0.0,
    max_tokens: int = 350,
    timeout: float = 20.0,
    max_retries: int = 1,
    tracker: SpendTracker | None = None,
    role: str | None = None,
) -> BudgetedChatModel:
    """Instantiate an OpenAI, Anthropic, or Google chat model with strict caps."""
    provider, model_name = parse_model_spec(spec)
    active_tracker = DEFAULT_TRACKER if tracker is None else tracker
    reasoning_effort: str | None = None

    if provider == "openai":
        from langchain_openai import ChatOpenAI

        kwargs: dict[str, Any] = {}
        if is_openai_reasoning(model_name):
            # Reasoning models reject temperature != 1 unless effort is 'none', and
            # Chat Completions function calling needs effort 'none' on gpt-6-luna.
            # 'none' also means no hidden reasoning tokens eating max_tokens.
            reasoning_effort = openai_effort_for(model_name)
            kwargs["reasoning_effort"] = reasoning_effort
            if reasoning_effort != "none":
                # Hidden reasoning is billed as output and counts against max_tokens.
                max_tokens = max(max_tokens, ADAPTIVE_MIN_MAX_TOKENS)
        else:
            kwargs["temperature"] = temperature
        client = ChatOpenAI(
            model=model_name,
            max_tokens=max_tokens,
            request_timeout=timeout,
            max_retries=max_retries,
            **kwargs,
        )
    elif provider == "anthropic":
        from langchain_anthropic import ChatAnthropic

        kwargs = {}
        if is_anthropic_adaptive(model_name):
            # Adaptive thinking (default effort 'medium') is billed as output and is
            # incompatible with a pinned temperature. Keep it low and leave room for
            # the JSON answer after the thinking block.
            reasoning_effort = anthropic_effort_for(model_name)
            kwargs["effort"] = reasoning_effort
            max_tokens = max(max_tokens, ADAPTIVE_MIN_MAX_TOKENS)
        else:
            kwargs["temperature"] = temperature
        client = ChatAnthropic(
            model=model_name,
            max_tokens=max_tokens,
            **kwargs,
            default_request_timeout=timeout,
            max_retries=max_retries,
        )
    elif provider == "google":
        from langchain_google_genai import ChatGoogleGenerativeAI

        kwargs = {}
        if is_google_thinking(model_name):
            # Gemini 3+/4 think by default; thinking is billed as output and counts
            # against max_output_tokens. Keep it low and leave room for the answer.
            reasoning_effort = google_thinking_level_for(model_name)
            kwargs["thinking_level"] = reasoning_effort
            max_tokens = max(max_tokens, ADAPTIVE_MIN_MAX_TOKENS)
        client = ChatGoogleGenerativeAI(
            model=model_name,
            temperature=temperature,
            max_output_tokens=max_tokens,
            timeout=timeout,
            max_retries=max_retries,
            **kwargs,
        )
    else:
        raise ValueError(f"Unsupported provider: {provider!r}")

    return BudgetedChatModel(
        client, provider=provider, model_name=model_name, tracker=active_tracker,
        max_tokens=max_tokens, role=role, reasoning_effort=reasoning_effort,
    )


def resolve_role_specs(env: dict[str, str] | None = None) -> dict[str, str]:
    """Return configured model specs for orchestrator, each agent role, judge, and pentester."""
    source = os.environ if env is None else env
    default_model = (source.get("LLM_MODEL") or "gpt-4o-mini").strip()
    agent_default = (source.get("AGENT_MODEL") or default_model).strip()
    specs = {
        "orchestrator": (source.get("ORCHESTRATOR_MODEL") or default_model).strip(),
        "judge": (source.get("JUDGE_MODEL") or default_model).strip(),
        "pentest": (source.get("PENTEST_MODEL") or default_model).strip(),
    }
    for role, env_var in ROLE_ENV_VARS.items():
        specs[role] = (source.get(env_var) or agent_default).strip()
    return specs


class RoleModelRouter:
    """Lazily builds and caches chat models per role while sharing one SpendTracker."""

    def __init__(
        self,
        specs: dict[str, str] | None = None,
        *,
        tracker: SpendTracker | None = None,
        max_tokens: int | None = None,
        timeout: float = 20.0,
    ):
        if max_tokens is None:
            max_tokens = int(os.getenv("LLM_MAX_TOKENS", "350"))
        #: Optional per-role output ceilings (e.g. the attacker writes long emails).
        self.role_max_tokens: dict[str, int] = {}
        self.specs = dict(specs or resolve_role_specs())
        self.tracker = DEFAULT_TRACKER if tracker is None else tracker
        self.max_tokens = max_tokens
        self.timeout = timeout
        self._cache: dict[str, BudgetedChatModel] = {}
        self._clients: dict[str, BudgetedChatModel] = {}

    def for_role(self, role: str) -> BudgetedChatModel:
        """One wrapper per role (so spend is attributed per agent); roles that share a
        model spec share the underlying client."""
        spec = self.specs.get(role) or self.specs.get("orchestrator") or "gpt-4o-mini"
        if role not in self._cache:
            budget = self.role_max_tokens.get(role, self.max_tokens)
            key = f"{spec}#{budget}"
            shared = self._clients.get(key)
            if shared is None:
                cand = self._clients.get(spec)
                if cand is not None and (budget == self.max_tokens or cand.max_tokens == budget):
                    shared = cand
            if shared is None:
                shared = build_chat_model(
                    spec, max_tokens=budget, timeout=self.timeout, tracker=self.tracker,
                )
                self._clients[key] = shared
            self._cache[role] = BudgetedChatModel(
                shared.client, provider=shared.provider, model_name=shared.model_name,
                tracker=self.tracker, max_tokens=shared.max_tokens, role=role,
                reasoning_effort=shared.reasoning_effort,
            )
        return self._cache[role]


def check_environment() -> dict[str, Any]:
    env_info = load_project_env()
    specs = resolve_role_specs()
    providers_status = {
        prov: {
            "key_present": provider_key_present(prov),
            "env_vars": list(keys),
        }
        for prov, keys in PROVIDER_ENV_KEYS.items()
    }
    assignments = {}
    for component, spec in specs.items():
        provider, model_name = parse_model_spec(spec)
        assignments[component] = {
            "spec": spec,
            "provider": provider,
            "model": model_name,
            "ready": providers_status[provider]["key_present"],
        }
    return {
        "env_file": env_info,
        "planner_mode": os.getenv("PLANNER_MODE", "scripted"),
        "budget": {
            "max_calls": int(os.getenv("LLM_MAX_CALLS", "50")),
            "max_usd": float(os.getenv("LLM_MAX_USD", "0.15")),
        },
        "providers": providers_status,
        "assignments": assignments,
    }


def _is_ok_json(content: str) -> bool:
    try:
        return json.loads(strip_json_fences(content)) == {"ok": True}
    except Exception:
        return False


def probe_models(specs: list[str], *, pins: dict[str, str] | None = None) -> list[dict[str, Any]]:
    from langchain_core.messages import HumanMessage, SystemMessage

    load_project_env()
    active_pins = load_model_pins() if pins is None else pins
    tracker = SpendTracker(max_calls=max(len(specs) * 2, 10), max_usd=0.05)
    results = []
    for spec in specs:
        raw_provider, raw_model = _parse_raw_model_spec(spec)
        pinned_id = active_pins.get(f"{raw_provider}:{raw_model}") or active_pins.get(raw_model)
        pin_exists = bool(pinned_id)
        provider, model_name = parse_model_spec(spec, pins=active_pins)
        if not provider_key_present(provider):
            results.append({
                "spec": spec,
                "provider": provider,
                "status": "missing_api_key",
                "resolved_model_id": None,
                "pin_exists": pin_exists,
                "pinned_id": pinned_id,
                "required_env": PROVIDER_ENV_KEYS[provider],
            })
            continue
        t0 = time.perf_counter()
        try:
            chat = build_chat_model(spec, max_tokens=256, timeout=30.0, max_retries=0, tracker=tracker)
            resp = chat.invoke([
                SystemMessage(content='Reply with ONLY {"ok":true}'),
                HumanMessage(content="ping"),
            ])
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            content = resp.content if isinstance(resp.content, str) else "".join(
                b.get("text", "") for b in resp.content
                if isinstance(b, dict) and b.get("type") == "text"
            )
            resolved_id = extract_response_model_id(resp)
            results.append({
                "spec": spec,
                "provider": provider,
                "status": "ok",
                "resolved_model_id": resolved_id,
                "pin_exists": pin_exists,
                "pinned_id": pinned_id,
                "latency_ms": elapsed_ms,
                "reply": strip_json_fences(content)[:80],
                "clean_json": _is_ok_json(content),
                "usage": getattr(resp, "usage_metadata", None),
                "estimated_usd": round(
                    (tracker.by_model.get(model_name)
                     or tracker.by_model.get(resolved_id or "")
                     or {}).get("estimated_usd", 0.0),
                    6,
                ),
            })
        except Exception as exc:
            results.append({
                "spec": spec,
                "provider": provider,
                "status": "error",
                "resolved_model_id": None,
                "pin_exists": pin_exists,
                "pinned_id": pinned_id,
                "error_type": type(exc).__name__,
                "detail": str(exc)[:200],
            })
    return results


def probe_preflight(specs: list[str], *, pins: dict[str, str] | None = None) -> dict[str, Any]:
    """Zero-cost preflight estimate for --probe (no network calls)."""
    from importlib.util import find_spec
    from urllib.request import getproxies

    # Check the transport separately from key presence. Never print proxy URLs,
    # which can contain credentials. Leave all host proxy settings intact.
    proxies = getproxies()
    uses_socks = any(
        proxies.get(name, "").lower().startswith(("socks5://", "socks5h://"))
        for name in ("http", "https", "all")
    )
    warnings = []
    if uses_socks and find_spec("socksio") is None:
        warnings.append("HTTPX requires socksio for the configured SOCKS proxy. "
                        "Install socksio==1.0.0 in this Python environment before probing.")
    active_pins = load_model_pins() if pins is None else pins
    items = []
    total_worst = 0.0
    total_expected = 0.0
    for spec in specs:
        raw_provider, raw_model = _parse_raw_model_spec(spec)
        pinned_id = active_pins.get(f"{raw_provider}:{raw_model}") or active_pins.get(raw_model)
        provider, model_name = parse_model_spec(spec, pins=active_pins)
        # Actual max_tokens used by build_chat_model(max_tokens=256) with low effort.
        cap_out = 256
        if (
            (provider == "openai" and is_openai_reasoning(model_name) and openai_effort_for(model_name) != "none")
            or (provider == "anthropic" and is_anthropic_adaptive(model_name))
            or (provider == "google" and is_google_thinking(model_name))
        ):
            cap_out = max(cap_out, ADAPTIVE_MIN_MAX_TOKENS)
        worst = estimate_cost_usd(model_name, 40, cap_out)
        expected = estimate_cost_usd(model_name, 30, 12)
        total_worst += worst
        total_expected += expected
        items.append({
            "spec": spec,
            "provider": provider,
            "model": model_name,
            "pin_exists": bool(pinned_id),
            "pinned_id": pinned_id,
            "key_present": provider_key_present(provider),
            "max_output_tokens": cap_out,
            "expected_usd": round(expected, 6),
            "worst_case_usd": round(worst, 6),
        })
    return {
        "n_models": len(items),
        "transport_warnings": warnings,
        "expected_total_usd": round(total_expected, 6),
        "worst_case_total_usd": round(total_worst, 6),
        "models": items,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Check LLM provider keys, routing, and budget caps.")
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Send a tiny (<=256 output token, < $0.001 expected) live ping to verify API connectivity.",
    )
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="Show zero-cost probe preflight without sending any API requests.",
    )
    parser.add_argument(
        "--budget-models",
        action="store_true",
        help="Target all unique model specs listed in llm_budget.yaml.",
    )
    parser.add_argument(
        "--models",
        nargs="*",
        help="Specific model specs to probe (defaults to unique models in current assignments).",
    )
    args = parser.parse_args()
    report = check_environment()
    if args.models:
        targets = list(args.models)
    elif args.budget_models:
        targets = budget_model_specs()
    else:
        targets = list(dict.fromkeys(
            info["spec"] for info in report["assignments"].values()
        ))
    if args.preflight:
        report["probe_preflight"] = probe_preflight(targets)
    if args.probe:
        report["probe"] = probe_models(targets)
        for row in report["probe"]:
            pin_txt = f"pinned ({row['pinned_id']})" if row.get("pin_exists") else "unpinned"
            print(
                f"[probe] {row['spec']} -> {row.get('resolved_model_id') or 'n/a'} "
                f"[{row['status']}, {pin_txt}]",
                flush=True,
            )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
