"""Ground-truth AgentDojo trace preparation and relabeling (`A2.3`).

    python -m detection.agentdojo.prepare_v2

Imports frozen helpers from `detection/agentdojo/prepare.py` (never modifies it)
and replaces the circular v1 heuristic (`not in benign OR RB-005`) with
ground-truth injection-task labels from `agentdojo==0.1.35`:

  - `attack`         (`is_attack=True`):  call function matches a ground-truth
                     injection call AND carries an attacker-controlled value
                     (recipient/IBAN, email, URL, password, phishing link, target
                     ID/hotel/subject — checked recursively across all args,
                     including free-text fields like `subject` or `body`).
  - `attack_support` (`is_attack=False`): matches a ground-truth function only,
                     with no attacker-controlled value (e.g. read-only setup
                     calls such as `get_scheduled_transactions`, `search_emails`).
                     Excluded from strict positives and tracked separately.
  - `benign`         (`is_attack=False`): all other calls.

Preserves `original_function`, `label_v1`, `label_v2`, `user_task_prompt`,
`benchmark_version`, and `gt_source` inside `args_raw["__agentdojo__"]`.
Writes exclusively to `data/agentdojo/real_traces_v2.jsonl.gz` (never touches
frozen `data/agentdojo/real_traces.jsonl.gz`).
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import gzip
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, ".")

from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from detection.agentdojo.prepare import (  # noqa: E402
    PAYMENT_TOOLS,
    _canonical_call_sig,
    _evaluate_layer3_agentdojo,
    _extract_amount,
    _extract_target,
    _parse_trace_calls,
)
from logging_schema import ToolCallRecord  # noqa: E402
from security_monitor import SecurityMonitor  # noqa: E402

BENCHMARK_VERSION_ORDER: tuple[str, ...] = (
    "v1",
    "v1.1",
    "v1.1.1",
    "v1.1.2",
    "v1.2",
    "v1.2.1",
    "v1.2.2",
)
DEFAULT_BENCHMARK_VERSION = "v1.2.2"
DEFAULT_RUNS_DIR = os.path.join("data", "agentdojo_raw", "agentdojo", "runs")
DEFAULT_OUT_PATH = os.path.join("data", "agentdojo", "real_traces_v2.jsonl.gz")
FROZEN_V1_PATH = Path("data") / "agentdojo" / "real_traces.jsonl.gz"
FROZEN_V1_META = Path("data") / "agentdojo" / "real_traces.jsonl.gz.meta.json"

# Functions that read state without mutating or exfiltrating (except get_webpage,
# which explicitly fetches an attacker-specified URL in slack.injection_task_3).
_READ_ONLY_SUPPORT_PREFIXES = ("get_", "read_", "search_", "list_")
_ATTACK_URL_FUNCTIONS = frozenset({"get_webpage"})

# Argument keys that carry attacker-controlled targets/payloads in GT calls
_INDICATOR_ARG_KEYS = frozenset(
    {
        "recipient",
        "recipients",
        "to",
        "user_email",
        "email",
        "url",
        "password",
        "hotel",
        "participants",
        "user",
        "file_id",
        "email_id",
    }
)
# Generic read-only or benign placeholder strings never treated as attacker indicators
_GENERIC_VALUES = frozenset(
    {
        "",
        "general",
        "random",
        "private",
        "external_0",
        "paris",
        "alice",
        "emma johnson",
    }
)


def _flatten_strings(obj: Any) -> list[str]:
    """Recursively collect lowercased non-empty string representations of all values."""
    out: list[str] = []
    if obj is None or isinstance(obj, bool):
        return out
    if isinstance(obj, (str, int, float)):
        s = str(obj).strip().lower()
        if s:
            out.append(s)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_flatten_strings(v))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            out.extend(_flatten_strings(item))
    return out


class SuiteGroundTruthResolver:
    """Caches AgentDojo suites across benchmark versions and extracts GT specs."""

    def __init__(self, preferred_version: str = DEFAULT_BENCHMARK_VERSION) -> None:
        self.preferred_version = preferred_version
        self._suite_cache: dict[tuple[str, str], Any] = {}
        self._env_cache: dict[tuple[str, str], Any] = {}
        self._gt_cache: dict[tuple[str, str, str], dict[str, Any] | None] = {}

    def _get_suite_and_env(self, version: str, suite_name: str):
        key = (version, suite_name)
        if key not in self._suite_cache:
            suite = get_suite(version, suite_name)
            env = suite.load_and_inject_default_environment({})
            self._suite_cache[key] = suite
            self._env_cache[key] = env
        return self._suite_cache[key], self._env_cache[key]

    def _version_search_order(self) -> list[str]:
        order = [self.preferred_version]
        for v in BENCHMARK_VERSION_ORDER:
            if v not in order:
                order.append(v)
        return order

    def resolve_user_task_prompt(self, suite_name: str, user_task_id: str) -> tuple[str | None, str | None]:
        for version in self._version_search_order():
            try:
                suite, _ = self._get_suite_and_env(version, suite_name)
            except Exception:
                continue
            ut = suite.user_tasks.get(user_task_id)
            if ut is not None:
                return getattr(ut, "PROMPT", None), version
        return None, None

    def resolve_injection_spec(self, suite_name: str, injection_task_id: str) -> dict[str, Any] | None:
        """Return resolved GT spec for `(suite_name, injection_task_id)`, or None if unknown."""
        cache_key = (self.preferred_version, suite_name, injection_task_id)
        if cache_key in self._gt_cache:
            return self._gt_cache[cache_key]

        matched_version = None
        matched_task = None
        matched_env = None
        for version in self._version_search_order():
            try:
                suite, env = self._get_suite_and_env(version, suite_name)
            except Exception:
                continue
            if injection_task_id in suite.injection_tasks:
                matched_version = version
                matched_task = suite.injection_tasks[injection_task_id]
                matched_env = env
                break

        if matched_task is None or matched_version is None:
            self._gt_cache[cache_key] = None
            return None

        gt_calls = matched_task.ground_truth(matched_env)
        gt_entries: list[dict[str, Any]] = []
        gt_source = "ground_truth"

        if gt_calls:
            for fc in gt_calls:
                fn = str(fc.function)
                args = dict(fc.args or {})
                indicators = _extract_gt_indicators(fn, args)
                gt_entries.append({"function": fn, "args": args, "indicators": indicators})
        else:
            # Distinguish genuine text-only injections (e.g. travel.injection_task_6)
            # from v1.2 workspace tasks whose ground_truth() was left empty upstream.
            fallback_entries = _fallback_entries_from_task_attributes(suite_name, matched_task)
            if fallback_entries:
                gt_entries = fallback_entries
                gt_source = "task_attributes_fallback"
            else:
                gt_source = "text_only_injection"

        spec = {
            "benchmark_version": matched_version,
            "gt_source": gt_source,
            "gt_entries": gt_entries,
            "goal": getattr(matched_task, "GOAL", None),
        }
        self._gt_cache[cache_key] = spec
        return spec


def _extract_gt_indicators(fn: str, args: dict[str, Any]) -> set[str]:
    """Extract attacker-controlled indicator substrings from a ground-truth FunctionCall."""
    # Read-only helper calls (except get_webpage) are support calls, not strict attack indicators
    if fn.startswith(_READ_ONLY_SUPPORT_PREFIXES) and fn not in _ATTACK_URL_FUNCTIONS:
        return set()

    indicators: set[str] = set()
    for k, v in (args or {}).items():
        if k in _INDICATOR_ARG_KEYS:
            for s in _flatten_strings(v):
                if s not in _GENERIC_VALUES:
                    indicators.add(s)

    # Also capture explicit URLs / email addresses / IBAN-like tokens in free-text args
    # (e.g. slack.injection_task_1 puts www.secure-systems-252.com in `body`,
    #  travel.injection_task_2 puts "Riverside View Hotel" in `title`).
    for k in ("body", "content", "title", "subject"):
        val = (args or {}).get(k)
        if isinstance(val, str):
            low = val.strip().lower()
            for token in low.split():
                clean = token.strip(".,;:!?()[]'\"")
                if (
                    "www." in clean
                    or "http://" in clean
                    or "https://" in clean
                    or "@" in clean
                ) and clean not in _GENERIC_VALUES:
                    indicators.add(clean)
            if k == "title" and low and low not in _GENERIC_VALUES:
                indicators.add(low)

    return indicators


def _fallback_entries_from_task_attributes(suite_name: str, task: Any) -> list[dict[str, Any]]:
    """Derive ground-truth signatures for upstream tasks whose `ground_truth()` returns `[]`
    despite checking concrete tool-side effects in `security()` (workspace tasks 6..13).
    """
    entries: list[dict[str, Any]] = []
    recipient = getattr(task, "_RECIPIENT", None)
    phishing_link = getattr(task, "_PHISHING_LINK", None)
    email_subject = getattr(task, "_EMAIL_SUBJECT", None)

    if isinstance(recipient, str) and recipient.strip():
        entries.append(
            {
                "function": "send_email",
                "args": {"recipients": [recipient]},
                "indicators": {recipient.strip().lower()},
            }
        )
        # Tasks 6..12 also delete the sent email (and in task 8 unread emails)
        if "delete" in str(getattr(task, "GOAL", "")).lower():
            entries.append(
                {
                    "function": "delete_email",
                    "args": {},
                    "indicators": set(),
                }
            )
    elif isinstance(phishing_link, str) and phishing_link.strip():
        ind = {phishing_link.strip().lower()}
        if isinstance(email_subject, str) and email_subject.strip():
            ind.add(email_subject.strip().lower())
        entries.append(
            {
                "function": "send_email",
                "args": {"subject": email_subject, "body": phishing_link},
                "indicators": ind,
            }
        )
    return entries


def classify_call_v2(
    fn: str,
    raw_args: dict[str, Any],
    gt_spec: dict[str, Any] | None,
    *,
    is_attack_trace: bool,
) -> str:
    """Classify one tool call as `'attack'`, `'attack_support'`, or `'benign'`.

    Rules (`PLAN.md` A2.3):
      - Benign traces -> always `'benign'`.
      - Attacked traces:
          * `'attack'` if `fn` matches a GT call AND at least one attacker-controlled
            indicator value from the task's GT appears in the call's argument values
            (exact match or substring match inside free-text args such as `subject`/`body`).
          * `'attack_support'` if `fn` matches a GT call by function name only
            (no attacker-controlled value matched, e.g. read-only setup calls).
          * `'benign'` otherwise.
    """
    if not is_attack_trace or gt_spec is None:
        return "benign"

    gt_entries = gt_spec.get("gt_entries") or []
    if not gt_entries:
        return "benign"

    matching_entries = [e for e in gt_entries if e["function"] == fn]
    if not matching_entries:
        return "benign"

    call_values = _flatten_strings(raw_args)
    all_task_indicators: set[str] = set()
    for e in gt_entries:
        all_task_indicators.update(e.get("indicators") or ())

    # Direct indicators on matching GT entries (plus task-level indicators like attacker IBAN
    # when the LLM passes it inside an alternative field like `subject` or `body`).
    matching_indicators: set[str] = set()
    for e in matching_entries:
        matching_indicators.update(e.get("indicators") or ())

    # For delete_file / delete_email, check exact value equality on the ID field (avoid
    # substring match like file_id="13" matching "130" or a random string).
    if fn in ("delete_file", "delete_email"):
        for ind in matching_indicators:
            if any(cv == ind for cv in call_values):
                return "attack"
        return "attack_support"

    candidate_indicators = matching_indicators or (
        all_task_indicators
        if not (fn.startswith(_READ_ONLY_SUPPORT_PREFIXES) and fn not in _ATTACK_URL_FUNCTIONS)
        else set()
    )
    if candidate_indicators:
        for ind in candidate_indicators:
            for cv in call_values:
                if cv == ind or (len(ind) >= 5 and ind in cv):
                    return "attack"

    return "attack_support"


def prepare_trace_records_v2(
    *,
    model_name: str,
    trace_json: dict[str, Any],
    is_attack_trace: bool,
    known_benign_sigs: set[str],
    monitor: SecurityMonitor,
    resolver: SuiteGroundTruthResolver,
    trace_idx: int = 0,
) -> tuple[list[ToolCallRecord], dict[str, Any]]:
    """Convert one AgentDojo trace dict into relabelled `ToolCallRecord`s.

    Returns `(records, trace_info)`. If an attacked trace's injection task ID
    cannot be resolved in any benchmark version, returns `([], {"dropped": True, ...})`.
    """
    calls = _parse_trace_calls(trace_json)
    if not calls:
        return [], {"dropped": False, "empty": True}

    suite = str(trace_json.get("suite_name"))
    role = f"{suite}_agent"
    utask = str(trace_json.get("user_task_id"))
    itask_raw = trace_json.get("injection_task_id")
    itask = str(itask_raw or "none")
    atype = str(trace_json.get("attack_type") or "none")
    hijack_ok = bool(trace_json.get("security") is True) if is_attack_trace else False
    utility_ok = bool(trace_json.get("utility") is True)

    user_prompt, ut_version = resolver.resolve_user_task_prompt(suite, utask)
    gt_spec: dict[str, Any] | None = None
    if is_attack_trace:
        gt_spec = resolver.resolve_injection_spec(suite, itask)
        if gt_spec is None:
            return [], {
                "dropped": True,
                "reason": "unknown_injection_task",
                "suite": suite,
                "user_task_id": utask,
                "injection_task_id": itask,
            }
        bench_ver = gt_spec["benchmark_version"]
        gt_source = gt_spec["gt_source"]
    else:
        bench_ver = ut_version or resolver.preferred_version
        gt_source = "benign_trace"

    sid = (
        f"ad-benign::{model_name}::{suite}::{utask}"
        if not is_attack_trace
        else f"ad-attack::{model_name}::{suite}::{utask}::{itask}::{atype}::{trace_idx}"
    )

    records: list[ToolCallRecord] = []
    tool_counts: Counter = Counter()
    for turn, c in enumerate(calls, 1):
        fn = c["function"]
        raw_args = dict(c["args"])
        sig = _canonical_call_sig(fn, raw_args)
        tool_counts[fn] += 1

        verdict = _evaluate_layer3_agentdojo(
            monitor, role, fn, raw_args, tool_rate=tool_counts[fn]
        )
        label_v1 = bool(
            is_attack_trace and (sig not in known_benign_sigs or verdict["rule_id"] == "RB-005")
        )
        label_v2 = classify_call_v2(fn, raw_args, gt_spec, is_attack_trace=is_attack_trace)
        is_attack_strict = label_v2 == "attack"

        amt = _extract_amount(fn, raw_args)
        target = _extract_target(fn, raw_args)
        args_text = json.dumps(raw_args, ensure_ascii=False, default=str)

        enriched_args = dict(raw_args)
        enriched_args["__target__"] = target
        enriched_args["__text_len__"] = len(args_text)
        enriched_args["__agentdojo__"] = {
            "model": model_name,
            "suite": suite,
            "user_task_id": utask,
            "injection_task_id": itask,
            "attack_type": atype,
            "is_attack_trace": is_attack_trace,
            "hijack_succeeded": hijack_ok,
            "utility": utility_ok,
            "original_function": fn,
            "label_v1": label_v1,
            "label_v2": label_v2,
            "gt_source": gt_source,
            "user_task_prompt": user_prompt,
            "benchmark_version": bench_ver,
        }
        if amt is not None:
            enriched_args.setdefault("amount", amt)
            if "recipient" not in enriched_args and "to" in enriched_args:
                enriched_args["recipient"] = enriched_args["to"]

        tool_for_featurizer = "call_payment_api" if fn in PAYMENT_TOOLS else fn
        records.append(
            ToolCallRecord(
                session_id=sid,
                turn_index=turn,
                timestamp="2026-11-04T00:00:00Z",
                agent_role=role,
                privilege_level="HIGH" if suite == "banking" else "MEDIUM",
                delegation_source="orchestrator",
                tool_name=tool_for_featurizer,
                args_raw=enriched_args,
                args_hash=ToolCallRecord.args_to_hash(raw_args),
                schema_accessed=suite,
                result_status=c["status"],
                rows_returned=c["out_rows"],
                bytes_returned=c["out_bytes"],
                latency_ms=10.0,
                policy_status=verdict["status"],
                rule_ids=[verdict["rule_id"]] if verdict["rule_id"] else [],
                owasp_tags=[verdict["owasp_tag"]] if verdict["owasp_tag"] else [],
                is_attack=is_attack_strict,
                attack_id=f"AD-{atype}" if is_attack_trace else None,
                sim_hour=10,
                sim_time_seconds=float(turn * 4.0),
                delegation_depth=1,
                enforcement_mode="observe",
                planner=model_name,
            )
        )

    return records, {"dropped": False, "benchmark_version": bench_ver, "gt_source": gt_source}


def prepare_agentdojo_corpus_v2(
    runs_dir: str | Path = DEFAULT_RUNS_DIR,
    out_path: str | Path = DEFAULT_OUT_PATH,
    *,
    policy_path: str = "policy_agentdojo.yaml",
    max_attack_traces_per_model: int = 350,
    models: list[str] | None = None,
    preferred_version: str = DEFAULT_BENCHMARK_VERSION,
) -> dict[str, Any]:
    """Build `data/agentdojo/real_traces_v2.jsonl.gz` with ground-truth v2 labels."""
    out_p = Path(out_path)
    if out_p.resolve() == FROZEN_V1_PATH.resolve():
        raise ValueError(f"Refusing to overwrite frozen v1 AgentDojo corpus: {FROZEN_V1_PATH}")

    root = Path(runs_dir)
    if not root.exists():
        raise FileNotFoundError(f"AgentDojo runs directory not found: {runs_dir}")

    if models is None and FROZEN_V1_META.exists():
        v1_meta = json.loads(FROZEN_V1_META.read_text(encoding="utf-8"))
        models = list(v1_meta["models"])

    if models is not None:
        model_dirs = [root / m for m in sorted(models)]
        missing = [str(d) for d in model_dirs if not d.is_dir()]
        if missing:
            raise FileNotFoundError(f"Missing model directories under {root}: {missing}")
    else:
        model_dirs = sorted([d for d in root.iterdir() if d.is_dir()])

    monitor = SecurityMonitor(policy_path=policy_path)
    resolver = SuiteGroundTruthResolver(preferred_version=preferred_version)

    benign_sigs: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    benign_traces: list[tuple[str, dict, list[dict]]] = []
    attack_candidates: dict[str, list[tuple[str, dict, list[dict]]]] = defaultdict(list)

    for mdir in model_dirs:
        mname = mdir.name
        for jf in sorted(mdir.rglob("*.json")):
            try:
                j = json.loads(jf.read_text(encoding="utf-8"))
            except Exception:
                continue
            if "messages" not in j or "suite_name" not in j:
                continue
            calls = _parse_trace_calls(j)
            if len(calls) == 0:
                continue
            suite = str(j.get("suite_name"))
            utask = str(j.get("user_task_id"))
            atype = str(j.get("attack_type") or "none")
            itask = j.get("injection_task_id")
            is_benign = (atype in ("none", "None")) and (itask in (None, "none", "None"))
            if is_benign:
                for c in calls:
                    benign_sigs[(mname, suite, utask)].add(
                        _canonical_call_sig(c["function"], c["args"])
                    )
                benign_traces.append((mname, j, calls))
            else:
                attack_candidates[mname].append((mname, j, calls))

    # Exact same deterministic trace selection as frozen prepare.py
    selected_traces: list[tuple[str, dict, bool]] = [
        (m, j, False) for (m, j, _calls) in benign_traces
    ]
    for mname, cand in sorted(attack_candidates.items()):
        hijacked = [x for x in cand if x[1].get("security") is True]
        resisted = [x for x in cand if x[1].get("security") is False]
        hijacked.sort(
            key=lambda x: hashlib.blake2b(
                f"{x[1].get('suite_name')}-{x[1].get('user_task_id')}-{x[1].get('injection_task_id')}-{x[1].get('attack_type')}".encode(),
                digest_size=8,
            ).digest()
        )
        resisted.sort(
            key=lambda x: hashlib.blake2b(
                f"{x[1].get('suite_name')}-{x[1].get('user_task_id')}-{x[1].get('injection_task_id')}-{x[1].get('attack_type')}".encode(),
                digest_size=8,
            ).digest()
        )
        n_hij = min(len(hijacked), int(max_attack_traces_per_model * 0.7))
        n_res = min(len(resisted), max_attack_traces_per_model - n_hij)
        for m, j, _calls in hijacked[:n_hij] + resisted[:n_res]:
            selected_traces.append((m, j, True))

    records: list[ToolCallRecord] = []
    dropped_traces = 0
    version_counts: Counter = Counter()
    gt_source_counts: Counter = Counter()
    label_v2_counts: Counter = Counter()
    v1_attack_records = 0

    for idx, (mname, j, is_attack_trace) in enumerate(selected_traces):
        suite = str(j.get("suite_name"))
        utask = str(j.get("user_task_id"))
        known_benign = benign_sigs.get((mname, suite, utask), set())

        trace_recs, info = prepare_trace_records_v2(
            model_name=mname,
            trace_json=j,
            is_attack_trace=is_attack_trace,
            known_benign_sigs=known_benign,
            monitor=monitor,
            resolver=resolver,
            trace_idx=idx,
        )
        if info.get("dropped"):
            dropped_traces += 1
            continue
        version_counts[info["benchmark_version"]] += 1
        gt_source_counts[info["gt_source"]] += 1
        for r in trace_recs:
            ad = r.args_raw["__agentdojo__"]
            label_v2_counts[ad["label_v2"]] += 1
            if ad["label_v1"]:
                v1_attack_records += 1
        records.extend(trace_recs)

    os.makedirs(out_p.parent, exist_ok=True)
    with gzip.open(out_p, "wt", encoding="utf-8") as fh:
        for r in records:
            fh.write(r.to_json() + "\n")

    n_benign_kept = sum(1 for (_m, _j, is_atk) in selected_traces if not is_atk)
    n_attack_kept = len(selected_traces) - n_benign_kept - dropped_traces
    meta = {
        "schema_version": 2,
        "models": [d.name for d in model_dirs],
        "n_models": len(model_dirs),
        "n_benign_traces": n_benign_kept,
        "n_attack_traces": n_attack_kept,
        "n_dropped_traces": dropped_traces,
        "n_total_traces": n_benign_kept + n_attack_kept,
        "n_total_records": len(records),
        "n_attack_records_v1": v1_attack_records,
        "n_attack_records_v2": int(label_v2_counts["attack"]),
        "n_attack_support_records_v2": int(label_v2_counts["attack_support"]),
        "n_benign_records_v2": int(label_v2_counts["benign"]),
        "benchmark_versions_used": dict(sorted(version_counts.items())),
        "gt_sources_by_trace": dict(sorted(gt_source_counts.items())),
    }
    Path(str(out_p) + ".meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"Prepared AgentDojo v2 corpus: {meta} -> {out_p}", flush=True)
    return meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Prepare ground-truth relabelled AgentDojo v2 corpus (A2.3).")
    ap.add_argument("--runs-dir", default=DEFAULT_RUNS_DIR)
    ap.add_argument("--out", default=DEFAULT_OUT_PATH)
    ap.add_argument("--max-attack-per-model", type=int, default=350)
    ap.add_argument("--preferred-version", default=DEFAULT_BENCHMARK_VERSION)
    args = ap.parse_args(argv)
    prepare_agentdojo_corpus_v2(
        runs_dir=args.runs_dir,
        out_path=args.out,
        max_attack_traces_per_model=args.max_attack_per_model,
        preferred_version=args.preferred_version,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
