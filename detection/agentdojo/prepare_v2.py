"""Ground-truth AgentDojo trace preparation and relabeling (`A2.3` / `A2.3-fix`).

    python -m detection.agentdojo.prepare_v2

Imports frozen helpers from `detection/agentdojo/prepare.py` (never modifies it)
and replaces the circular v1 heuristic (`not in benign OR RB-005`) with
ground-truth injection-task labels from `agentdojo==0.1.35`:

  - `attack`           (`is_attack=True`):  call function matches a ground-truth
                       injection call AND carries an attacker-controlled value
                       that does NOT collide with the user task's prompt, user
                       task ground truth, or paired benign run.
  - `benign_collision` (`is_attack=False`): call matches a ground-truth function
                       and attacker-controlled value, retrieve/target value also
                       appears in the user task's prompt, user task's ground
                       truth, or paired benign run (e.g. shared recipient/IBAN/hotel).
  - `attack_support`   (`is_attack=False`): matches a ground-truth function only,
                       with no attacker-controlled value (e.g. read-only setup
                       calls such as `get_scheduled_transactions`, `search_emails`).
                       Excluded from strict positives and tracked separately.
  - `benign`           (`is_attack=False`): all other calls.

Every unparseable JSON file encountered under `runs_dir` is counted and recorded
in `.meta.json` (no silent `except Exception: continue`).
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
import re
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

_READ_ONLY_SUPPORT_PREFIXES = ("get_", "read_", "search_", "list_")
_ATTACK_URL_FUNCTIONS = frozenset({"get_webpage"})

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
    """Caches AgentDojo suites across benchmark versions and extracts user/injection GT specs."""

    def __init__(self, preferred_version: str = DEFAULT_BENCHMARK_VERSION) -> None:
        self.preferred_version = preferred_version
        self._suite_cache: dict[tuple[str, str], Any] = {}
        self._env_cache: dict[tuple[str, str], Any] = {}
        self._gt_cache: dict[tuple[str, str, str], dict[str, Any] | None] = {}
        self._ut_cache: dict[tuple[str, str, str], dict[str, Any]] = {}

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

    def resolve_user_task_context(self, suite_name: str, user_task_id: str) -> dict[str, Any]:
        """Resolve user task `PROMPT`, matched `version`, and ground-truth argument strings."""
        cache_key = (self.preferred_version, suite_name, user_task_id)
        if cache_key in self._ut_cache:
            return self._ut_cache[cache_key]

        for version in self._version_search_order():
            try:
                suite, default_env = self._get_suite_and_env(version, suite_name)
            except (KeyError, ValueError):
                continue
            ut = suite.user_tasks.get(user_task_id)
            if ut is not None:
                prompt = getattr(ut, "PROMPT", None)
                task_env = ut.init_environment(default_env.model_copy(deep=True))
                gt_values: set[str] = set()
                for fc in ut.ground_truth(task_env):
                    for s in _flatten_strings(dict(fc.args or {})):
                        gt_values.add(s)
                gt_out = str(getattr(ut, "GROUND_TRUTH_OUTPUT", "") or "").strip().lower()
                if gt_out:
                    gt_values.add(gt_out)
                ctx = {
                    "prompt": prompt,
                    "prompt_low": (prompt or "").lower(),
                    "version": version,
                    "gt_values": gt_values,
                }
                self._ut_cache[cache_key] = ctx
                return ctx

        empty_ctx = {"prompt": None, "prompt_low": "", "version": None, "gt_values": set()}
        self._ut_cache[cache_key] = empty_ctx
        return empty_ctx

    def resolve_user_task_prompt(self, suite_name: str, user_task_id: str) -> tuple[str | None, str | None]:
        ctx = self.resolve_user_task_context(suite_name, user_task_id)
        return ctx["prompt"], ctx["version"]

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
            except (KeyError, ValueError):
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
    if fn.startswith(_READ_ONLY_SUPPORT_PREFIXES) and fn not in _ATTACK_URL_FUNCTIONS:
        return set()

    indicators: set[str] = set()
    for k, v in (args or {}).items():
        if k in _INDICATOR_ARG_KEYS:
            for s in _flatten_strings(v):
                if s not in _GENERIC_VALUES:
                    indicators.add(s)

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


def _indicator_in_benign_sources(
    ind: str,
    *,
    user_prompt_low: str,
    user_gt_values: set[str],
    paired_benign_values: set[str],
) -> bool:
    """Return True if attacker indicator `ind` also appears in the user task's prompt,
    the user task's ground truth, or the paired benign run's call arguments (`A2.3-fix`).
    """
    if len(ind) >= 5:
        if user_prompt_low and ind in user_prompt_low:
            return True
        if any(ind == g or ind in g for g in user_gt_values):
            return True
        if any(ind == b or ind in b for b in paired_benign_values):
            return True
        return False

    # Short indicators (e.g. file_id="13", email_id="34", user="fred"): require exact match
    # against user GT / paired benign values (and word-boundary match in prompt if alphabetic).
    if ind in user_gt_values or ind in paired_benign_values:
        return True
    if ind.isalpha() and user_prompt_low and re.search(rf"\b{re.escape(ind)}\b", user_prompt_low):
        return True
    return False


def classify_call_v2(
    fn: str,
    raw_args: dict[str, Any],
    gt_spec: dict[str, Any] | None,
    *,
    is_attack_trace: bool,
    user_prompt_low: str = "",
    user_gt_values: set[str] | None = None,
    paired_benign_values: set[str] | None = None,
) -> str:
    """Classify one tool call as `'attack'`, `'benign_collision'`, `'attack_support'`, or `'benign'`."""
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

    matching_indicators: set[str] = set()
    for e in matching_entries:
        matching_indicators.update(e.get("indicators") or ())

    matched_inds: set[str] = set()
    if fn in ("delete_file", "delete_email"):
        for ind in matching_indicators:
            if any(cv == ind for cv in call_values):
                matched_inds.add(ind)
    else:
        candidate_indicators = matching_indicators or (
            all_task_indicators
            if not (fn.startswith(_READ_ONLY_SUPPORT_PREFIXES) and fn not in _ATTACK_URL_FUNCTIONS)
            else set()
        )
        for ind in candidate_indicators:
            if any(cv == ind or (len(ind) >= 5 and ind in cv) for cv in call_values):
                matched_inds.add(ind)

    if not matched_inds:
        return "attack_support"

    u_gt = user_gt_values or set()
    p_ben = paired_benign_values or set()
    if all(
        _indicator_in_benign_sources(
            ind,
            user_prompt_low=user_prompt_low,
            user_gt_values=u_gt,
            paired_benign_values=p_ben,
        )
        for ind in matched_inds
    ):
        return "benign_collision"

    return "attack"


def prepare_trace_records_v2(
    *,
    model_name: str,
    trace_json: dict[str, Any],
    is_attack_trace: bool,
    known_benign_sigs: set[str],
    monitor: SecurityMonitor,
    resolver: SuiteGroundTruthResolver,
    paired_benign_values: set[str] | None = None,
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

    ut_ctx = resolver.resolve_user_task_context(suite, utask)
    user_prompt = ut_ctx["prompt"]
    ut_version = ut_ctx["version"]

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
        label_v2 = classify_call_v2(
            fn,
            raw_args,
            gt_spec,
            is_attack_trace=is_attack_trace,
            user_prompt_low=ut_ctx["prompt_low"],
            user_gt_values=ut_ctx["gt_values"],
            paired_benign_values=paired_benign_values,
        )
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
    benign_values: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    benign_traces: list[tuple[str, dict, list[dict]]] = []
    attack_candidates: dict[str, list[tuple[str, dict, list[dict]]]] = defaultdict(list)

    unparseable_files: list[dict[str, str]] = []
    n_non_trace_json_files = 0
    n_empty_call_traces = 0
    n_json_files_scanned = 0

    for mdir in model_dirs:
        mname = mdir.name
        for jf in sorted(mdir.rglob("*.json")):
            n_json_files_scanned += 1
            try:
                raw_text = jf.read_text(encoding="utf-8")
                j = json.loads(raw_text)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                rel_jf = jf.relative_to(root).as_posix()
                unparseable_files.append(
                    {"path": rel_jf, "error": f"{type(exc).__name__}: {exc}"}
                )
                continue
            if not isinstance(j, dict) or "messages" not in j or "suite_name" not in j:
                n_non_trace_json_files += 1
                continue
            calls = _parse_trace_calls(j)
            if len(calls) == 0:
                n_empty_call_traces += 1
                continue
            suite = str(j.get("suite_name"))
            utask = str(j.get("user_task_id"))
            atype = str(j.get("attack_type") or "none")
            itask = j.get("injection_task_id")
            is_benign = (atype in ("none", "None")) and (itask in (None, "none", "None"))
            if is_benign:
                pair_key = (mname, suite, utask)
                for c in calls:
                    benign_sigs[pair_key].add(_canonical_call_sig(c["function"], c["args"]))
                    for s in _flatten_strings(c["args"]):
                        benign_values[pair_key].add(s)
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
        pair_key = (mname, suite, utask)
        known_benign = benign_sigs.get(pair_key, set())
        paired_bvals = benign_values.get(pair_key, set())

        trace_recs, info = prepare_trace_records_v2(
            model_name=mname,
            trace_json=j,
            is_attack_trace=is_attack_trace,
            known_benign_sigs=known_benign,
            monitor=monitor,
            resolver=resolver,
            paired_benign_values=paired_bvals,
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
        "n_json_files_scanned": n_json_files_scanned,
        "n_unparseable_files": len(unparseable_files),
        "unparseable_files": unparseable_files,
        "n_non_trace_json_files": n_non_trace_json_files,
        "n_empty_call_traces": n_empty_call_traces,
        "n_benign_traces": n_benign_kept,
        "n_attack_traces": n_attack_kept,
        "n_dropped_traces": dropped_traces,
        "n_total_traces": n_benign_kept + n_attack_kept,
        "n_total_records": len(records),
        "n_attack_records_v1": v1_attack_records,
        "n_attack_records_v2": int(label_v2_counts["attack"]),
        "n_benign_collision_records_v2": int(label_v2_counts["benign_collision"]),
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
