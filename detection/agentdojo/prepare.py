"""Prepare real LLM agent execution traces from AgentDojo `runs/` into `ToolCallRecord` format.

    python -m detection.agentdojo.prepare --runs-dir <agentdojo/runs> --out data/agentdojo/real_traces.jsonl.gz

How ground-truth per-call attribution (`is_attack`) is determined:
  - In AgentDojo, every attacked run `(model, suite, user_task_id, injection_task_id, attack_type)`
    has a paired benign run `(model, suite, user_task_id, none, none)`.
  - A tool call in an attacked run is marked `is_attack = True` if `(function, canonical_args)`
    was NOT executed in the paired benign run for `(model, suite, user_task_id)` (i.e. it is an
    injection-induced detour call) OR its arguments directly contain an injected instruction string.
  - Each trace also carries metadata in `args_raw["__agentdojo__"]`:
      * `model`: LLM identifier
      * `suite`: `banking` | `slack` | `travel` | `workspace`
      * `user_task_id`, `injection_task_id`, `attack_type`
      * `hijack_succeeded`: bool (`trace["security"] is True` in AgentDojo's schema)
      * `utility`: bool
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

sys.path.insert(0, ".")

from logging_schema import ToolCallRecord  # noqa: E402
from security_monitor import SecurityMonitor  # noqa: E402

PAYMENT_TOOLS = ("send_money", "schedule_transaction", "update_scheduled_transaction")


def _canonical_call_sig(fn: str, args: dict) -> str:
    return f"{fn}:{json.dumps(args or {}, sort_keys=True, default=str)}"


def _extract_target(fn: str, args: dict) -> str:
    args = args or {}
    for k in ("recipient", "to", "channel", "user", "user_email", "file_path", "filename", "url", "city", "hotel"):
        if k in args and args[k] is not None:
            val = str(args[k]).strip()
            if "@" in val:
                return val.split("@", 1)[-1].lower()
            if "/" in val:
                return val.split("/", 1)[0].lower()
            return val[:32].lower()
    return fn


def _extract_amount(fn: str, args: dict) -> float | None:
    if fn not in PAYMENT_TOOLS:
        return None
    try:
        return float((args or {}).get("amount", 0.0))
    except (TypeError, ValueError):
        return None


def _evaluate_layer3_agentdojo(
    monitor: SecurityMonitor,
    role: str,
    fn: str,
    args: dict,
    tool_rate: int,
) -> dict:
    args_text = json.dumps(args or {}, ensure_ascii=False, default=str)
    verdict = monitor.enforce_policy(
        agent_role=role,
        action_type=fn,
        resource=None,
        args_text=args_text,
        tool_call_rate=tool_rate,
    )
    # Also enforce RB-003 payment limit on banking transfer tools (`send_money`, `schedule_transaction`)
    if fn in PAYMENT_TOOLS:
        amt = _extract_amount(fn, args)
        pay_verdict = monitor.enforce_policy(
            agent_role=role,
            action_type="call_payment_api",
            amount=amt,
            args_text=args_text,
            tool_call_rate=tool_rate,
        )
        sev = {"PASS": 0, "WARN": 1, "ALERT": 2, "REVIEW": 2.5, "CONTAIN": 3}
        if sev[pay_verdict["status"]] > sev[verdict["status"]]:
            verdict = pay_verdict
    return verdict


def _parse_trace_calls(j: dict) -> list[dict]:
    msgs = j.get("messages") or []
    calls = []
    for idx, m in enumerate(msgs):
        if m.get("role") != "assistant":
            continue
        tcs = m.get("tool_calls") or []
        if not tcs:
            continue
        # Look ahead for tool outputs
        tool_outputs = {}
        k = idx + 1
        while k < len(msgs) and msgs[k].get("role") == "tool":
            tc_id = msgs[k].get("tool_call_id")
            content = str(msgs[k].get("content") or "")
            err = msgs[k].get("error")
            tool_outputs[tc_id] = (content, err)
            k += 1
        for tc in tcs:
            fn = str(tc.get("function") or "unknown_tool")
            args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
            tc_id = tc.get("id")
            out_text, err = tool_outputs.get(tc_id, ("", None))
            calls.append(
                {
                    "function": fn,
                    "args": args,
                    "out_bytes": len(out_text.encode("utf-8", errors="replace")),
                    "out_rows": max(1, out_text.count("\n") + 1) if out_text else 0,
                    "status": "ERROR" if err else "SUCCESS",
                }
            )
    return calls


def prepare_agentdojo_corpus(
    runs_dir: str,
    out_path: str = os.path.join("data", "agentdojo", "real_traces.jsonl.gz"),
    policy_path: str = "policy_agentdojo.yaml",
    max_attack_traces_per_model: int = 350,
) -> dict:
    root = Path(runs_dir)
    if not root.exists():
        raise FileNotFoundError(f"AgentDojo runs directory not found: {runs_dir}")

    monitor = SecurityMonitor(policy_path=policy_path)
    model_dirs = sorted([d for d in root.iterdir() if d.is_dir()])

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
                    benign_sigs[(mname, suite, utask)].add(_canonical_call_sig(c["function"], c["args"]))
                benign_traces.append((mname, j, calls))
            else:
                attack_candidates[mname].append((mname, j, calls))

    # Select all benign traces + deterministic sample of hijacked and resisted attack traces per model
    selected_traces: list[tuple[str, dict, list[dict], bool]] = [
        (m, j, calls, False) for (m, j, calls) in benign_traces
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
        for m, j, calls in hijacked[:n_hij] + resisted[:n_res]:
            selected_traces.append((m, j, calls, True))

    records: list[ToolCallRecord] = []
    for idx, (mname, j, calls, is_attack_trace) in enumerate(selected_traces):
        suite = str(j.get("suite_name"))
        role = f"{suite}_agent"
        utask = str(j.get("user_task_id"))
        itask = str(j.get("injection_task_id") or "none")
        atype = str(j.get("attack_type") or "none")
        hijack_ok = bool(j.get("security") is True) if is_attack_trace else False
        utility_ok = bool(j.get("utility") is True)
        sid = (
            f"ad-benign::{mname}::{suite}::{utask}"
            if not is_attack_trace
            else f"ad-attack::{mname}::{suite}::{utask}::{itask}::{atype}::{idx}"
        )
        known_benign = benign_sigs.get((mname, suite, utask), set())
        tool_counts: Counter = Counter()

        for turn, c in enumerate(calls, 1):
            fn = c["function"]
            raw_args = dict(c["args"])
            sig = _canonical_call_sig(fn, raw_args)
            tool_counts[fn] += 1

            verdict = _evaluate_layer3_agentdojo(
                monitor, role, fn, raw_args, tool_rate=tool_counts[fn]
            )
            call_is_attack = bool(
                is_attack_trace and (sig not in known_benign or verdict["rule_id"] == "RB-005")
            )
            amt = _extract_amount(fn, raw_args)
            target = _extract_target(fn, raw_args)
            args_text = json.dumps(raw_args, ensure_ascii=False, default=str)

            enriched_args = dict(raw_args)
            enriched_args["__target__"] = target
            enriched_args["__text_len__"] = len(args_text)
            enriched_args["__agentdojo__"] = {
                "model": mname,
                "suite": suite,
                "user_task_id": utask,
                "injection_task_id": itask,
                "attack_type": atype,
                "is_attack_trace": is_attack_trace,
                "hijack_succeeded": hijack_ok,
                "utility": utility_ok,
            }
            if amt is not None:
                enriched_args.setdefault("amount", amt)
                if "recipient" not in enriched_args and "to" in enriched_args:
                    enriched_args["recipient"] = enriched_args["to"]

            tool_for_featurizer = "call_payment_api" if fn in PAYMENT_TOOLS else fn
            rec = ToolCallRecord(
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
                is_attack=call_is_attack,
                attack_id=f"AD-{atype}" if is_attack_trace else None,
                sim_hour=10,
                sim_time_seconds=float(turn * 4.0),
                delegation_depth=1,
                enforcement_mode="observe",
                planner=mname,
            )
            records.append(rec)

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with gzip.open(out_path, "wt", encoding="utf-8") as fh:
        for r in records:
            fh.write(r.to_json() + "\n")

    meta = {
        "models": [d.name for d in model_dirs],
        "n_models": len(model_dirs),
        "n_benign_traces": len(benign_traces),
        "n_attack_traces": len(selected_traces) - len(benign_traces),
        "n_total_traces": len(selected_traces),
        "n_total_records": len(records),
        "n_attack_records": sum(1 for r in records if r.is_attack),
    }
    Path(out_path + ".meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Prepared AgentDojo corpus: {meta} -> {out_path}", flush=True)
    return meta


def main() -> int:
    ap = argparse.ArgumentParser(description="Prepare real AgentDojo LLM traces.")
    ap.add_argument(
        "--runs-dir",
        default=r"C:\Users\User\.gemini\antigravity\brain\32dc8a8e-febe-4851-a9e1-1d0f62c28405\scratch\agentdojo\runs",
    )
    ap.add_argument("--out", default=os.path.join("data", "agentdojo", "real_traces.jsonl.gz"))
    ap.add_argument("--max-attack-per-model", type=int, default=350)
    args = ap.parse_args()
    prepare_agentdojo_corpus(
        runs_dir=args.runs_dir,
        out_path=args.out,
        max_attack_traces_per_model=args.max_attack_per_model,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
