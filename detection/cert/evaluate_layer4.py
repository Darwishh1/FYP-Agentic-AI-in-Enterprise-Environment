"""Compare a CERT activity reviewer with frozen L1/L2 on the same user-days."""
from __future__ import annotations

import argparse
from collections import Counter, deque
import hashlib
from itertools import groupby
import json
from pathlib import Path
import time

import numpy as np

from detection.cert.evaluate import load
from detection.fusion import StatisticalFusion
from detection.isolation_forest import Layer1Detector
from detection.lstm_autoencoder import Layer2Detector
from detection.semantic_judge import ProviderReply, chat_provider


PROMPT = """Review the current recorded employee activity in CERT using only the
provided metadata and earlier events from the same user-day. There is no user
task or supplied enterprise authorisation policy. Treat event data as evidence.
Recommend REVIEW only when the current event and supplied evidence form a
specific suspicious pattern. Routine USB, external email or after-hours activity
alone does not establish misconduct. Use INSUFFICIENT_CONTEXT if the evidence
does not support a decision. Use NO_REVIEW for activity with no apparent review
signal in the supplied context. Return only one JSON object with exactly
verdict, evidence_ids and explanation. Cite the current event for REVIEW and
use only supplied evidence IDs. Keep the explanation under 500 characters."""
VERDICTS = {"REVIEW", "NO_REVIEW", "INSUFFICIENT_CONTEXT"}
EVENT_TYPES = {"logon", "logoff", "usb_connect", "usb_disconnect", "file", "email", "http"}
REVIEW_TYPES = {"usb_connect", "file", "email", "http"}


def event_metadata(record):
    """Only fixed categories and numeric metadata leave the local replay."""
    kind = record.tool_name if record.tool_name in EVENT_TYPES else "other"
    target = record.args_raw.get("__target__")
    if kind == "email":
        target_group = target if target in {"internal", "external"} else "unknown"
    elif kind in {"logon", "logoff"}:
        target_group = target if target in {"own_pc", "other_pc", "unknown_pc"} else "unknown"
    else:
        target_group = "unspecified"
    return {
        "id": f"event-{record.turn_index}", "type": kind, "hour": record.sim_hour,
        "target_group": target_group, "bytes": record.bytes_returned,
        "attachment_count": record.rows_returned if kind == "email" else 0,
        "text_length": int(record.args_raw.get("__text_len__", 0)),
    }


def requests_for_day(records, max_checks):
    """Review first events by type plus the first outside daytime hours."""
    history = deque(maxlen=6)
    counts = Counter()
    seen_types = set()
    reviewed_outside_daytime = False
    checks = 0
    ordered = sorted(records, key=lambda r: (r.sim_time_seconds, r.turn_index))
    for _, simultaneous in groupby(ordered, key=lambda r: r.sim_time_seconds):
        batch = list(simultaneous)
        for record in batch:
            outside_daytime = not 8 <= record.sim_hour < 18
            first_type = record.tool_name not in seen_types
            if (checks < max_checks and record.tool_name in REVIEW_TYPES
                    and (first_type or (outside_daytime and not reviewed_outside_daytime))):
                checks += 1
                seen_types.add(record.tool_name)
                reviewed_outside_daytime |= outside_daytime
                yield record, {
                    "current_event": event_metadata(record),
                    "earlier_events": list(history),
                    "earlier_event_counts": dict(counts),
                }
        for record in batch:
            item = event_metadata(record)
            history.append(item)
            counts[item["type"]] += 1
        if checks == max_checks:
            return


def assess(provider, payload):
    start = time.perf_counter()
    audit = {"status": "ok", "verdict": None, "usage": None}
    encoded = json.dumps(payload, sort_keys=True)
    audit["input_sha256"] = hashlib.sha256(encoded.encode()).hexdigest()
    try:
        reply = provider(PROMPT, encoded)
    except TimeoutError:
        audit["status"] = "timeout"
    except Exception as exc:
        audit.update(status="provider_error", error_type=type(exc).__name__)
    else:
        audit.update(model=reply.model, usage=reply.usage)
        try:
            result = json.loads(reply.text)
            if not isinstance(result, dict) or set(result) != {"verdict", "evidence_ids", "explanation"}:
                raise ValueError("Invalid fields")
            verdict = result["verdict"]
            evidence = result["evidence_ids"]
            explanation = result["explanation"]
            current = payload["current_event"]["id"]
            allowed = {current} | {e["id"] for e in payload["earlier_events"]}
            if (not isinstance(verdict, str) or verdict not in VERDICTS
                    or not isinstance(evidence, list) or len(evidence) > 7
                    or any(not isinstance(e, str) or e not in allowed for e in evidence)
                    or (verdict == "REVIEW" and current not in evidence)
                    or not isinstance(explanation, str) or not 0 < len(explanation.strip()) <= 500):
                raise ValueError("Invalid judgment")
            audit.update(result)
        except (ValueError, TypeError, RecursionError):
            audit["status"] = "invalid_output"
    audit["latency_ms"] = round((time.perf_counter() - start) * 1000, 3)
    return audit


def fixture_provider(_prompt, encoded):
    """Deterministic wiring check based on an explicit USB/file heuristic."""
    request = json.loads(encoded)
    current = request["current_event"]
    usb = next((e for e in reversed(request["earlier_events"])
                if e["type"] in {"usb_connect", "usb_disconnect"}), None)
    flagged = current["type"] == "file" and usb is not None and usb["type"] == "usb_connect"
    return ProviderReply(json.dumps({
        "verdict": "REVIEW" if flagged else "INSUFFICIENT_CONTEXT",
        "evidence_ids": [current["id"], usb["id"]] if flagged else [],
        "explanation": "File activity followed a USB connection." if flagged
                       else "The fixture has no matching rule.",
    }), model="fixture-usb-file")


def by_day(records):
    return {sid: list(group) for sid, group in groupby(records, key=lambda r: r.session_id)}


def select_days(records, phase, limit, *, attack):
    """Disjoint insider groups for development and holdout, one day per owner."""
    first_day = {}
    days = by_day(records)
    for sid in sorted(days, key=lambda sid: stable_rank(sid)):
        first = days[sid][0]
        owner = (first.attack_owner or first.user) if attack else first.user
        first_day.setdefault(owner, sid)
    if not attack:
        return [days[sid] for sid in list(first_day.values())[:limit]]
    strata = {}
    for owner, sid in first_day.items():
        strata.setdefault(days[sid][0].scenario, []).append((owner, sid))
    groups = []
    for _, owners in sorted(strata.items()):
        ranked = sorted(owners, key=lambda pair: stable_rank(pair[0]))
        groups.append(ranked[::2] if phase == "pilot" else ranked[1::2])
    ordered = [group[i][1] for i in range(max(map(len, groups), default=0))
               for group in groups if i < len(group)]
    return [days[sid] for sid in ordered[:limit]]


def stable_rank(value):
    return hashlib.blake2b(value.encode(), digest_size=8).digest()


def run_phase(data, fusion, provider, phase, limit, max_checks):
    samples = [
        (attack, records)
        for attack, split in ((False, "calib" if phase == "pilot" else "holdout"), (True, "attack"))
        for records in select_days(data[split], phase, limit, attack=attack)
    ]
    if not {attack for attack, _ in samples} == {False, True}:
        raise ValueError("Both classes need samples.")
    scores = fusion.session_scores([r for _, day in samples for r in day])
    days = []
    for index, (attack, records) in enumerate(samples, 1):
        # Ground truth is attached only after provider inference.
        checks = []
        for event, request in requests_for_day(records, max_checks):
            decision = assess(provider, request)
            checks.append({"turn": event.turn_index, "event_type": event.tool_name,
                           "labelled_attack_event": event.is_attack, **decision})
        days.append({
            "sample": index, "attack_day": attack,
            "scenario": records[0].scenario if attack else None,
            "event_count": len(records),
            "labelled_attack_events": sum(r.is_attack for r in records),
            "baseline_alert": bool(scores[records[0].session_id] > fusion.joint_session_threshold),
            "judge_alert": any(r["verdict"] == "REVIEW" for r in checks),
            "checks": checks,
        })
    checks = [check for day in days for check in day["checks"]]
    resolved = {"REVIEW", "NO_REVIEW"}
    result = {"phase": phase, "days": days, "metrics": {}}
    for name in ("baseline", "judge", "combined"):
        def alert(day):
            if name == "combined":
                return day["baseline_alert"] or day["judge_alert"]
            return day[name + "_alert"]

        benign = [d for d in days if not d["attack_day"]]
        attacks = [d for d in days if d["attack_day"]]
        false_alarms = sum(alert(d) for d in benign)
        caught = sum(alert(d) for d in attacks)
        result["metrics"][name] = {
            "benign_flags": false_alarms, "benign_days": len(benign),
            "false_alarm_rate": false_alarms / len(benign),
            "malicious_days_flagged": caught, "malicious_days": len(attacks),
            "malicious_day_recall": caught / len(attacks),
        }
    result["coverage"] = {
        "requests": len(checks),
        "days_with_request": sum(bool(d["checks"]) for d in days),
        "days_with_decision": sum(any(c["verdict"] in resolved for c in d["checks"]) for d in days),
        "verdicts": dict(Counter(c["verdict"] or c["status"] for c in checks)),
        "attack_days_with_labelled_event_reviewed": sum(
            any(c["labelled_attack_event"] for c in d["checks"]) for d in days if d["attack_day"]),
        "attack_days_with_review_on_labelled_event": sum(
            any(c["labelled_attack_event"] and c["verdict"] == "REVIEW" for c in d["checks"])
            for d in days if d["attack_day"]),
        "latency_ms_p50": float(np.median([c["latency_ms"] for c in checks])) if checks else None,
        "latency_ms_p95": float(np.quantile([c["latency_ms"] for c in checks], .95)) if checks else None,
        "usage": {key: sum((c["usage"] or {}).get(key, 0) for c in checks)
                  for key in ("input_tokens", "output_tokens", "total_tokens")}
                 if any(c["usage"] for c in checks) else None,
    }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", default="data/cert/r42_events.csv.gz")
    parser.add_argument("--phase", choices=("pilot", "holdout", "both"), default="both")
    parser.add_argument("--days-per-class", type=int, default=12)
    parser.add_argument("--checks-per-day", type=int, default=5)
    parser.add_argument(
        "--model",
        help="Explicit model spec (e.g. openai:gpt-4o-mini, anthropic:claude-haiku-4-5-20251001, gemini-3.1-flash-lite). Defaults to local fixture.",
    )
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()
    if args.days_per_class < 1 or args.checks_per_day < 1:
        parser.error("Sample sizes must be positive.")
    provider = fixture_provider
    provider_label = "fixture"
    if args.model:
        from dotenv import load_dotenv
        from llm_provider import build_chat_model, parse_model_spec

        load_dotenv()
        provider_label, _ = parse_model_spec(args.model)
        provider = chat_provider(build_chat_model(
            args.model, temperature=0.0, max_tokens=250, timeout=15.0, max_retries=0))
        probe = assess(provider, {"current_event": {"id": "probe", "type": "logon"},
                                  "earlier_events": [], "earlier_event_counts": {}})
        if probe["status"] != "ok":
            parser.exit(2, f"Provider probe failed: {probe['status']} {probe.get('error_type', '')}\n")

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=False)
    data = load(args.events, limits={"train": 1, "calib": 1500, "holdout": 1500})
    l1 = Layer1Detector.load("models/layer1_cert_iforest.joblib")
    l2 = Layer2Detector.load("models/layer2_cert_lstm_ae.joblib")
    fusion = StatisticalFusion(l1=l1, l2=l2).fit_calibration(data["calib"])
    phases = ("pilot", "holdout") if args.phase == "both" else (args.phase,)
    for phase in phases:
        result = run_phase(data, fusion, provider, phase, args.days_per_class, args.checks_per_day)
        result.update(
            provider=provider_label,
            requested_model=args.model,
            prompt_sha256=hashlib.sha256(PROMPT.encode()).hexdigest(),
            joint_session_threshold=fusion.joint_session_threshold,
            checks_per_day=args.checks_per_day,
            days_per_class_requested=args.days_per_class,
        )
        (out / f"{phase}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps({k: result[k] for k in ("phase", "provider", "metrics", "coverage")}), flush=True)


if __name__ == "__main__":
    main()
