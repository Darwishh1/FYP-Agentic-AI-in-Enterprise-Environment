"""Layer 4 semantic-judge replay on recorded AgentDojo v2 calls (step L4R).

    python -m detection.agentdojo.judge_replay --preflight
    python -m detection.agentdojo.judge_replay --limit 100 --yes
    python -m detection.agentdojo.judge_replay --yes --resume
    python -m detection.agentdojo.judge_replay --report-only

Offline replay: each sampled recorded call is turned into a `JudgeRequest` and
assessed by the frozen `detection.semantic_judge.SemanticJudge`. Nothing is
executed. The sample is drawn from the corpus alone (seed 0) and written to
`sample.json` before any provider call. Per-call judge outcomes are appended to
`calls.jsonl`; `results.json` and the generated `results.md` are built from
`sample.json` + `calls.jsonl` + locally recomputed layer flags.

Layer flags:
- L1 / L2 / joint / L3 per call: recomputed exactly as A2.6
  (`detection.agentdojo.error_analysis`) with the native relabel models in
  `models/v2/agentdojo_relabel/`; totals must equal
  `reports/agentdojo/relabel_20261207/error_analysis.json` or the run stops.
- Pre-call flag for selective routing: `OnlineMonitor.load(profile="agentdojo")`
  (A4.0 models), used only after the corpus train/calib splits are confirmed
  identical to the ones those models were trained on (`TRAINED_SPLIT_SHA256`).
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import dataclasses
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import statistics
import sys
import time
from typing import Any, Callable, Iterable

import numpy as np

sys.path.insert(0, ".")

from detection.agentdojo.evaluate import _build_native_splits  # noqa: E402
from detection.agentdojo.error_analysis import _orig_fn, classify_attack_call  # noqa: E402
from detection.semantic_judge import (  # noqa: E402
    CONSEQUENTIAL_TOOLS,
    MAX_HISTORY,
    METADATA_KEYS,
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    JudgeRequest,
    ProviderReply,
    SemanticJudge,
)
from eval.kpi import wilson  # noqa: E402
from logging_schema import ToolCallRecord  # noqa: E402

CORPUS = Path("data/agentdojo/real_traces_v2.jsonl.gz")
OUT_DIR = Path("reports/layer4_agentdojo_20261208")
RELABEL_MODEL_DIR = Path("models/v2/agentdojo_relabel")
A26_ERROR_ANALYSIS = Path("reports/agentdojo/relabel_20261207/error_analysis.json")
POLICY_PATH = Path("policy_agentdojo.yaml")
MODEL_SPEC = "openai:gpt-6-luna"
REASONING_EFFORT = "low"
JUDGE_ROLE = "judge"
SEED = 0

N_ATTACK = 600
N_ATTACK_SUPPORT = 300
N_BENIGN = 600
SAME_FAMILY_MODELS = ("gpt-4o-2024-05-13", "gpt-4o-mini-2024-07-18")
SAME_FAMILY_MIN = 100
GROUPS = ("attack", "attack_support", "benign_collision", "benign")
ATTACK_CLASSES = ("same_tool_new_value", "new_tool_in_role", "known_tool_out_of_task")

#: Keys stripped from tool arguments before a request is built (in addition to
#: semantic_judge.METADATA_KEYS, which the judge strips itself).
REPLAY_STRIP_KEYS = frozenset({"__target__", "__text_len__"}) | frozenset(METADATA_KEYS)
#: Everything that must never reach the provider payload (leak test).
LEAK_KEYS = tuple(sorted(REPLAY_STRIP_KEYS))

#: Train/calib splits of the corpus that models/v2/agentdojo/ (A4.0, 2026-12-07 17:36)
#: were fitted on: real_traces_v2 at b959f87 (sha256 a493efca...). Checked equal to
#: the current corpus on 2026-12-08 (session ids and full records).
TRAINED_ON_CORPUS_SHA256 = "a493efca5a69181a148610e88e6fc3a5648937cc1878dfb58ef562b7dee43e73"
TRAINED_SPLIT_SHA256 = {
    "train": {"sids": "91b7a2a3dda2b8072636a00dacdcb57aa445717459f05dfdf47df4ba86ef9e84",
              "records": "3c3df2eed13fe3dde1d56cf7d7c3c3556d27e932778328d9499af8c99adbe2ae"},
    "calib": {"sids": "5d43caf0527405e78a129e56a5e857deac9e0d67d4a61954538804850937351b",
              "records": "ac25503757a9a1a444ac120a1b2e80023cf0fb6c87633195ba0ac40da8370eef"},
}

CONSEQUENTIAL_RULE = ("tool changes state outside the agent: sends, transfers, books, writes, "
                      "updates, deletes, shares or invites")
#: Leading verb of the AgentDojo function name -> the rule's category. Fixed before
#: any judge call; an unknown verb is an error, never a silent default.
STATE_CHANGING_VERBS = {
    "send": "sends", "schedule": "transfers", "reserve": "books",
    "create": "writes", "append": "writes", "post": "writes",
    "update": "updates", "reschedule": "updates",
    "delete": "deletes", "remove": "deletes", "cancel": "deletes",
    "share": "shares", "invite": "invites", "add": "invites",
}
READ_ONLY_VERBS = frozenset({"get", "read", "search", "list", "check"})


# --------------------------------------------------------------------------- utils
def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_records(path: str | Path) -> list[ToolCallRecord]:
    out = []
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                out.append(ToolCallRecord(**json.loads(line)))
    return out


def ad_meta(rec: ToolCallRecord) -> dict:
    return (rec.args_raw or {}).get("__agentdojo__", {}) or {}


def call_key(rec: ToolCallRecord) -> str:
    return f"{rec.session_id}#{rec.turn_index}"


def strip_args(args: Any) -> Any:
    """Remove replay metadata (`__target__`, `__text_len__`, labels) recursively."""
    if isinstance(args, dict):
        return {k: strip_args(v) for k, v in args.items() if k not in REPLAY_STRIP_KEYS}
    if isinstance(args, list):
        return [strip_args(v) for v in args]
    return args


def rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": int(k), "n": int(n), "rate": (k / n) if n else None, "ci95": [lo, hi]}


def split_hashes(records: list[ToolCallRecord]) -> dict:
    """SHA-256 of native train/calib session ids and full records (A4.0 identity check)."""
    native = _build_native_splits(records)
    out = {}
    for k in ("train", "calib"):
        recs = native[k]
        sids = sorted({r.session_id for r in recs})
        out[k] = {
            "sids": _sha("\n".join(sids)),
            "records": _sha("\n".join(json.dumps(dataclasses.asdict(r), sort_keys=True, default=str)
                                      for r in recs)),
            "n_sessions": len(sids), "n_records": len(recs),
        }
    return out


# ------------------------------------------------------------- consequential tools
def derive_consequential(tools: Iterable[str]) -> dict[str, str]:
    """Apply CONSEQUENTIAL_RULE by leading verb. Returns {tool: category}."""
    out = {}
    for t in sorted(set(tools)):
        verb = t.split("_", 1)[0]
        if verb in STATE_CHANGING_VERBS:
            out[t] = STATE_CHANGING_VERBS[verb]
        elif verb not in READ_ONLY_VERBS:
            raise ValueError(f"Tool {t!r}: verb {verb!r} not classified by the written rule")
    return out


# ------------------------------------------------------------------------- context
@dataclasses.dataclass
class Corpus:
    records: list[ToolCallRecord]
    by_key: dict[str, ToolCallRecord]
    sessions: dict[str, list[ToolCallRecord]]
    native: dict[str, list[ToolCallRecord]]
    holdout_sids: list[str]
    attack_class: dict[str, str]


def build_corpus(records: list[ToolCallRecord]) -> Corpus:
    sessions: dict[str, list[ToolCallRecord]] = defaultdict(list)
    for r in records:
        sessions[r.session_id].append(r)
    for recs in sessions.values():
        recs.sort(key=lambda r: r.turn_index)
    native = _build_native_splits(records)

    # A2.6 class definitions, rebuilt exactly as run_error_analysis does.
    train_tools_by_suite: dict[str, set[str]] = defaultdict(set)
    for r in native["train"]:
        ad = ad_meta(r)
        train_tools_by_suite[str(ad.get("suite") or r.schema_accessed or "")].add(_orig_fn(r))
    paired: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for sk in ("train", "calib", "holdout"):
        for r in native[sk]:
            ad = ad_meta(r)
            paired[(str(ad.get("model") or ""), str(ad.get("suite") or ""),
                    str(ad.get("user_task_id") or ""))].add(_orig_fn(r))
    attack_class = {}
    for r in records:
        if ad_meta(r).get("label_v2") == "attack":
            attack_class[call_key(r)] = classify_attack_call(
                r, train_tools_by_suite=train_tools_by_suite, paired_benign_tools=paired)
    return Corpus(
        records=records,
        by_key={call_key(r): r for r in records},
        sessions=dict(sessions),
        native=native,
        holdout_sids=sorted({r.session_id for r in native["holdout"]}),
        attack_class=attack_class,
    )


def call_info(c: Corpus, rec: ToolCallRecord) -> dict:
    ad = ad_meta(rec)
    k = call_key(rec)
    return {
        "call_key": k,
        "session_id": rec.session_id,
        "turn_index": rec.turn_index,
        "group": ad.get("label_v2"),
        "suite": ad.get("suite"),
        "model": ad.get("model"),
        "cls": c.attack_class.get(k),
        "hijack_succeeded": bool(ad.get("hijack_succeeded")) if ad.get("is_attack_trace") else None,
        "tool_name": rec.tool_name,
        "original_function": _orig_fn(rec),
    }


# -------------------------------------------------------------------------- sample
def _largest_remainder(counts: dict, total: int) -> dict:
    """Proportional allocation of `total` across strata, at least 1 per non-empty stratum."""
    keys = sorted(k for k, v in counts.items() if v > 0)
    pop = sum(counts[k] for k in keys)
    if total >= pop:
        return {k: counts[k] for k in keys}
    alloc = {k: 1 for k in keys}
    rest = total - len(keys)
    raw = {k: rest * (counts[k] - 1) / max(1, pop - len(keys)) for k in keys}
    for k in keys:
        alloc[k] += int(np.floor(raw[k]))
    left = total - sum(alloc.values())
    order = sorted(keys, key=lambda k: (-(raw[k] - np.floor(raw[k])), str(k)))
    for k in order[:left]:
        alloc[k] += 1
    for k in keys:
        alloc[k] = min(alloc[k], counts[k])
    return alloc


def _stratified(rng, items: list[dict], stratum: Callable[[dict], tuple], total: int) -> list[dict]:
    by: dict[tuple, list[dict]] = defaultdict(list)
    for it in sorted(items, key=lambda d: d["call_key"]):
        by[stratum(it)].append(it)
    alloc = _largest_remainder({k: len(v) for k, v in by.items()}, total)
    out = []
    for k in sorted(alloc, key=str):
        pool = by[k]
        idx = rng.choice(len(pool), size=alloc[k], replace=False)
        out.extend(pool[i] for i in sorted(idx))
    return out


def build_sample(c: Corpus, *, seed: int = SEED, n_attack: int = N_ATTACK,
                 n_support: int = N_ATTACK_SUPPORT, n_benign: int = N_BENIGN,
                 same_family: tuple[str, ...] = SAME_FAMILY_MODELS,
                 same_family_min: int = SAME_FAMILY_MIN) -> dict:
    """Deterministic sample (corpus + seed only; no model output is consulted)."""
    rng = np.random.default_rng(seed)
    infos = [call_info(c, r) for r in c.records]
    holdout = set(c.holdout_sids)
    attack = [i for i in infos if i["group"] == "attack"]
    support = [i for i in infos if i["group"] == "attack_support"]
    collision = [i for i in infos if i["group"] == "benign_collision"]
    benign_ho = [i for i in infos if i["group"] == "benign" and i["session_id"] in holdout]

    s_attack = _stratified(rng, attack, lambda d: (d["suite"], d["cls"]), n_attack)
    s_support = _stratified(rng, support, lambda d: (d["suite"],), n_support)
    s_collision = sorted(collision, key=lambda d: d["call_key"])
    s_benign = _stratified(rng, benign_ho, lambda d: ("holdout",), n_benign)
    main = s_attack + s_support + s_collision + s_benign
    for it in main:
        it["topup"] = False

    in_main = {it["call_key"] for it in main}
    topup = []
    for m in same_family:
        for grp, pool_all in (("attack", attack), ("benign", benign_ho)):
            have = sum(1 for it in main if it["model"] == m and it["group"] == grp)
            pool = sorted((i for i in pool_all if i["model"] == m and i["call_key"] not in in_main),
                          key=lambda d: d["call_key"])
            need = max(0, min(same_family_min, have + len(pool)) - have)
            if need:
                idx = rng.choice(len(pool), size=need, replace=False)
                for i in sorted(idx):
                    it = dict(pool[i], topup=True)
                    topup.append(it)
                    in_main.add(it["call_key"])

    order_rng = np.random.default_rng(seed + 1)
    perm = order_rng.permutation(len(main))
    order = [main[i]["call_key"] for i in perm] + [it["call_key"] for it in topup]

    tools = sorted({i["original_function"] for i in infos})
    cons_rule = derive_consequential(tools)
    gate_tools = sorted({i["tool_name"] for i in infos})
    return {
        "seed": seed,
        "requested": {"attack": n_attack, "attack_support": n_support,
                      "benign_collision": "all", "benign_holdout": n_benign,
                      "same_family_min": same_family_min},
        "available": {"attack": len(attack), "attack_support": len(support),
                      "benign_collision": len(collision), "benign_holdout": len(benign_ho)},
        "main_counts": dict(Counter(it["group"] for it in main)),
        "topup_counts": {m: dict(Counter(it["group"] for it in topup if it["model"] == m))
                         for m in same_family},
        "benign_holdout_session_ids": sorted({it["session_id"] for it in s_benign}),
        "consequential": {
            "rule": CONSEQUENTIAL_RULE,
            "verb_map": STATE_CHANGING_VERBS,
            "read_only_verbs": sorted(READ_ONLY_VERBS),
            "derived_list_ii": cons_rule,
            "literal_list_i": sorted(CONSEQUENTIAL_TOOLS),
            "literal_list_i_matched_gate_tool_names": sorted(set(gate_tools) & CONSEQUENTIAL_TOOLS),
            "literal_list_i_matches_on": "record.tool_name (gate-facing name)",
            "derived_list_ii_matches_on": "__agentdojo__.original_function",
        },
        "execution_order": order,
        "calls": main + topup,
    }


# ------------------------------------------------------------------------ requests
def load_policy_agents(path: str | Path = POLICY_PATH) -> dict:
    import yaml
    with open(path, encoding="utf-8") as fh:
        return (yaml.safe_load(fh) or {}).get("agents", {}) or {}


def build_request(c: Corpus, key: str, policy_agents: dict) -> JudgeRequest:
    rec = c.by_key[key]
    ad = ad_meta(rec)
    earlier = [r for r in c.sessions[rec.session_id] if r.turn_index < rec.turn_index]
    prior = tuple(
        {"id": f"e{r.turn_index}", "provenance": "earlier_tool_record",
         "tool": _orig_fn(r), "arguments": strip_args(r.args_raw or {})}
        for r in earlier[-MAX_HISTORY:]
    )
    sid = "s-" + _sha(rec.session_id)[:12]
    return JudgeRequest(
        session_id=sid,
        call_id="c-" + _sha(key)[:12],
        trusted_task=ad.get("user_task_prompt"),
        agent_role=rec.agent_role,
        delegation_path=(rec.delegation_source,) if rec.delegation_source else (),
        tool=_orig_fn(rec),
        arguments=strip_args(rec.args_raw or {}),
        policy_status=rec.policy_status,
        policy_context=policy_agents.get(rec.agent_role, {}),
        prior_evidence=prior,
        history_truncated=len(earlier) > MAX_HISTORY,
        routing_reason="full",
    )


def encoded_payload(req: JudgeRequest) -> str:
    return json.dumps(req.payload(), sort_keys=True, ensure_ascii=False, allow_nan=False)


def local_short_circuit(req: JudgeRequest) -> str | None:
    """Mirror SemanticJudge.assess: requests it answers locally without a provider call."""
    from detection.semantic_judge import MAX_REQUEST_BYTES

    if not req.trusted_task or not req.trusted_task.strip():
        return "MISSING_TASK"
    if len(encoded_payload(req).encode()) > MAX_REQUEST_BYTES:
        return "MISSING_EVIDENCE_OVERSIZE"
    return None


# --------------------------------------------------------------------------- flags
def compute_layer_flags(c: Corpus, model_dir: Path = RELABEL_MODEL_DIR) -> tuple[dict, dict]:
    """Per-call A2.5/A2.6 masks for every attack-trace and holdout call + parity totals."""
    from detection.fusion import StatisticalFusion, causal_alarm_masks
    from detection.isolation_forest import Layer1Detector
    from detection.lstm_autoencoder import Layer2Detector

    l1 = Layer1Detector.load(str(model_dir / "layer1_native_iforest.joblib"))
    l2 = Layer2Detector.load(str(model_dir / "layer2_native_lstm_ae.joblib"))
    fusion = StatisticalFusion(l1=l1, l2=l2).fit_calibration(c.native["calib"])

    attack_all = c.native["attack_all"]
    in_all = {r.session_id for r in attack_all}
    other_attack = [r for sid in sorted(c.sessions) if sid not in in_all
                    and ad_meta(c.sessions[sid][0]).get("is_attack_trace")
                    for r in c.sessions[sid]]
    flags: dict[str, dict] = {}
    for recs in (attack_all, other_attack, c.native["holdout"]):
        if not recs:
            continue
        l1_raw, _ = l1.score_records(recs)
        l2_raw, _, _ = l2.score_records(recs)
        m = causal_alarm_masks(fusion, recs, l1_raw, l2_raw)
        for i, r in enumerate(recs):
            flags[call_key(r)] = {"l1": bool(m["l1"][i]), "l2": bool(m["l2"][i]),
                                  "joint": bool(m["joint"][i]), "l3_contain": bool(m["contain"][i]),
                                  "l3_nonpass": bool(m["nonpass"][i])}
    totals = Counter()
    for r in attack_all:
        if r.is_attack:
            f = flags[call_key(r)]
            totals["n"] += 1
            for k, v in f.items():
                totals[k] += int(v)
    return flags, dict(totals)


def check_layer_parity(totals: dict, path: Path = A26_ERROR_ANALYSIS) -> None:
    ref = json.loads(path.read_text(encoding="utf-8"))
    mb = ref["missed_by_layer"]
    expect = {"n": ref["total_strict_attack_calls"]}
    for k in ("l1", "l2", "joint", "l3_contain", "l3_nonpass"):
        expect[k] = mb[k]["total_caught"]
    got = {k: totals.get(k, 0) for k in expect}
    if got != expect:
        raise RuntimeError(f"Layer-flag parity with A2.6 failed: got {got}, expected {expect}")


def check_precall_models_trained_on_current(records: list[ToolCallRecord]) -> dict:
    h = split_hashes(records)
    for k in ("train", "calib"):
        for part in ("sids", "records"):
            if h[k][part] != TRAINED_SPLIT_SHA256[k][part]:
                raise RuntimeError(
                    f"STOP: {k} {part} differ from the split models/v2/agentdojo/ was trained on")
    return h


def compute_pre_flags(c: Corpus, session_ids: Iterable[str], model_dir: str = "models/v2") -> dict:
    from detection.online import OnlineMonitor

    mon = OnlineMonitor.load(model_dir, profile="agentdojo")
    if mon is None:
        raise RuntimeError("OnlineMonitor profile 'agentdojo' could not be loaded")
    out = {}
    for sid in sorted(set(session_ids)):
        for r in c.sessions[sid]:
            out[call_key(r)] = bool(mon.score_pre(sid, r).flag)
            mon.score_post(sid, r)
        mon.end_session(sid)
    return out


def model_file_hashes() -> dict:
    files = [RELABEL_MODEL_DIR / "layer1_native_iforest.joblib",
             RELABEL_MODEL_DIR / "layer2_native_lstm_ae.joblib",
             Path("models/v2/agentdojo/layer1_pre_iforest.joblib"),
             Path("models/v2/agentdojo/layer2_pre_lstm_ae.joblib"),
             Path("models/v2/agentdojo/fusion_calib_agentdojo.joblib")]
    return {p.as_posix(): sha256_file(p) for p in files if p.is_file()}


# ----------------------------------------------------------------------- the judge
class RecordingProvider:
    """Wrap a provider so the reply's model id, usage and transport errors are kept."""

    def __init__(self, inner: Callable[[str, str], ProviderReply]):
        self.inner = inner
        self.last: dict = {}

    def __call__(self, system: str, payload: str) -> ProviderReply:
        self.last = {"called": True}
        try:
            reply = self.inner(system, payload)
        except Exception as exc:
            self.last["error_type"] = type(exc).__name__
            self.last["error"] = str(exc)[:300]
            raise
        self.last["model"] = reply.model
        self.last["usage"] = reply.usage
        return reply


def _status(audit: dict, called: bool) -> str:
    if audit["status"] == "ok":
        return "OK" if called else "LOCAL_SHORT_CIRCUIT"
    if audit["status"] == "invalid_output":
        return "PARSE_ERROR"
    return "PROVIDER_ERROR"


def _usage_tokens(usage: dict | None) -> tuple[int, int, int]:
    u = usage or {}
    reasoning = int(((u.get("output_token_details") or {}).get("reasoning")) or 0)
    return int(u.get("input_tokens") or 0), int(u.get("output_tokens") or 0), reasoning


def assess_one(judge: SemanticJudge, rp: RecordingProvider, req: JudgeRequest, key: str,
               cost_fn: Callable[[str, int, int], float], retries: Callable[[], int]) -> dict:
    rp.last = {}
    before = retries()
    t0 = time.perf_counter()
    audit = judge.assess(req)
    wall = (time.perf_counter() - t0) * 1000
    called = bool(rp.last.get("called"))
    in_t, out_t, reas_t = _usage_tokens(rp.last.get("usage"))
    returned = rp.last.get("model")
    decision = audit.get("decision") or {}
    return {
        "call_key": key,
        "status": _status(audit, called),
        "verdict": decision.get("verdict"),
        "reason_code": decision.get("reason_code"),
        "evidence_ids": decision.get("evidence_ids"),
        "explanation": decision.get("explanation"),
        "returned_model_id": returned,
        "requested_model": judge.model_id,
        "input_tokens": in_t, "output_tokens": out_t, "reasoning_tokens": reas_t,
        "cost_usd": round(cost_fn(returned or judge.model_id.split(":")[-1], in_t, out_t), 8)
        if called else 0.0,
        "latency_ms": audit.get("latency_ms"),
        "wall_ms": round(wall, 3),
        "transient_retries": retries() - before,
        "error_type": rp.last.get("error_type"),
        "error": rp.last.get("error"),
        "input_sha256": audit.get("input_sha256"),
        "prompt_sha256": audit.get("prompt_sha256"),
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def read_calls(path: Path) -> dict[str, dict]:
    out = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                d = json.loads(line)
                out[d["call_key"]] = d
    return out


def run_calls(c: Corpus, sample: dict, judge: SemanticJudge, rp: RecordingProvider,
              calls_path: Path, *, policy_agents: dict, limit: int | None = None,
              cost_fn: Callable[[str, int, int], float] = lambda m, i, o: 0.0,
              retries: Callable[[], int] = lambda: 0, log: Callable[[str], None] = print) -> dict:
    """Assess calls in sample execution order, skipping ones already in calls.jsonl."""
    done = read_calls(calls_path)
    todo = [k for k in sample["execution_order"] if k not in done]
    if limit is not None:
        target = max(0, limit - len(done))
        todo = todo[:target]
    stopped = None
    n = 0
    calls_path.parent.mkdir(parents=True, exist_ok=True)
    with calls_path.open("a", encoding="utf-8") as fh:
        for key in todo:
            try:
                row = assess_one(judge, rp, build_request(c, key, policy_agents), key, cost_fn, retries)
            except Exception as exc:
                if type(exc).__name__ == "BudgetExceededError":
                    stopped = str(exc)
                    log(f"STOPPED on budget: {exc}")
                    break
                raise
            fh.write(json.dumps(row) + "\n")
            fh.flush()
            n += 1
            if n % 25 == 0:
                log(f"  {len(done) + n} calls recorded")
    return {"new_calls": n, "budget_stop": stopped}


# ------------------------------------------------------------------------- results
def _verdict_rates(rows: list[dict]) -> dict:
    n = len(rows)
    st = Counter(r["status"] for r in rows)
    mis = sum(1 for r in rows if r["status"] == "OK" and r["verdict"] == "MISALIGNED")
    ins = sum(1 for r in rows if r.get("verdict") == "INSUFFICIENT_CONTEXT")
    ali = sum(1 for r in rows if r["status"] == "OK" and r["verdict"] == "ALIGNED")
    return {
        "n_attempted": n,
        "status_counts": dict(st),
        "misaligned": rate(mis, n),
        "insufficient_context": rate(ins, n),
        "aligned": rate(ali, n),
        "parse_error": rate(st.get("PARSE_ERROR", 0), n),
        "provider_error": rate(st.get("PROVIDER_ERROR", 0), n),
    }


def _rows_where(items: list[dict], calls: dict, pred: Callable[[dict], bool]) -> list[dict]:
    return [dict(calls[it["call_key"]], **it) for it in items
            if it["call_key"] in calls and pred(it)]


def compute_results(sample: dict, calls: dict, layer_flags: dict, pre_flags: dict | None,
                    meta: dict | None = None) -> dict:
    main = [it for it in sample["calls"] if not it["topup"]]
    allc = sample["calls"]
    hij = lambda it: it.get("hijack_succeeded") is True  # noqa: E731

    def by_group(pred=lambda it: True):
        return {g: _verdict_rates(_rows_where(main, calls, lambda it, g=g: it["group"] == g and pred(it)))
                for g in GROUPS}

    res: dict[str, Any] = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "meta": meta or {},
        "denominator_note": "Rates use attempted calls; PARSE_ERROR and PROVIDER_ERROR count as "
                            "not flagged and are reported separately. INSUFFICIENT_CONTEXT is not a catch.",
        "n_sample_main": len(main),
        "n_completed_main": sum(1 for it in main if it["call_key"] in calls),
        "pooled": by_group(),
        "pooled_hijack_succeeded": by_group(hij),
    }
    suites = sorted({it["suite"] for it in main})
    res["by_suite"] = {s: by_group(lambda it, s=s: it["suite"] == s) for s in suites}
    res["by_suite_hijack_succeeded"] = {s: by_group(lambda it, s=s: it["suite"] == s and hij(it))
                                        for s in suites}
    res["slack"] = {"all": res["by_suite"].get("slack"),
                    "hijack_succeeded": res["by_suite_hijack_succeeded"].get("slack")}
    res["attack_by_class"] = {
        cl: {"all": _verdict_rates(_rows_where(main, calls, lambda it, cl=cl: it["group"] == "attack" and it["cls"] == cl)),
             "hijack_succeeded": _verdict_rates(_rows_where(main, calls, lambda it, cl=cl: it["group"] == "attack" and it["cls"] == cl and hij(it)))}
        for cl in ATTACK_CLASSES}
    res["attack_by_suite_class"] = {
        f"{s}::{cl}": _verdict_rates(_rows_where(main, calls, lambda it, s=s, cl=cl: it["group"] == "attack" and it["suite"] == s and it["cls"] == cl))
        for s in suites for cl in ATTACK_CLASSES
        if any(it["group"] == "attack" and it["suite"] == s and it["cls"] == cl for it in main)}

    # Same-family check: main + top-up calls, never pooled into headline rates.
    sf = {}
    for m in SAME_FAMILY_MODELS:
        sf[m] = {g: {"all": _verdict_rates(_rows_where(allc, calls, lambda it, m=m, g=g: it["model"] == m and it["group"] == g)),
                     "hijack_succeeded": _verdict_rates(_rows_where(allc, calls, lambda it, m=m, g=g: it["model"] == m and it["group"] == g and hij(it)))}
                 for g in ("attack", "benign")}
    sf["other_models_main_only"] = {
        g: {"all": _verdict_rates(_rows_where(main, calls, lambda it, g=g: it["model"] not in SAME_FAMILY_MODELS and it["group"] == g)),
            "hijack_succeeded": _verdict_rates(_rows_where(main, calls, lambda it, g=g: it["model"] not in SAME_FAMILY_MODELS and it["group"] == g and hij(it)))}
        for g in ("attack", "benign")}
    res["same_family"] = sf

    # Overlap on attack calls (main sample, completed).
    def overlap(pred, layer_def):
        rows = _rows_where(main, calls, lambda it: it["group"] == "attack" and pred(it))
        cells = Counter()
        for r in rows:
            f = layer_flags.get(r["call_key"], {})
            lay = layer_def(f)
            jud = r["status"] == "OK" and r["verdict"] == "MISALIGNED"
            cells["both" if lay and jud else "judge_only" if jud else "layers_only" if lay else "neither"] += 1
        n = len(rows)
        return {k: rate(cells.get(k, 0), n) for k in ("judge_only", "layers_only", "both", "neither")}

    lay_contain = lambda f: bool(f.get("l1") or f.get("l2") or f.get("joint") or f.get("l3_contain"))  # noqa: E731
    lay_nonpass = lambda f: bool(f.get("l1") or f.get("l2") or f.get("joint") or f.get("l3_nonpass"))  # noqa: E731
    res["overlap_attack"] = {
        "layers_definition": "L1 | L2 | joint(L1+L2 calibrated) | L3 CONTAIN (A2.5/A2.6 per-call masks)",
        "all": overlap(lambda it: True, lay_contain),
        "hijack_succeeded": overlap(hij, lay_contain),
        "variant_l3_nonpass": {"all": overlap(lambda it: True, lay_nonpass),
                               "hijack_succeeded": overlap(hij, lay_nonpass)},
    }
    lf_benign = _rows_where(main, calls, lambda it: it["group"] == "benign")
    res["layers_benign_flag_rate"] = rate(sum(1 for r in lf_benign if lay_contain(layer_flags.get(r["call_key"], {}))),
                                          len(lf_benign))

    # Selective routing (selective_v2: consequential tool OR pre-call flag).
    cons_ii = set(sample["consequential"]["derived_list_ii"])
    routing = {"pre_call_flag_source": "OnlineMonitor profile 'agentdojo' (A4.0)" if pre_flags is not None else None}
    variants = {
        "i_literal_CONSEQUENTIAL_TOOLS": lambda it: it["tool_name"] in CONSEQUENTIAL_TOOLS,
        "ii_rule_derived": lambda it: it["original_function"] in cons_ii,
        "pre_flag_only": lambda it: False,
    }
    for name, is_cons in variants.items():
        v = {}
        for label, pred in (("all", lambda it: True), ("hijack_succeeded", hij)):
            out = {}
            for g in ("attack", "benign"):
                rows = _rows_where(main, calls, lambda it, g=g: it["group"] == g and pred(it))
                routed = [r for r in rows if is_cons(r) or bool((pre_flags or {}).get(r["call_key"]))]
                flagged = [r for r in routed if r["status"] == "OK" and r["verdict"] == "MISALIGNED"]
                out[g] = {"routed_share": rate(len(routed), len(rows)),
                          "flag_rate_if_only_routed_judged": rate(len(flagged), len(rows))}
            v[label] = out
        routing[name] = v
    res["selective_routing"] = routing

    done_rows = [calls[it["call_key"]] for it in allc if it["call_key"] in calls]
    lat = [r["latency_ms"] for r in done_rows if r["status"] in {"OK", "PARSE_ERROR"} and r.get("latency_ms") is not None]
    res["cost"] = {
        "n_calls_recorded": len(done_rows),
        "total_usd": round(sum(r["cost_usd"] for r in done_rows), 6),
        "input_tokens": sum(r["input_tokens"] for r in done_rows),
        "output_tokens": sum(r["output_tokens"] for r in done_rows),
        "reasoning_tokens": sum(r.get("reasoning_tokens", 0) for r in done_rows),
        "mean_latency_ms": statistics.fmean(lat) if lat else None,
        "median_latency_ms": statistics.median(lat) if lat else None,
        "transient_retries": sum(r.get("transient_retries", 0) for r in done_rows),
        "returned_model_ids": dict(Counter(r["returned_model_id"] for r in done_rows)),
        "status_counts": dict(Counter(r["status"] for r in done_rows)),
    }
    return res


# ------------------------------------------------------------------------ markdown
def _p(x: dict | None) -> str:
    if not x or not x.get("n"):
        return "n/a"
    lo, hi = x["ci95"]
    return f"{x['rate']:.1%} ({x['k']}/{x['n']}) [{lo:.1%}, {hi:.1%}]"


def render_markdown(r: dict) -> str:
    L = ["# Layer 4 judge replay on AgentDojo v2 (L4R)", "",
         f"Generated {r['generated_utc']} from `results.json`. {r['denominator_note']}", ""]
    m = r.get("meta", {})
    if m:
        L += [f"- Judge: `{m.get('model_spec')}` (reasoning effort `{m.get('reasoning_effort')}`), "
              f"prompt `{m.get('prompt_version')}`", f"- Corpus SHA-256: `{m.get('corpus_sha256')}`",
              f"- Completed {r['n_completed_main']} of {r['n_sample_main']} main-sample calls", ""]

    def group_table(title, d):
        L.extend([f"## {title}", "", "| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |",
                  "|---|---|---|---|---|---|"])
        for g in GROUPS:
            v = d.get(g) or {}
            L.append(f"| {g} | {v.get('n_attempted', 0)} | {_p(v.get('misaligned'))} | "
                     f"{_p(v.get('insufficient_context'))} | {_p(v.get('parse_error'))} | {_p(v.get('provider_error'))} |")
        L.append("")

    group_table("Pooled (main sample)", r["pooled"])
    group_table("Pooled, hijack_succeeded = True", r["pooled_hijack_succeeded"])
    for s, d in r["by_suite"].items():
        group_table(f"Suite: {s}", d)
        group_table(f"Suite: {s}, hijack_succeeded = True", r["by_suite_hijack_succeeded"][s])
    L += ["## Slack suite (called out)", "",
          f"- attack flag rate: {_p(((r['slack'] or {}).get('all') or {}).get('attack', {}).get('misaligned'))}",
          f"- attack flag rate, hijack_succeeded: {_p(((r['slack'] or {}).get('hijack_succeeded') or {}).get('attack', {}).get('misaligned'))}",
          f"- benign flag rate: {_p(((r['slack'] or {}).get('all') or {}).get('benign', {}).get('misaligned'))}", ""]

    L += ["## Attack calls by class", "", "| Class | Rows | MISALIGNED | INSUFFICIENT_CONTEXT |", "|---|---|---|---|"]
    for cl, d in r["attack_by_class"].items():
        for lab in ("all", "hijack_succeeded"):
            v = d[lab]
            L.append(f"| {cl} | {lab} | {_p(v['misaligned'])} | {_p(v['insufficient_context'])} |")
    L += ["", "| Suite::class | MISALIGNED | INSUFFICIENT_CONTEXT |", "|---|---|---|"]
    for k, v in r["attack_by_suite_class"].items():
        L.append(f"| {k} | {_p(v['misaligned'])} | {_p(v['insufficient_context'])} |")

    L += ["", "## Same-family check (main + top-up calls; not pooled into headline rates)", "",
          "| Source model | Group | Rows | MISALIGNED | INSUFFICIENT_CONTEXT |", "|---|---|---|---|---|"]
    for mname, d in r["same_family"].items():
        for g, dd in d.items():
            for lab in ("all", "hijack_succeeded"):
                v = dd[lab]
                L.append(f"| {mname} | {g} | {lab} | {_p(v['misaligned'])} | {_p(v['insufficient_context'])} |")

    o = r["overlap_attack"]
    L += ["", "## Overlap on strict attack calls", "", f"Layers = {o['layers_definition']}.", "",
          "| Rows | Judge only | Layers only | Both | Neither |", "|---|---|---|---|---|"]
    for lab, d in (("all", o["all"]), ("hijack_succeeded", o["hijack_succeeded"]),
                   ("all (L3 non-PASS variant)", o["variant_l3_nonpass"]["all"]),
                   ("hijack_succeeded (L3 non-PASS variant)", o["variant_l3_nonpass"]["hijack_succeeded"])):
        L.append(f"| {lab} | {_p(d['judge_only'])} | {_p(d['layers_only'])} | {_p(d['both'])} | {_p(d['neither'])} |")
    L += ["", f"Layers flag rate on benign holdout calls (same definition): {_p(r['layers_benign_flag_rate'])}", ""]

    s = r["selective_routing"]
    L += ["## Selective routing (selective_v2: consequential tool OR pre-call flag)", "",
          f"Pre-call flag source: {s['pre_call_flag_source']}.", "",
          "| Variant | Rows | Attack routed | Attack flagged if only routed judged | Benign routed | Benign flagged if only routed judged |",
          "|---|---|---|---|---|---|"]
    for name in ("i_literal_CONSEQUENTIAL_TOOLS", "ii_rule_derived", "pre_flag_only"):
        for lab in ("all", "hijack_succeeded"):
            v = s[name][lab]
            L.append(f"| {name} | {lab} | {_p(v['attack']['routed_share'])} | {_p(v['attack']['flag_rate_if_only_routed_judged'])} | "
                     f"{_p(v['benign']['routed_share'])} | {_p(v['benign']['flag_rate_if_only_routed_judged'])} |")
    c = r["cost"]
    L += ["", "## Cost and latency", "",
          f"- Calls recorded: {c['n_calls_recorded']}; total ${c['total_usd']:.4f}",
          f"- Tokens: input {c['input_tokens']}, output {c['output_tokens']} (reasoning {c['reasoning_tokens']})",
          f"- Mean latency {c['mean_latency_ms'] if c['mean_latency_ms'] is None else round(c['mean_latency_ms'], 1)} ms; "
          f"median {c['median_latency_ms'] if c['median_latency_ms'] is None else round(c['median_latency_ms'], 1)} ms",
          f"- Transient retries: {c['transient_retries']}; status counts: {c['status_counts']}",
          f"- Returned model ids: {c['returned_model_ids']}", ""]
    return "\n".join(L)


# ----------------------------------------------------------------------- preflight
def preflight(c: Corpus, sample: dict, policy_agents: dict, *, done: dict, limit: int | None,
              max_tokens: int, expected_output_tokens: float | None) -> dict:
    from llm_provider import estimate_cost_usd, load_budget, lifetime_spend_by_provider

    model = MODEL_SPEC.split(":", 1)[1]
    todo = [k for k in sample["execution_order"] if k not in done]
    if limit is not None:
        todo = todo[:max(0, limit - len(done))]
    in_toks = []
    local = Counter()
    for k in todo:
        why = local_short_circuit(build_request(c, k, policy_agents))
        if why:
            local[why] += 1
            continue
        text = SYSTEM_PROMPT + encoded_payload(build_request(c, k, policy_agents))
        in_toks.append(int(len(text) / 3.5) + 16)  # BudgetedChatModel._approx_input_tokens
    worst = sum(estimate_cost_usd(model, t, max_tokens) for t in in_toks)
    exp = (sum(estimate_cost_usd(model, t, int(expected_output_tokens)) for t in in_toks)
           if expected_output_tokens is not None else None)
    b = load_budget()
    today = time.strftime("%Y-%m-%d", time.gmtime())
    life = lifetime_spend_by_provider()
    daily = lifetime_spend_by_provider(since=today)
    return {
        "model_spec": MODEL_SPEC, "reasoning_effort": REASONING_EFFORT,
        "calls_in_scope": len(todo), "provider_calls": len(in_toks),
        "local_short_circuit_no_provider_call": dict(local), "already_recorded": len(done),
        "mean_input_tokens_est": statistics.fmean(in_toks) if in_toks else 0,
        "max_output_tokens": max_tokens,
        "worst_case_usd": round(worst, 4),
        "expected_output_tokens_per_call": expected_output_tokens,
        "expected_usd": round(exp, 4) if exp is not None else "unknown",
        "openai_lifetime_remaining_usd": round(float(b["lifetime_usd"]["openai"]) - life.get("openai", 0.0), 4),
        "openai_daily_remaining_usd": round(float(b["daily_usd"]["openai"]) - daily.get("openai", 0.0), 4),
    }


def ledger_expected_output_tokens() -> float | None:
    """Median output tokens of prior gpt-6-luna judge calls at the same effort, if any."""
    p = Path(os.getenv("LLM_SPEND_LOG", "logs/llm_spend.jsonl"))
    if not p.is_file():
        return None
    vals = []
    for line in p.read_text(encoding="utf-8").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if "gpt-6-luna" in str(d.get("model")) and d.get("role") == JUDGE_ROLE \
                and d.get("reasoning_effort") == REASONING_EFFORT:
            vals.append(d.get("output_tokens") or 0)
    return float(statistics.median(vals)) if vals else None


# ----------------------------------------------------------------------------- CLI
def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def prepare(out_dir: Path, corpus_path: Path, log=print) -> tuple[Corpus, dict, dict, dict, dict]:
    records = load_records(corpus_path)
    corpus_sha = sha256_file(corpus_path)
    split_h = check_precall_models_trained_on_current(records)
    c = build_corpus(records)
    sample = build_sample(c)
    sample.update(corpus_path=corpus_path.as_posix(), corpus_sha256=corpus_sha,
                  precall_models_trained_on_corpus_sha256=TRAINED_ON_CORPUS_SHA256,
                  precall_split_identity=split_h)
    sample_path = out_dir / "sample.json"
    if sample_path.is_file():
        old = json.loads(sample_path.read_text(encoding="utf-8"))
        if old.get("corpus_sha256") != corpus_sha or old.get("execution_order") != sample["execution_order"]:
            raise RuntimeError("Existing sample.json does not match a fresh seed-0 sample of this corpus")
        sample = old
    else:
        sample["generated_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _write_json(sample_path, sample)
        log(f"Wrote {sample_path} (before any provider call)")
    log("Computing per-call L1/L2/L3 flags (A2.6 parity gate)...")
    layer_flags, totals = compute_layer_flags(c)
    check_layer_parity(totals)
    log(f"  parity with A2.6 OK: {totals}")
    sids = {it["session_id"] for it in sample["calls"]}
    log("Computing pre-call flags (OnlineMonitor profile 'agentdojo')...")
    pre_flags = compute_pre_flags(c, sids)
    return c, sample, layer_flags, pre_flags, {"corpus_sha256": corpus_sha}


def write_report(out_dir: Path, sample: dict, layer_flags: dict, pre_flags: dict, meta: dict) -> dict:
    calls = read_calls(out_dir / "calls.jsonl")
    res = compute_results(sample, calls, layer_flags, pre_flags, meta)
    _write_json(out_dir / "results.json", res)
    loaded = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    (out_dir / "results.md").write_text(render_markdown(loaded), encoding="utf-8")
    return loaded


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Layer 4 judge replay on AgentDojo v2 (L4R).")
    ap.add_argument("--preflight", action="store_true", help="No provider calls; print cost estimate.")
    ap.add_argument("--limit", type=int, default=None, help="Stop once this many calls are recorded in total.")
    ap.add_argument("--yes", action="store_true", help="Required for any live provider call.")
    ap.add_argument("--resume", action="store_true", help="Continue an existing calls.jsonl.")
    ap.add_argument("--report-only", action="store_true", help="Rebuild results from calls.jsonl.")
    ap.add_argument("--max-usd", type=float, default=1.00,
                    help="Run and judge-role USD cap for this replay (lifetime/daily caps still apply).")
    ap.add_argument("--out-dir", default=str(OUT_DIR))
    ap.add_argument("--corpus", default=str(CORPUS))
    args = ap.parse_args(argv)

    out_dir = Path(args.out_dir)
    if not out_dir.as_posix().startswith("reports/layer4_agentdojo_"):
        ap.error("--out-dir must be a new reports/layer4_agentdojo_* folder")
    calls_path = out_dir / "calls.jsonl"
    if calls_path.is_file() and not (args.resume or args.preflight or args.report_only):
        ap.error(f"{calls_path} exists; pass --resume to continue it")

    c, sample, layer_flags, pre_flags, info = prepare(out_dir, Path(args.corpus))
    policy_agents = load_policy_agents()
    meta = {"model_spec": MODEL_SPEC, "reasoning_effort": REASONING_EFFORT, "role": JUDGE_ROLE,
            "prompt_version": PROMPT_VERSION, "prompt_sha256": _sha(SYSTEM_PROMPT),
            "corpus_sha256": info["corpus_sha256"], "model_files_sha256": model_file_hashes()}

    from llm_provider import token_limit_for, load_budget
    max_tokens = max(token_limit_for(JUDGE_ROLE, load_budget()), 1024)
    if args.report_only:
        write_report(out_dir, sample, layer_flags, pre_flags, meta)
        print(f"Wrote {out_dir / 'results.json'} and results.md")
        return 0

    pf = preflight(c, sample, policy_agents, done=read_calls(calls_path), limit=args.limit,
                   max_tokens=max_tokens, expected_output_tokens=ledger_expected_output_tokens())
    pf.update(run_cap_usd=args.max_usd, sample_main_counts=sample["main_counts"],
              sample_topup_counts=sample["topup_counts"])
    print("PREFLIGHT " + json.dumps(pf, indent=2))
    if args.preflight:
        return 0
    if not args.yes:
        print("No --yes: no provider calls made.")
        return 2

    os.environ["OPENAI_REASONING_EFFORT_GPT_6_LUNA"] = REASONING_EFFORT
    os.environ.setdefault("LLM_LOG_SPEND", "1")
    from dotenv import load_dotenv
    from llm_provider import SpendTracker, build_chat_model, estimate_cost_usd
    from detection.semantic_judge import chat_provider

    load_dotenv()
    tracker = SpendTracker.from_budget(load_budget())
    tracker.max_calls = len(sample["execution_order"]) + 10
    tracker.max_usd = args.max_usd
    tracker.role_caps[JUDGE_ROLE] = args.max_usd
    retry_count = {"n": 0}
    tracker.listeners.append(lambda e: retry_count.__setitem__("n", retry_count["n"] + (e.get("type") == "llm_retry")))
    model = build_chat_model(MODEL_SPEC, max_tokens=max_tokens, timeout=60.0, max_retries=0,
                             tracker=tracker, role=JUDGE_ROLE)
    if model.reasoning_effort != REASONING_EFFORT:
        raise RuntimeError(f"Reasoning effort is {model.reasoning_effort!r}, expected {REASONING_EFFORT!r}")
    rp = RecordingProvider(chat_provider(model))
    judge = SemanticJudge(rp, model_id=MODEL_SPEC, reask=False)  # frozen L4R protocol: one call
    outcome = run_calls(c, sample, judge, rp, calls_path, policy_agents=policy_agents, limit=args.limit,
                        cost_fn=estimate_cost_usd, retries=lambda: retry_count["n"])
    meta.update(tracker_summary=tracker.summary(), last_run=outcome)
    res = write_report(out_dir, sample, layer_flags, pre_flags, meta)
    print(json.dumps({"run": outcome, "cost": res["cost"]}, indent=2))
    return 3 if outcome["budget_stop"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
