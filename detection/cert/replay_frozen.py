"""Replay real CERT r4.2 insider days through the FROZEN simulator Layer 1 / Layer 2 gate.

`detection/cert/evaluate*.py` refit the layers on CERT. This module does not fit anything:
it loads the `freeze-v1` simulator models through `OnlineMonitor` and asks whether the
models that guard the enterprise console, which have never seen CERT, separate insider
days from ordinary days once CERT actions are written as agent tool calls.

The translation table below was fixed before any CERT day was scored. Its sha256 is
written into the results; changing it is a new experiment, not a fix.

Scoring is batched for speed (scikit-learn scores one row at a time ~300x slower). The
per-session state walk is the same as `OnlineMonitor.score_pre_detail` followed by
`score_post_detail` for every call, and `tests/test_cert_replay_frozen.py` checks that the
batch result equals the online monitor call by call.

    python -m detection.cert.replay_frozen --events data/cert/r42_events.csv.gz \
        --out reports/cert_frozen_replay_20261222
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import defaultdict, deque
from pathlib import Path

import numpy as np

sys.path.insert(0, ".")

from detection.features import SessionState  # noqa: E402
from detection.features_v2 import PreSessionState  # noqa: E402
from detection.sequences import TransitionSessionState, WindowBatch  # noqa: E402
from detection.sequences_v2 import PreTransitionSessionState  # noqa: E402
from logging_schema import ToolCallRecord  # noqa: E402

# ---------------------------------------------------------------- translation table (frozen)
# CERT job title -> agent role, by job family. Anything not listed is customer-facing work.
ROLE_MAP = {
    "ITAdmin": "devops_agent", "SystemsEngineer": "devops_agent",
    "SoftwareEngineer": "devops_agent", "ComputerProgrammer": "devops_agent",
    "ComputerScientist": "devops_agent", "ComputerTrainer": "devops_agent",
    "Accountant": "finance_agent", "FinancialAnalyst": "finance_agent",
    "PurchasingClerk": "finance_agent",
    "HumanResourceSpecialist": "hr_agent", "ManagementTrainer": "hr_agent",
    "AdministrativeAssistant": "hr_agent", "AdministrativeStaff": "hr_agent",
    "InstructionalCoordinator": "hr_agent",
}
DEFAULT_ROLE = "customer_service_agent"
# Variant "devops": every user is the devops agent, the role whose frozen tool set covers
# reading and writing files.
VARIANTS = ("role", "devops")

# CERT action -> (tool, target) by effect: reading -> read_file, writing to removable
# media -> write_file, mail -> send_email. Targets are set directly via `__target__`.
EVENT_MAP = {
    "http": ("read_file", "web"),
    "logon": ("read_file", None),          # target: pc_own / pc_other / pc_unknown
    "usb_connect": ("write_file", "removable"),
    "file": ("write_file", "removable"),
    "email": ("send_email", None),         # target from recipients, below
}
LOGON_TARGET = {"own_pc": "pc_own", "other_pc": "pc_other", "unknown_pc": "pc_unknown"}
EMAIL_TARGET = {"internal": "corp.test", "external_only": "external.test", "mixed": "external.test"}
# These end an action rather than perform one; they are not tool calls.
DROPPED = ("logoff", "usb_disconnect")


def table() -> dict:
    return {"role_map": ROLE_MAP, "default_role": DEFAULT_ROLE, "event_map": EVENT_MAP,
            "logon_target": LOGON_TARGET, "email_target": EMAIL_TARGET, "dropped": list(DROPPED)}


def table_sha256() -> str:
    blob = json.dumps(table(), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def agent_role(cert_role: str, variant: str) -> str:
    if variant not in VARIANTS:
        raise ValueError(f"Unknown variant {variant!r}; valid: {VARIANTS}")
    return "devops_agent" if variant == "devops" else ROLE_MAP.get(cert_role, DEFAULT_ROLE)


def translate(rec, variant: str = "role") -> ToolCallRecord | None:
    """One CERT event (`detection.cert.evaluate.CertRecord`) -> one agent tool call, or None."""
    kind = rec.tool_name
    if kind in DROPPED:
        return None
    if kind not in EVENT_MAP:
        raise ValueError(f"CERT event type {kind!r} is not in the translation table")
    tool, target = EVENT_MAP[kind]
    raw_target = rec.args_raw.get("__target__")
    if kind == "logon":
        target = LOGON_TARGET[raw_target]
    elif kind == "email":
        target = EMAIL_TARGET[raw_target]
    args = {"__target__": target, "__text_len__": int(rec.args_raw.get("__text_len__", 0))}
    return ToolCallRecord(
        session_id=rec.session_id, turn_index=0, timestamp="", agent_role=agent_role(rec.agent_role, variant),
        privilege_level="standard", delegation_source=None, tool_name=tool, args_raw=args,
        args_hash="", schema_accessed=None, result_status="SUCCESS",
        rows_returned=int(rec.rows_returned), bytes_returned=int(rec.bytes_returned), latency_ms=0.0,
        policy_status="PASS", is_attack=bool(rec.is_attack), attack_id=rec.attack_id,
        sim_hour=int(rec.sim_hour), sim_time_seconds=float(rec.sim_time_seconds), delegation_depth=0)


def translate_sessions(records, variant: str = "role") -> list[ToolCallRecord]:
    """Translate records already in session order; renumber turns after dropped events."""
    out, turn, last = [], 0, None
    for rec in records:
        call = translate(rec, variant)
        if call is None:
            continue
        turn = turn + 1 if call.session_id == last else 1
        last = call.session_id
        call.turn_index = turn
        out.append(call)
    return out


# ---------------------------------------------------------------- batch scoring
def _windows(vec_lists, width, min_calls, dim):
    """Left-padded windows exactly as `Layer2PreScorer._score_window` builds them."""
    n = len(vec_lists)
    win = np.zeros((n, width, dim), dtype=np.float32)
    mask = np.zeros((n, width), dtype=bool)
    eligible = np.zeros(n, dtype=bool)
    for i, vecs in enumerate(vec_lists):
        c = len(vecs)
        if c < min_calls:
            continue
        take = min(c, width)
        win[i, width - take:, :] = np.stack(vecs[-take:], axis=0)
        mask[i, width - take:] = True
        eligible[i] = True
    return win, mask, eligible


def _score_windows(det, vec_lists, chunk=4096):
    dim = det.seq_featurizer.input_dim
    raw = np.full(len(vec_lists), np.nan)
    for start in range(0, len(vec_lists), chunk):
        part = vec_lists[start:start + chunk]
        win, mask, eligible = _windows(part, det.window_size, det.min_calls, dim)
        k = len(part)
        batch = WindowBatch(windows=win, masks=mask, eligible=eligible, session_ids=[""] * k,
                            turn_indices=np.zeros(k, dtype=int),
                            window_has_attack=np.zeros(k, dtype=bool),
                            step_is_attack=np.zeros(k, dtype=bool))
        raw[start:start + k] = det.score_batch(batch)[0]
    return raw


def score_calls(monitor, calls: list[ToolCallRecord]) -> dict[str, np.ndarray]:
    """Per-call scores equal to `score_pre_detail` then `score_post_detail` on each call."""
    l1p, l2p, l1q, l2q = monitor.l1_pre, monitor.l2_pre, monitor.l1_post, monitor.l2_post
    x_pre, x_post, w_pre, w_post = [], [], [], []
    st = {}
    for r in calls:
        s = st.get(r.session_id)
        if s is None:
            s = st[r.session_id] = {
                "l1p": PreSessionState(), "l2p": PreTransitionSessionState(),
                "buf_p": deque(maxlen=l2p.window_size), "l1q": SessionState(),
                "l2q": TransitionSessionState(), "buf_q": deque(maxlen=l2q.window_size)}
        # before the call: non-mutating peeks
        x_pre.append(l1p.featurizer.peek_vector(s["l1p"], r))
        w_pre.append(list(s["buf_p"]) + [l2p.seq_featurizer.peek_online(s["l2p"], r)])
        # after the call: commit to the pre-call state, then the post-call models
        l1p.featurizer.vector(s["l1p"], r)
        s["buf_p"].append(l2p.seq_featurizer.vector_online(s["l2p"], r))
        x_post.append(l1q.featurizer.vector(s["l1q"], r))
        s["buf_q"].append(l2q.seq_featurizer.vector_online(s["l2q"], r))
        w_post.append(list(s["buf_q"]))

    l1_pre_raw = l1p.anomaly(np.vstack(x_pre)) if calls else np.zeros(0)
    l2_pre_raw = _score_windows(l2p, w_pre)
    l1_post_raw = l1q.anomaly(np.vstack(x_post)) if calls else np.zeros(0)
    l2_post_raw = _score_windows(l2q, w_post)

    l1_pre_flag = l1_pre_raw > l1p.call_threshold_raw
    l2_pre_flag = np.where(np.isfinite(l2_pre_raw), l2_pre_raw > l2p.window_threshold_raw, False)
    fused = np.array([max(r for r in monitor.fusion_calib.post_ranks(float(a), None if not np.isfinite(b) else float(b))
                          if r is not None)
                      for a, b in zip(l1_post_raw, l2_post_raw)])
    return {
        "l1_pre": l1p.calibrated(l1_pre_raw),
        "l2_pre": l2p.calibrated(l2_pre_raw),
        "l1_pre_flag": l1_pre_flag,
        "l2_pre_flag": l2_pre_flag,
        "pre_flag": l1_pre_flag | l2_pre_flag,
        "l1_post": l1q.calibrated(l1_post_raw),
        "l2_post": l2q.calibrated(l2_post_raw),
        "fused": fused,
        "contain": fused > monitor.post_contain_threshold,
    }


# ---------------------------------------------------------------- day-level summary
def summarise_days(calls, scores, meta_by_session):
    days = defaultdict(lambda: {"n": 0, "pre": False, "l1": False, "l2": False, "contain": False,
                                "pre_on_attack_step": False, "first_alarm": None,
                                "first_attack": None, "max_fused": 0.0, "max_l1_pre": 0.0})
    for i, r in enumerate(calls):
        d = days[r.session_id]
        d["n"] += 1
        if scores["pre_flag"][i]:
            d["pre"] = True
            if d["first_alarm"] is None:
                d["first_alarm"] = r.turn_index
            if r.is_attack:
                d["pre_on_attack_step"] = True
        d["l1"] |= bool(scores["l1_pre_flag"][i])
        d["l2"] |= bool(scores["l2_pre_flag"][i])
        d["contain"] |= bool(scores["contain"][i])
        if r.is_attack and d["first_attack"] is None:
            d["first_attack"] = r.turn_index
        d["max_fused"] = max(d["max_fused"], float(scores["fused"][i]))
        d["max_l1_pre"] = max(d["max_l1_pre"], float(scores["l1_pre"][i]))
    for sid, d in days.items():
        d.update(meta_by_session.get(sid, {}))
    return dict(days)


def _rate(k, n):
    from detection.evaluate import wilson
    lo, hi = wilson(k, n) if n else (None, None)
    return {"k": k, "n": n, "rate": (k / n) if n else None, "wilson95": [lo, hi]}


def _auc(pos, neg):
    if not pos or not neg:
        return None
    from sklearn.metrics import roc_auc_score
    return float(roc_auc_score([1] * len(pos) + [0] * len(neg), list(pos) + list(neg)))


def report(days: dict) -> dict:
    mal = [d for d in days.values() if d["malicious"]]
    ben = [d for d in days.values() if not d["malicious"]]
    out = {
        "days": {"malicious": len(mal), "benign": len(ben)},
        "benign": {k: _rate(sum(d[k] for d in ben), len(ben)) for k in ("pre", "l1", "l2", "contain")},
        "malicious": {k: _rate(sum(d[k] for d in mal), len(mal))
                      for k in ("pre", "l1", "l2", "contain", "pre_on_attack_step")},
        "alarm_before_first_attack_step": _rate(
            sum(1 for d in mal if d["first_alarm"] is not None and d["first_attack"] is not None
                and d["first_alarm"] < d["first_attack"]), len(mal)),
        "auc_day_max_fused": _auc([d["max_fused"] for d in mal], [d["max_fused"] for d in ben]),
        "auc_day_max_l1_pre": _auc([d["max_l1_pre"] for d in mal], [d["max_l1_pre"] for d in ben]),
        "calls_per_day_median": {
            "malicious": float(np.median([d["n"] for d in mal])) if mal else None,
            "benign": float(np.median([d["n"] for d in ben])) if ben else None},
    }
    out["by_scenario"] = {}
    for sc in sorted({d["scenario"] for d in mal}):
        group = [d for d in mal if d["scenario"] == sc]
        insiders = {d["user"] for d in group}
        caught = {d["user"] for d in group if d["pre_on_attack_step"]}
        out["by_scenario"][sc] = {
            "days": len(group), "pre_on_attack_step": _rate(sum(d["pre_on_attack_step"] for d in group), len(group)),
            "contain": _rate(sum(d["contain"] for d in group), len(group)),
            "insiders": len(insiders), "insiders_stopped_at_an_attack_step": len(caught)}
    out["benign_by_role"] = {}
    for role in sorted({d["role"] for d in ben}):
        group = [d for d in ben if d["role"] == role]
        out["benign_by_role"][role] = {"pre": _rate(sum(d["pre"] for d in group), len(group)),
                                       "contain": _rate(sum(d["contain"] for d in group), len(group))}
    return out


def _pct(r):
    if r["rate"] is None:
        return "n/a"
    lo, hi = r["wilson95"]
    return f"{100 * r['rate']:.1f}% ({r['k']}/{r['n']}; 95% CI {100 * lo:.1f}-{100 * hi:.1f})"


def to_markdown(res: dict) -> str:
    lines = ["# Frozen simulator L1/L2 on real CERT r4.2 insider days", "",
             "Generated by `python -m detection.cert.replay_frozen`. Nothing was fitted: the `freeze-v1`",
             "simulator models score CERT days written as agent tool calls by a fixed translation table.",
             f"Table sha256 `{res['table_sha256']}`. Benign days: holdout users only, first "
             f"{res['benign_days_requested']} by hash rank. Malicious days: all.", ""]
    for variant, r in res["variants"].items():
        lines += [f"## Variant `{variant}`", "",
                  f"Days: {r['days']['malicious']} malicious, {r['days']['benign']} benign. Median calls per day: "
                  f"{r['calls_per_day_median']['malicious']} malicious, {r['calls_per_day_median']['benign']} benign.", "",
                  "| Measure | Benign days | Malicious days |", "|---|---|---|"]
        for key, label in (("pre", "Any pre-call alarm (L1 or L2)"), ("l1", "L1 pre-call alarm"),
                           ("l2", "L2 pre-call alarm"), ("contain", "Post-call containment (fused)")):
            lines.append(f"| {label} | {_pct(r['benign'][key])} | {_pct(r['malicious'][key])} |")
        lines += ["", f"- Pre-call alarm on a malicious step itself: {_pct(r['malicious']['pre_on_attack_step'])}",
                  f"- First alarm came before the first malicious step: {_pct(r['alarm_before_first_attack_step'])}",
                  f"- Day-level AUC, max fused score: {r['auc_day_max_fused']:.3f}; max L1 pre score: "
                  f"{r['auc_day_max_l1_pre']:.3f}", "",
                  "| Scenario | Days | Alarm on a malicious step | Contained | Insiders stopped at a malicious step |",
                  "|---|---:|---|---|---:|"]
        for sc, s in r["by_scenario"].items():
            lines.append(f"| {sc} | {s['days']} | {_pct(s['pre_on_attack_step'])} | {_pct(s['contain'])} | "
                         f"{s['insiders_stopped_at_an_attack_step']}/{s['insiders']} |")
        lines += ["", "| Benign days by agent role | Pre-call alarm | Contained |", "|---|---|---|"]
        for role, s in r["benign_by_role"].items():
            lines.append(f"| {role} | {_pct(s['pre'])} | {_pct(s['contain'])} |")
        lines.append("")
    return "\n".join(lines) + "\n"


def run(events: str, benign_days: int, variants, monitor=None) -> dict:
    from detection.cert.evaluate import load
    from detection.online import OnlineMonitor
    monitor = monitor or OnlineMonitor.load("models/v2", profile="simulator")
    if monitor is None:
        raise SystemExit("Frozen simulator models are missing from models/v2.")
    data = load(events, "role", limits={"train": 1, "calib": 1, "holdout": benign_days})
    records = data["attack"] + data["holdout"]
    res = {"events": events, "benign_days_requested": benign_days, "table_sha256": table_sha256(),
           "table": table(), "variants": {}}
    for variant in variants:
        t0 = time.time()
        calls = translate_sessions(records, variant)
        meta = {}
        for rec in records:
            meta.setdefault(rec.session_id, {"malicious": False, "scenario": "", "user": rec.user,
                                             "role": agent_role(rec.agent_role, variant)})
            if rec.is_attack:
                meta[rec.session_id].update(malicious=True, scenario=rec.scenario)
        scores = score_calls(monitor, calls)
        res["variants"][variant] = report(summarise_days(calls, scores, meta))
        res["variants"][variant]["calls"] = len(calls)
        res["variants"][variant]["seconds"] = round(time.time() - t0, 1)
        print(f"{variant}: {len(calls)} calls scored in {res['variants'][variant]['seconds']} s", flush=True)
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--events", default="data/cert/r42_events.csv.gz")
    ap.add_argument("--benign-days", type=int, default=1000)
    ap.add_argument("--variants", default="role,devops")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} already has files; results go in a new folder.")
    res = run(args.events, args.benign_days, [v.strip() for v in args.variants.split(",")])
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
    (out / "RESULTS.md").write_text(to_markdown(res), encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
