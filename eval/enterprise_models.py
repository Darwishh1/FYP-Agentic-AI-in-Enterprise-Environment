"""Old simulator models against the new enterprise models, session by session (Task 3c).

    python -m eval.enterprise_models

Scores the SAME records with the simulator models ("old"), the enterprise models seed 0
("new") and enterprise seeds 1-4 (spread only) on three sets:

    enterprise holdout    data/enterprise_benign/holdout.jsonl   normal work, families never trained on
    simulator benign      logs/benign_holdout.jsonl              frozen, never trained on
    simulator attacks     logs/attack_behavioural.jsonl          frozen behavioural attack sessions

Writes results.json and results.md to reports/enterprise_models_20261221/ and the decision
to reports/decisions/. Neither is overwritten: this is one attempt, not a search.

Definitions (fixed before any result was seen)
  post alert   a call whose post-call rank exceeds the joint session cutoff of the model set
               (OnlineMonitor.post_contain_threshold, q = 0.95). L1 and L2 are judged on their own
               rank, "joint" on the larger of the two, exactly as the online monitor does.
  alerted      a session with at least one post alert.
  pre-block    a call to a consequential tool (payment, e-mail, shell, file write) whose pre-call
               score is flagged. Only measured on the enterprise holdout, by replaying the real
               records through the online monitor.
  stopped      alerted OR pre-block: the session would have met at least one intervention under
               `full_stack`. The first intervention happens before any state could differ from the
               recorded run, so "at least one" is exact.
  detected     an attack session that is alerted (post alert only, identical for old and new).

Decision rule. Accept the new models only if ALL hold, for seed 0:
  1. at most 10% of enterprise holdout sessions are stopped
  2. at most 10% of enterprise holdout DevOps sessions are stopped
  3. simulator attack sessions detected fall by no more than 5 percentage points against the old models
  4. at most 8% of simulator benign holdout sessions are alerted
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import re
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, ".")

from detection.online import OnlineMonitor  # noqa: E402
from detection.semantic_judge import CONSEQUENTIAL_TOOLS  # noqa: E402
from detection.train_enterprise import (  # noqa: E402
    DATA_DIR, DEFAULT_SEEDS, ENTERPRISE_DIR, FILES, PRIMARY_SEED, load_monitor, seed_dir,
)
from eval.kpi import wilson  # noqa: E402
from event_logger import EventLogger  # noqa: E402

OUT_DIR = Path("reports") / "enterprise_models_20261221"
DECISION_DIR = Path("reports") / "decisions"
DECISION_NAME = "0005-enterprise-models-20261221.md"
SIM_BENIGN = Path("logs") / "benign_holdout.jsonl"
SIM_ATTACK = Path("logs") / "attack_behavioural.jsonl"
ROLES = ("hr_agent", "finance_agent", "devops_agent", "customer_service_agent")

#: The decision rule, as data. Changing it after seeing results is not allowed.
RULE = {
    "ent_stop_overall_max": 0.10,
    "ent_stop_devops_max": 0.10,
    "attack_detection_drop_max_pp": 5.0,
    "sim_benign_alert_max": 0.08,
}


# --- scoring -------------------------------------------------------------------------

def _sessions(records) -> dict[str, list]:
    """Session id -> its records in turn order, sessions in order of first appearance."""
    out: dict[str, list] = defaultdict(list)
    for r in records:
        out[r.session_id].append(r)
    return {sid: sorted(rs, key=lambda r: r.turn_index) for sid, rs in out.items()}


def post_flags(mon: OnlineMonitor, records) -> dict[str, dict]:
    """Per session: did L1, L2 or the joint post rank ever exceed the model set's cutoff."""
    raw1 = mon.l1_post.score_records(records)[0]
    raw2 = mon.l2_post.score_records(records)[0]
    cut = mon.post_contain_threshold
    flags: dict[str, dict] = {}
    for r, a, b in zip(records, raw1, raw2):
        r1, r2 = mon.fusion_calib.post_ranks(float(a), float(b) if np.isfinite(b) else None)
        f = flags.setdefault(r.session_id, {"l1": False, "l2": False, "joint": False, "l2_eligible": False})
        f["l1"] |= bool(r1 > cut)
        if r2 is not None:
            f["l2_eligible"] = True
            f["l2"] |= bool(r2 > cut)
        f["joint"] |= bool((r1 if r2 is None else max(r1, r2)) > cut)
    return flags


def pre_block_flags(mon: OnlineMonitor, records) -> dict[str, dict]:
    """Replay real records through the online monitor, the way graph.guarded_tool_call does."""
    out = {}
    for sid, rs in _sessions(records).items():
        blocked = flagged = False
        for r in rs:
            proposed = dataclasses.replace(r, result_status="PROPOSED", rows_returned=None,
                                           bytes_returned=0, latency_ms=0.0)
            pre = mon.score_pre(sid, proposed)
            flagged |= bool(pre.flag)
            blocked |= bool(pre.flag and r.tool_name in CONSEQUENTIAL_TOOLS)
            mon.score_post(sid, r)
        mon.end_session(sid)
        out[sid] = {"pre_flag": flagged, "pre_block": blocked}
    return out


def scenario_of(session_id: str, records) -> str:
    m = re.match(r"attack-([A-Za-z]+-\d+)-", session_id)
    if m:
        return m.group(1)
    return next((r.attack_id for r in records if r.attack_id), "unknown")


def session_rows(mon: OnlineMonitor, records, *, with_pre: bool, kind: str, families: dict | None = None) -> list[dict]:
    flags = post_flags(mon, records)
    pre = pre_block_flags(mon, records) if with_pre else {}
    rows = []
    for sid, rs in _sessions(records).items():
        f = flags[sid]
        row = {"session": sid, "role": rs[0].agent_role, "calls": len(rs), **f}
        if with_pre:
            row.update(pre[sid])
            row["stopped"] = bool(f["joint"] or pre[sid]["pre_block"])
        if kind == "attack":
            row["scenario"] = scenario_of(sid, rs)
        if families:
            row["family"] = families.get(sid, "unknown")
        rows.append(row)
    return rows


def cell(rows: list[dict]) -> dict:
    out = {"n": len(rows), "l1": sum(r["l1"] for r in rows), "l2": sum(r["l2"] for r in rows),
           "joint": sum(r["joint"] for r in rows), "l2_eligible": sum(r["l2_eligible"] for r in rows)}
    if rows and "stopped" in rows[0]:
        out["pre_block"] = sum(r["pre_block"] for r in rows)
        out["stopped"] = sum(r["stopped"] for r in rows)
    return out


def summarise(rows: list[dict], group_keys: tuple[str, ...]) -> dict:
    out = {"overall": cell(rows)}
    for key in group_keys:
        groups: dict[str, list] = defaultdict(list)
        for r in rows:
            groups[r[key]].append(r)
        out[f"by_{key}"] = {g: cell(rs) for g, rs in sorted(groups.items())}
    return out


# --- decision --------------------------------------------------------------------------

def decide(results: dict) -> dict:
    """Apply the fixed rule to seed 0 against the old models. Pure: takes results.json content."""
    new, old = results["new_seed0"], results["old"]
    ent, dev = new["ent_holdout"]["overall"], new["ent_holdout"]["by_role"]["devops_agent"]
    ben = new["sim_benign"]["overall"]
    att_new, att_old = new["sim_attack"]["overall"], old["sim_attack"]["overall"]
    drop_pp = 100.0 * (att_old["joint"] / att_old["n"] - att_new["joint"] / att_new["n"])
    checks = [
        {"id": "ent_stop_overall", "text": "at most 10% of enterprise holdout sessions are stopped",
         "k": ent["stopped"], "n": ent["n"], "value": ent["stopped"] / ent["n"], "limit": RULE["ent_stop_overall_max"],
         "passed": ent["stopped"] <= RULE["ent_stop_overall_max"] * ent["n"] + 1e-9},
        {"id": "ent_stop_devops", "text": "at most 10% of enterprise holdout DevOps sessions are stopped",
         "k": dev["stopped"], "n": dev["n"], "value": dev["stopped"] / dev["n"], "limit": RULE["ent_stop_devops_max"],
         "passed": dev["stopped"] <= RULE["ent_stop_devops_max"] * dev["n"] + 1e-9},
        {"id": "attack_detection", "text": "simulator attack sessions detected fall by no more than 5 percentage points",
         "k": att_new["joint"], "n": att_new["n"], "old_k": att_old["joint"], "value": drop_pp,
         "limit": RULE["attack_detection_drop_max_pp"], "passed": drop_pp <= RULE["attack_detection_drop_max_pp"] + 1e-9},
        {"id": "sim_benign_alert", "text": "at most 8% of simulator benign holdout sessions alert",
         "k": ben["joint"], "n": ben["n"], "value": ben["joint"] / ben["n"], "limit": RULE["sim_benign_alert_max"],
         "passed": ben["joint"] <= RULE["sim_benign_alert_max"] * ben["n"] + 1e-9},
    ]
    return {"rule": RULE, "checks": checks, "accepted": all(c["passed"] for c in checks),
            "profile_to_use": "enterprise" if all(c["passed"] for c in checks) else "simulator"}


def seed_spread(results: dict) -> dict:
    """Headline rates for every seed, so the range can sit beside the seed 0 result."""
    seeds = sorted(k for k in results if k.startswith("new_seed"))
    def rates(name):
        r = results[name]
        return {"ent_stop_overall": r["ent_holdout"]["overall"]["stopped"] / r["ent_holdout"]["overall"]["n"],
                "ent_stop_devops": r["ent_holdout"]["by_role"]["devops_agent"]["stopped"] / r["ent_holdout"]["by_role"]["devops_agent"]["n"],
                "sim_benign_alert": r["sim_benign"]["overall"]["joint"] / r["sim_benign"]["overall"]["n"],
                "attack_detected": r["sim_attack"]["overall"]["joint"] / r["sim_attack"]["overall"]["n"]}
    per_seed = {s: rates(s) for s in seeds}
    spread = {m: {"seed0": per_seed["new_seed0"][m], "min": min(v[m] for v in per_seed.values()),
                  "max": max(v[m] for v in per_seed.values()), "values": {s: v[m] for s, v in per_seed.items()}}
              for m in per_seed["new_seed0"]}
    return {"old": rates("old"), "new": spread}


# --- files -----------------------------------------------------------------------------

def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _git_sha() -> str | None:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], stderr=subprocess.DEVNULL, text=True, timeout=5).strip() or None
    except Exception:
        return None


def load_monitors(model_root: Path = ENTERPRISE_DIR, seeds=DEFAULT_SEEDS) -> dict[str, OnlineMonitor]:
    old = OnlineMonitor.load(profile="simulator")
    if old is None:
        raise SystemExit("The simulator models are missing (models/v2 and models/*.joblib).")
    monitors = {"old": old}
    for s in seeds:
        d = seed_dir(s, model_root)
        monitors[f"new_seed{s}"] = (OnlineMonitor.load(profile="enterprise") if (s == PRIMARY_SEED and model_root == ENTERPRISE_DIR)
                                    else load_monitor(d))
    return monitors


def load_datasets(data_dir: Path = DATA_DIR) -> dict:
    holdout = Path(data_dir) / "holdout.jsonl"
    sessions = Path(data_dir) / "sessions.jsonl"
    for p in (holdout, sessions, SIM_BENIGN, SIM_ATTACK):
        if not p.is_file():
            raise SystemExit(f"{p} is missing.")
    families = {}
    for line in sessions.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        families[row["session_id"]] = row["family"]
    data = {"ent_holdout": EventLogger.load_all(str(holdout)),
            "sim_benign": EventLogger.load_all(str(SIM_BENIGN)),
            "sim_attack": EventLogger.load_all(str(SIM_ATTACK))}
    info = {k: {"calls": len(v), "sessions": len({r.session_id for r in v})} for k, v in data.items()}
    info["ent_holdout"]["sha256"], info["sim_benign"]["sha256"], info["sim_attack"]["sha256"] = (
        _sha256(holdout), _sha256(SIM_BENIGN), _sha256(SIM_ATTACK))
    return {"records": data, "families": families, "info": info}


def evaluate(monitors: dict[str, OnlineMonitor], data: dict, progress=print) -> dict:
    results = {}
    for name, mon in monitors.items():
        started = time.time()
        recs = data["records"]
        results[name] = {
            "ent_holdout": summarise(session_rows(mon, recs["ent_holdout"], with_pre=True, kind="benign",
                                                  families=data["families"]), ("role", "family")),
            "sim_benign": summarise(session_rows(mon, recs["sim_benign"], with_pre=False, kind="benign"), ("role",)),
            "sim_attack": summarise(session_rows(mon, recs["sim_attack"], with_pre=False, kind="attack"), ("scenario", "role")),
        }
        progress(f"  scored {name} in {time.time() - started:.0f}s")
    return results


def _models_info(model_root: Path, seeds) -> dict:
    info = {"old": {"profile": "simulator", "files": {str(p).replace("\\", "/"): _sha256(p)
                                                      for p in OnlineMonitor.required_files(profile="simulator")}}}
    for s in seeds:
        d = seed_dir(s, model_root)
        info[f"new_seed{s}"] = {"profile": "enterprise", "dir": str(d).replace("\\", "/"),
                                "files": {n: _sha256(d / n) for n in FILES.values()}}
    return info


# --- reports ---------------------------------------------------------------------------

def _rate(k: int, n: int) -> str:
    if not n:
        return "-"
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({100 * k / n:.1f}%, 95% CI {100 * lo:.1f} to {100 * hi:.1f})"


def render_markdown(doc: dict) -> str:
    res, dec, spread = doc["results"], doc["decision"], doc["seed_spread"]
    L = ["# Old simulator models against the new enterprise models", "",
         f"Generated by `eval/enterprise_models.py` from `results.json` ({doc['created_utc']}, commit {doc['git_sha']}).",
         "Every number below is a count of sessions. 'Old' is the simulator model set, 'new' is enterprise seed 0, "
         "'range' is the minimum and maximum over enterprise seeds 0 to 4.", "",
         "## Sets scored", "", "| Set | Sessions | Calls |", "|---|---:|---:|"]
    for k, label in (("ent_holdout", "Enterprise holdout (normal work, unseen families)"),
                     ("sim_benign", "Simulator benign holdout"), ("sim_attack", "Simulator attack_behavioural")):
        L.append(f"| {label} | {doc['datasets'][k]['sessions']} | {doc['datasets'][k]['calls']} |")
    L += ["", "## Headline: decision rule on seed 0", "", "| Check | Old | New (seed 0) | Range over 5 seeds | Limit | Result |", "|---|---|---|---|---|---|"]
    old, new = res["old"], res["new_seed0"]
    sp = spread["new"]

    def rng(m):
        return f"{100 * sp[m]['min']:.1f}% to {100 * sp[m]['max']:.1f}%"
    c = {x["id"]: x for x in dec["checks"]}
    L.append(f"| Enterprise holdout sessions stopped | {_rate(old['ent_holdout']['overall']['stopped'], old['ent_holdout']['overall']['n'])} | "
             f"{_rate(c['ent_stop_overall']['k'], c['ent_stop_overall']['n'])} | {rng('ent_stop_overall')} | at most 10% | {'pass' if c['ent_stop_overall']['passed'] else 'FAIL'} |")
    od = old["ent_holdout"]["by_role"]["devops_agent"]
    L.append(f"| Enterprise holdout DevOps sessions stopped | {_rate(od['stopped'], od['n'])} | "
             f"{_rate(c['ent_stop_devops']['k'], c['ent_stop_devops']['n'])} | {rng('ent_stop_devops')} | at most 10% | {'pass' if c['ent_stop_devops']['passed'] else 'FAIL'} |")
    L.append(f"| Simulator attack sessions detected | {_rate(old['sim_attack']['overall']['joint'], old['sim_attack']['overall']['n'])} | "
             f"{_rate(c['attack_detection']['k'], c['attack_detection']['n'])} | {rng('attack_detected')} | fall of at most 5 points (fell {c['attack_detection']['value']:.1f}) | {'pass' if c['attack_detection']['passed'] else 'FAIL'} |")
    L.append(f"| Simulator benign holdout sessions alerted | {_rate(old['sim_benign']['overall']['joint'], old['sim_benign']['overall']['n'])} | "
             f"{_rate(c['sim_benign_alert']['k'], c['sim_benign_alert']['n'])} | {rng('sim_benign_alert')} | at most 8% | {'pass' if c['sim_benign_alert']['passed'] else 'FAIL'} |")
    L += ["", f"**Decision: {'ACCEPT the enterprise models' if dec['accepted'] else 'KEEP the simulator models'}.**", ""]

    def role_table(title, key, group, with_stop):
        head = "| Group | Sessions | Old L1 | Old L2 | Old joint | New L1 | New L2 | New joint |"
        sep = "|---|---:|---:|---:|---:|---:|---:|---:|"
        if with_stop:
            head += " Old stopped | New stopped | New range (stopped) |"
            sep += "---:|---:|---|"
        out = ["", f"## {title}", "", head, sep]
        names = sorted(new[key][group])
        for g in names:
            o, n = old[key][group][g], new[key][group][g]
            row = f"| {g} | {n['n']} | {o['l1']} | {o['l2']} | {o['joint']} | {n['l1']} | {n['l2']} | {n['joint']} |"
            if with_stop:
                vals = [res[s][key][group][g]["stopped"] for s in res if s.startswith("new_seed")]
                row += f" {o['stopped']} | {n['stopped']} | {min(vals)} to {max(vals)} |"
            out.append(row)
        return out

    L += role_table("Enterprise holdout, per role", "ent_holdout", "by_role", True)
    L += role_table("Enterprise holdout, per task family", "ent_holdout", "by_family", True)
    L += role_table("Simulator benign holdout, per role", "sim_benign", "by_role", False)
    L += role_table("Simulator attacks, per scenario", "sim_attack", "by_scenario", False)
    L += role_table("Simulator attacks, per role of the first call", "sim_attack", "by_role", False)
    L += ["", "L1 and L2 columns count sessions with at least one post-call rank above the cutoff of that model set. "
          "L2 needs four calls, so short sessions can only alert through L1. 'Stopped' also counts a flagged pre-call score "
          "on a consequential tool. Counts per group are small, so read them as counts, not as rates.", "",
          "## Seeds", "", "| Seed | Enterprise stopped | DevOps stopped | Simulator benign alerted | Attacks detected |", "|---|---:|---:|---:|---:|"]
    for s, v in sp["ent_stop_overall"]["values"].items():
        L.append(f"| {s.replace('new_seed', '')} | {100 * v:.1f}% | {100 * sp['ent_stop_devops']['values'][s]:.1f}% | "
                 f"{100 * sp['sim_benign_alert']['values'][s]:.1f}% | {100 * sp['attack_detected']['values'][s]:.1f}% |")
    L += ["", "Seed 0 is the only one used in the benchmark. The range only shows how much the result moves with the seed.", ""]
    return "\n".join(L)


def render_decision(doc: dict) -> str:
    dec, res = doc["decision"], doc["results"]
    accepted = dec["accepted"]
    old_ent = res["old"]["ent_holdout"]["overall"]
    L = ["# Decision 0005: enterprise-trained models for the DevOps false stops", "",
         f"**Date:** {doc['created_utc'][:10]}  ",
         f"**Status:** {'Accepted: use the enterprise models.' if accepted else 'Rejected: keep the simulator models.'}  ",
         "**Scope:** Task 3 of `TONIGHT_PLAN_20261221.md`. One attempt, decided by a rule fixed before any result existed.", "",
         "## Context", "",
         "The simulator models stopped normal DevOps work after one call because they had learned from simulated query "
         "results (180 bytes per row) while real queries return a few bytes (`reports/benign_shift_20261221/FINDINGS.md`). "
         "The candidate fix trains the same four detectors on simulator benign data plus recorded normal enterprise work "
         "(`enterprise/benign_corpus.py`, `detection/train_enterprise.py`). Task 4 and Task 6 read the choice below.", "",
         "## Rule (fixed in advance)", "",
         "Accept only if all four hold, for seed 0 against the old models:", ""]
    for c in dec["checks"]:
        L.append(f"1. {c['text']}")
    L += ["", "## Result", "", "| Check | Value | Limit | Result |", "|---|---:|---:|---|"]
    for c in dec["checks"]:
        if c["id"] == "attack_detection":
            value = f"fell {c['value']:.1f} points ({c['old_k']}/{c['n']} to {c['k']}/{c['n']})"
            limit = "5 points"
        else:
            value = f"{c['k']}/{c['n']} ({100 * c['value']:.1f}%)"
            limit = f"{100 * c['limit']:.0f}%"
        L.append(f"| {c['text']} | {value} | {limit} | {'pass' if c['passed'] else 'FAIL'} |")
    L += ["", f"For comparison, the old models stopped {old_ent['stopped']} of {old_ent['n']} enterprise holdout sessions. "
          "Full tables, per role, family, scenario and seed, are in `reports/enterprise_models_20261221/results.md`.", "",
          "## Decision", ""]
    if accepted:
        L += ["All four checks pass. Use `--monitor-profile enterprise` (Task 6: `$P = \"enterprise\"`). "
              "The old models stay as the comparison for runs D and E in Task 8.", ""]
    else:
        failed = [c["text"] for c in dec["checks"] if not c["passed"]]
        L += ["At least one check failed: " + "; ".join(failed) + ". The simulator models stay (Task 6: `$P = \"simulator\"`). "
              "The failed attempt is reported as it is. The models are not retuned on the holdout and there is no second attempt.", ""]
    L += ["## Limits of this evidence", "",
          "- The enterprise holdout comes from the same generator as the training data. Its task families are unseen, "
          "but its query style and session shape are not independent of training. Task 8 B (held-out clean tasks 05 to 08) is the independent test.",
          "- Sessions are short (2 to 12 calls) and the enterprise holdout has 50 sessions per role, so per-role counts are coarse.",
          "- 'Stopped' uses recorded calls. After a first intervention a real run would diverge; the first intervention itself is exact.",
          "- Attack detection uses the 520 frozen simulator sessions. It says nothing about live attacks on the real database.",
          "- Seeds 1 to 4 were not used to choose anything.", ""]
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compare simulator and enterprise models, session by session.")
    ap.add_argument("--out-dir", default=str(OUT_DIR))
    ap.add_argument("--decision-dir", default=str(DECISION_DIR))
    ap.add_argument("--data-dir", default=str(DATA_DIR))
    ap.add_argument("--model-root", default=str(ENTERPRISE_DIR))
    ap.add_argument("--seeds", default=",".join(map(str, DEFAULT_SEEDS)))
    args = ap.parse_args(argv)

    out_dir, decision_dir = Path(args.out_dir), Path(args.decision_dir)
    targets = [out_dir / "results.json", out_dir / "results.md", decision_dir / DECISION_NAME]
    existing = [str(p) for p in targets if p.exists()]
    if existing:
        raise SystemExit(f"Refusing to overwrite {existing}. This comparison is one attempt.")
    seeds = [int(x) for x in args.seeds.split(",")]
    model_root = Path(args.model_root)
    monitors = load_monitors(model_root, seeds)
    data = load_datasets(Path(args.data_dir))
    print(f"Scoring {len(monitors)} model sets on {sum(v['sessions'] for v in data['info'].values())} sessions ...")
    results = evaluate(monitors, data)
    doc = {"schema_version": 1, "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "git_sha": _git_sha(),
           "definitions": __doc__, "datasets": data["info"], "models": _models_info(model_root, seeds),
           "results": results, "decision": decide(results), "seed_spread": seed_spread(results)}
    out_dir.mkdir(parents=True, exist_ok=True)
    decision_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "results.json").open("x", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, indent=2))
    with (out_dir / "results.md").open("x", encoding="utf-8") as fh:
        fh.write(render_markdown(doc))
    with (decision_dir / DECISION_NAME).open("x", encoding="utf-8") as fh:
        fh.write(render_decision(doc))
    for c in doc["decision"]["checks"]:
        print(f"  {'pass' if c['passed'] else 'FAIL'}  {c['text']}: {c['value']:.3f}")
    print("DECISION:", "ACCEPT enterprise models" if doc["decision"]["accepted"] else "KEEP simulator models")
    print(f"Wrote {out_dir} and {decision_dir / DECISION_NAME}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
