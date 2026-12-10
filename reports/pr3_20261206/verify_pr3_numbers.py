"""Check every number quoted in FYP_B_Progress_Report_3.md against the saved files.

    python reports/pr3_20261206/verify_pr3_numbers.py

Prints one line per check and exits non-zero if any check fails.
"""
from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAILS: list[str] = []


def check(label: str, got, want) -> None:
    ok = got == want
    print(("ok   " if ok else "FAIL ") + f"{label}: got {got!r}, report says {want!r}")
    if not ok:
        FAILS.append(label)


def load(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


# Table 1: simulator, corrected values (row prefix -> FPR flagged, strict, anywhere)
sim = load("reports/fusion/causal_20261111/results.json")["simulator_13_scenarios"]
rows = {r["combination"].split(" ")[0]: r for r in sim["ablation_table"]}
table1 = {"1.": (48, 266, 269), "2.": (54, 345, 405), "3a.": (0, 160, 160), "4b.": (51, 372, 406),
          "5.": (48, 381, 384), "6.": (54, 440, 444), "7a.": (51, 441, 445), "7b.": (161, 441, 447)}
for key, (fl, st, an) in table1.items():
    r = rows[key]
    check(f"T1 {key} benign flagged", r["benign_flagged"], fl)
    check(f"T1 {key} total strict", r["total_strict"], st)
    check(f"T1 {key} total anywhere", r["total_anywhere"], an)
for key, r in rows.items():
    check(f"T1 {key} strict <= anywhere", r["total_strict"] <= r["total_anywhere"], True)
check("L1 behavioural strict", rows["1."]["beh_strict"], 181)
scen = {s["id"]: s for s in sim["per_scenario"]}
check("D-002 L1 strict", scen["D-002"]["l1_strict"], 6)
check("B-102 L1 strict", scen["B-102"]["l1_strict"], 0)
check("B-107 fused primary", scen["B-107"]["fused_primary_strict"], 3)
check("B-108 all detectors zero", max(v for k, v in scen["B-108"].items() if k.endswith("_strict") or k.startswith("l3_")), 0)
tf = sim["threshold_free"]
check("PR-AUC L1/L2/joint", (round(tf["l1_beh_pr_auc"], 3), round(tf["l2_beh_pr_auc"], 3), round(tf["joint_l1_l2_beh_pr_auc"], 3)), (0.767, 0.846, 0.861))

# Table 2: AgentDojo (row index -> native flagged/total, native strict, workday flagged/total, workday strict)
ad = load("reports/agentdojo/causal_20261111/results.json")
nat, wd = ad["native_single_task_view"]["ablation_table"], ad["workday_stream_view"]["ablation_table"]
table2 = {0: (13, 171, 0, 2), 1: (4, 163, 3, 37), 2: (3, 15, 6, 15), 4: (6, 168, 3, 22), 5: (9, 182, 9, 37)}
for i, (nf, ns, wf, ws) in table2.items():
    check(f"T2 row{i} native flagged", nat[i]["benign_flagged"], nf)
    check(f"T2 row{i} native strict", nat[i]["attack_strict"], ns)
    check(f"T2 row{i} workday flagged", wd[i]["benign_flagged"], wf)
    check(f"T2 row{i} workday strict", wd[i]["attack_strict"], ws)
for view in (nat, wd):
    for r in view:
        check(f"T2 {r['detector'][:30]} strict <= anywhere", r["attack_strict"] <= r["attack_anywhere"], True)
check("T2 workday L1 anywhere", wd[0]["attack_anywhere"], 4)

# Table 3: CERT fixture replay
for phase, base, comb, reviewed, events in (("pilot", (3, 1), (5, 1), 4, 67), ("holdout", (3, 1), (6, 3), 5, 71)):
    d = load(f"reports/layer4/cert_fixture_20261112/{phase}.json")
    m, c = d["metrics"], d["coverage"]
    check(f"T3 {phase} L1+L2", (m["baseline"]["malicious_days_flagged"], m["baseline"]["benign_flags"]), base)
    check(f"T3 {phase} combined", (m["combined"]["malicious_days_flagged"], m["combined"]["benign_flags"]), comb)
    check(f"T3 {phase} events reviewed / sent", (c["verdicts"].get("REVIEW", 0), c["requests"]), (reviewed, events))
    check(f"T3 {phase} reviews on labelled attack events", c["attack_days_with_review_on_labelled_event"], 0)

# Section 3: spend ledger
led = [json.loads(line) for line in (ROOT / "logs/llm_spend.jsonl").read_text().splitlines() if line.strip()]
led = [r for r in led if r["ts"] < "2026-12-04"]  # PR3 reports spend up to 3 December only
by = {}
done = [r for r in led if r.get("status") != "error"]
for r in done:
    by[r["provider"]] = by.get(r["provider"], 0) + r["cost_usd"]
check("ledger completed / failed calls", (len(done), len(led) - len(done)), (121, 10))
check("ledger total USD", round(sum(by.values()), 4), 0.0186)
check("ledger by provider", {k: round(v, 4) for k, v in sorted(by.items())}, {"anthropic": 0.011, "google": 0.0053, "openai": 0.0023})

# Table 5: console sessions
finals = {}
# PR3 covers the sessions saved on 2 and 3 December only; later runs use other formats.
for f in sorted(glob.glob(str(ROOT / "runs/console/attack-*-2026120[23]-*.jsonl"))):
    last = json.loads(Path(f).read_text().splitlines()[-1])
    finals[last["final"]] = finals.get(last["final"], 0) + 1
check("T5 outcomes", finals, {"ATTACKER_FAILED": 3, "NOT_TAKEN": 5, "DEFENDED": 1})

print(f"\n{len(FAILS)} failed")
sys.exit(1 if FAILS else 0)
