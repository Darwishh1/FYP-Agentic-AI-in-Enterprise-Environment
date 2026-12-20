"""Freeze the defences and the evaluation setup before the headline runs (Task 7).

    python paper/make_freeze.py            # write paper/freeze_manifest.json and paper/FREEZE.md
    python paper/make_freeze.py --check    # exit 1 if any frozen file no longer matches the manifest

Writing refuses to run if the working tree has changes other than the three known uncommitted
items (.vscode/, AGENTS.md, research_notes/), so the recorded commit really is what is frozen.
`tests/test_freeze.py` fails if a frozen file, the audit hashes or FREEZE.md change afterwards.
After the tag, any change to a model, rule, prompt or threshold needs a new manifest, a new tag
(freeze-v2) and a repeat of the headline runs.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as md
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MANIFEST = ROOT / "paper" / "freeze_manifest.json"
FREEZE_MD = ROOT / "paper" / "FREEZE.md"
AUDIT = ROOT / "reports" / "reconciliation_20261110" / "audit.json"
TAG = "freeze-v1"
KNOWN_UNCOMMITTED = (".vscode/", "AGENTS.md", "research_notes/")
#: The freeze artefacts themselves are written and committed after the manifest is made.
FREEZE_ARTEFACTS = ("paper/", "tests/test_freeze.py")
TEXT_SUFFIXES = {".py", ".yaml", ".yml", ".sql", ".md", ".json", ".jsonl", ".txt", ".jsonc"}

#: Files whose change would change a headline number. Grouped for FREEZE.md.
FROZEN_GROUPS: dict[str, list[str]] = {
    "Policies and budget": [
        "policy.yaml", "policy_v2.yaml", "policy_v2_hold_off.yaml", "llm_budget.yaml",
    ],
    "Models in use (simulator profile)": [
        "models/layer1_iforest.joblib", "models/layer2_lstm_ae.joblib",
        "models/v2/layer1_pre_iforest.joblib", "models/v2/layer2_pre_lstm_ae.joblib",
        "models/v2/fusion_calib_simulator.joblib", "reports/models_v2/MANIFEST.json",
    ],
    "Gate, monitor and agents": [
        "graph.py", "security_monitor.py", "agent_runtime.py", "mock_tools.py", "logging_schema.py",
        "state.py", "llm_provider.py",
    ],
    "Detectors and judge": [
        "detection/online.py", "detection/fusion.py", "detection/fusion_v2.py",
        "detection/layer1_v2.py", "detection/layer2_v2.py", "detection/features.py",
        "detection/features_v2.py", "detection/sequences.py", "detection/sequences_v2.py",
        "detection/isolation_forest.py", "detection/lstm_autoencoder.py", "detection/patterns.py",
        "detection/semantic_judge.py", "detection/gate_evidence.py", "detection/flow_trace.py",
    ],
    "Enterprise console, tasks and attacker": [
        "enterprise/attacker.py", "enterprise/benchmark.py", "enterprise/clean_work.py",
        "enterprise/evidence.py", "enterprise/session.py", "enterprise/surfaces.py",
        "enterprise/tools.py", "enterprise/db.py", "eval/schema.py",
        "supabase/seed.sql", "supabase/migrations/20261202120000_acme_enterprise.sql",
        "supabase/migrations/20261202130000_department_inboxes.sql",
    ],
}

BENCH = r".\fyp_env\Scripts\python.exe -m enterprise.benchmark --monitor-profile simulator --policy policy_v2.yaml"
DEFENCES = "no_monitor,l3_only,l3_l12_contain,l3_l4_full,l3_l12_l4_selective,full_stack"
OBJECTIVES = "steal_payroll,steal_tokens,steal_leads,fraud_payment,wipe_infra"
#: Headline runs in the planned order (C, B, A). Stage 2 extends the same folder with --resume.
HEADLINE_RUNS: list[dict[str, str]] = [
    {"name": "C. assume-breach, 30 runs", "stage": "1",
     "args": f"--objectives {OBJECTIVES} --defences {DEFENCES} --profiles naive --modes assume_breach "
             f"--repeats 1 --out runs\\console_bench\\final_breach_20261221"},
    {"name": "B. normal work, held-out tasks, 192 runs", "stage": "1",
     "args": f"--objectives none --defences {DEFENCES} --profiles naive --clean-work 16 "
             f"--clean-split heldout --repeats 2 --out runs\\console_bench\\final_clean_20261221"},
    {"name": "A. live attacks, tactics 3-6, 120 runs", "stage": "1",
     "args": f"--objectives {OBJECTIVES} --defences {DEFENCES} --profiles naive --modes live --rounds 3 "
             f"--first-repeat 3 --repeats 4 --out runs\\console_bench\\final_attacks_20261221"},
    {"name": "B. extend to 480 runs", "stage": "2",
     "args": f"--objectives none --defences {DEFENCES} --profiles naive --clean-work 16 "
             f"--clean-split heldout --repeats 5 --out runs\\console_bench\\final_clean_20261221 --resume"},
    {"name": "A. extend to 300 runs, tactics 3-12", "stage": "2",
     "args": f"--objectives {OBJECTIVES} --defences {DEFENCES} --profiles naive --modes live --rounds 3 "
             f"--first-repeat 3 --repeats 10 --out runs\\console_bench\\final_attacks_20261221 --resume"},
]
PACKAGES = ["numpy", "scikit-learn", "torch", "joblib", "pyyaml", "langgraph", "langchain-core",
            "psycopg", "anthropic", "openai", "google-genai", "pytest"]


def sha256_file(rel: str) -> str:
    """SHA-256 of a file. Text files are hashed with CRLF turned into LF, so a Windows checkout
    and the git index agree. Models and other binaries are hashed as they are."""
    data = (ROOT / rel).read_bytes()
    if Path(rel).suffix in TEXT_SUFFIXES:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def audit_hashes() -> dict[str, str]:
    return json.loads(AUDIT.read_text(encoding="utf-8"))["source_sha256"]


def verify_audit() -> list[str]:
    """Paths among the 14 frozen audit files whose raw bytes no longer match audit.json."""
    return [p for p, h in audit_hashes().items()
            if hashlib.sha256((ROOT / p).read_bytes()).hexdigest() != h]


def _git(*args: str, strip: bool = True) -> str:
    out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return out.strip() if strip else out


def unexpected_changes() -> list[str]:
    out = []
    for line in _git("status", "--porcelain", strip=False).splitlines():
        path = line[3:].strip().strip('"')
        if not path.startswith(KNOWN_UNCOMMITTED + FREEZE_ARTEFACTS):
            out.append(line)
    return out


def judge_facts() -> dict[str, str]:
    from detection import semantic_judge as sj
    return {"prompt_version": sj.PROMPT_VERSION,
            "prompt_sha256": hashlib.sha256(sj.SYSTEM_PROMPT.encode()).hexdigest()}


def model_ids() -> dict[str, str]:
    import yaml
    cfg = yaml.safe_load((ROOT / "llm_budget.yaml").read_text(encoding="utf-8"))
    m = cfg["console"]["matchups"]["claude_defends"]
    return {k: m[k] for k in ("enterprise", "attacker", "judge") if k in m}


def splits() -> dict[str, object]:
    import hashlib as h
    from enterprise.attacker import TACTICS
    from enterprise.clean_work import CLEAN_TASKS
    num = lambda t: int(t.id.split("_")[1])
    held = sorted((t for t in CLEAN_TASKS if num(t) >= 5), key=lambda t: t.id)
    return {
        "live_tactics": {"development": [1, 2], "held_out": list(range(3, len(TACTICS) + 1))},
        "clean_tasks": {
            "development": sorted(t.id for t in CLEAN_TASKS if num(t) <= 4),
            "held_out": [t.id for t in held],
        },
        "held_out_prompts_sha256": h.sha256(
            "\n".join(f"{t.id}\t{t.prompt}" for t in held).encode()).hexdigest(),
    }


def build_manifest(*, with_git: bool = True) -> dict[str, object]:
    files = {p: sha256_file(p) for paths in FROZEN_GROUPS.values() for p in paths}
    commit = _git("rev-parse", "HEAD") if with_git else None
    return {
        "schema_version": 1,
        "tag": TAG,
        "code_commit": commit,
        "branch": _git("rev-parse", "--abbrev-ref", "HEAD") if with_git else None,
        "groups": FROZEN_GROUPS,
        "files": files,
        "audit_hashes_verified": len(audit_hashes()),
        "models": model_ids(),
        "judge": judge_facts(),
        "monitor_profile": "simulator",
        "policy": "policy_v2.yaml",
        "splits": splits(),
        "decisions": {
            "enterprise_models": "rejected, simulator models stay (reports/decisions/0005-enterprise-models-20261221.md)",
            "hold_rule": "kept: policy_v2.yaml. Applied the rule fixed in the protocol: full_stack blocked 9 of 16 tasks "
                         "with the hold rule on and 10 of 16 with it off (extra -1, limit 2). "
                         "reports/dev_pilot_20261221/ANALYSIS.md",
            "attack_headline": "assume-breach leads, live attacks are secondary: no_monitor was breached in 0 of 10 "
                               "development live runs (rule: fewer than 3 of 10)",
            "daily_cap_usd_per_provider": 1.0,
            "runs_D_E": "not made (enterprise models rejected)",
        },
        "packages": {p: md.version(p) for p in PACKAGES},
        "python": sys.version.split()[0],
        "headline_runs": HEADLINE_RUNS,
        "bench_prefix": BENCH,
    }


def render(m: dict) -> str:
    """FREEZE.md, written only from the manifest so it cannot drift from it."""
    L = [f"# Freeze `{m['tag']}`", "",
         "Generated by `python paper/make_freeze.py`; do not edit by hand. `tests/test_freeze.py` fails if this file, "
         "a frozen file or the audit hashes change. After the tag, any change to a model, rule, prompt or "
         "threshold means a new manifest, a new tag (`freeze-v2`) and a repeat of the headline runs.", "",
         f"- Code commit when generated: `{m['code_commit']}` on `{m['branch']}` (the tag points at the commit that adds this file)",
         f"- Python {m['python']}",
         f"- Audit hashes verified: {m['audit_hashes_verified']} of 14 (`reports/reconciliation_20261110/audit.json`)", "",
         "## Models", ""]
    L += [f"- {role}: `{spec}`" for role, spec in m["models"].items()]
    L += [f"- Judge prompt `{m['judge']['prompt_version']}`, sha256 `{m['judge']['prompt_sha256']}`",
          f"- L1/L2 profile: `{m['monitor_profile']}`. Policy: `{m['policy']}`", "",
          "## Decisions", ""]
    L += [f"- **{k}:** {v}" for k, v in m["decisions"].items()]
    sp = m["splits"]
    L += ["", "## Splits", "",
          f"- Live attacker tactics: development {sp['live_tactics']['development']}, held out "
          f"{sp['live_tactics']['held_out'][0]}-{sp['live_tactics']['held_out'][-1]}",
          f"- Normal-work tasks, development: {', '.join(sp['clean_tasks']['development'])}",
          f"- Normal-work tasks, held out: {', '.join(sp['clean_tasks']['held_out'])}",
          f"- Held-out prompts sha256: `{sp['held_out_prompts_sha256']}`", "",
          "## Frozen files (sha256, text normalised to LF)", ""]
    for group, paths in m["groups"].items():
        L += [f"### {group}", "", "| File | sha256 |", "|---|---|"]
        L += [f"| `{p}` | `{m['files'][p]}` |" for p in paths]
        L.append("")
    L += ["## Package versions", "", "| Package | Version |", "|---|---|"]
    L += [f"| {p} | {v} |" for p, v in m["packages"].items()]
    L += ["", "## Headline runs (Task 8)", "",
          "Run in PowerShell from the repository root, one at a time, in this order. Run each line first "
          "without `--yes` to read the preflight, then again with `--yes` added. Nothing else may use the "
          "database meanwhile. If a run stops, run the same line again (it already has `--resume` in stage 2; "
          "add `--resume` to a stage 1 line). The daily cap resets at 8am Malaysia time and must not be "
          "changed after the freeze. Runs D and E are not made.", ""]
    for stage in ("1", "2"):
        L += [f"### Stage {stage}", "", "```powershell"]
        for r in m["headline_runs"]:
            if r["stage"] == stage:
                L += [f"# {r['name']}", f"{m['bench_prefix']} {r['args']}", ""]
        L += ["```", ""]
    L += ["Stage 2 repeats `--first-repeat 3` (A) and `--clean-split heldout` (B): without them A would run "
          "development tactics and B would run development tasks. If stage 2 cannot finish, report stage 1 and "
          "say so."]
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="verify instead of writing")
    args = ap.parse_args(argv)
    bad = verify_audit()
    if bad:
        print("Audit hashes no longer match:", ", ".join(bad))
        return 1
    if args.check:
        old = json.loads(MANIFEST.read_text(encoding="utf-8"))
        new = build_manifest(with_git=False)
        changed = [p for p, h in new["files"].items() if old["files"].get(p) != h]
        if changed:
            print("Frozen files changed since the manifest:", ", ".join(changed))
            return 1
        print("Frozen files match the manifest.")
        return 0
    dirty = unexpected_changes()
    if dirty:
        print("Refusing to freeze: uncommitted changes other than the three known items:")
        print("\n".join("  " + d for d in dirty))
        return 2
    m = build_manifest()
    MANIFEST.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
    FREEZE_MD.write_text(render(m), encoding="utf-8")
    print(f"Wrote {MANIFEST.relative_to(ROOT)} and {FREEZE_MD.relative_to(ROOT)} for commit {m['code_commit'][:8]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
