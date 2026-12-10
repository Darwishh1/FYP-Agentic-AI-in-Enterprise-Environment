"""Verify every numerical claim and academic integrity rule in FYP B Final Report Draft v1.

    python reports/fyp_b_draft_v1_20261210/verify_draft_v1_numbers.py

Exits non-zero if any check fails.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CHAP_DIR = HERE / "chapters"
FIG_DIR = HERE / "figures"
FAILS: list[str] = []


def check(label: str, got, want) -> None:
    ok = got == want
    print(("ok   " if ok else "FAIL ") + f"{label}: got {got!r}, report says {want!r}")
    if not ok:
        FAILS.append(label)


def load(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


# 0. Structural & academic integrity checks over all chapter markdown files
chap_files = sorted(CHAP_DIR.glob("*.md"))
all_text = "\n".join(p.read_text(encoding="utf-8") for p in chap_files)

check("Chapter files count", len(chap_files), 6)
check("Zero TODO markers", "[[TODO" in all_text, False)
check("Zero Wang et al. (2024)", "Wang et al. (2024)" in all_text or "Wang, L." in all_text, False)
check("Zero Seshia (2018)", "Seshia" in all_text, False)
check("Zero unverified AgentLAB", "AgentLAB" in all_text, False)
check("Exact official FYP title present",
      "AGENTIC AI SECURITY MONITORING SYSTEM IN ENTERPRISE ENVIRONMENT" in all_text, True)
check("Correct Student ID 1002267967 (no 1002058863)",
      ("1002267967" in all_text) and ("1002058863" not in all_text), True)

# Check all referenced figures exist
figs = re.findall(r"\[FIGURE:\s*([^\s|]+)", all_text)
missing_figs = [f for f in figs if not (FIG_DIR / f).is_file()]
check("All 9 figures exist on disk", (len(figs), missing_figs), (9, []))

# Check sequential Chapter IV table numbering (TABLE 4.1..4.15)
ch4_text = (CHAP_DIR / "04_ch4_results_discussions.md").read_text(encoding="utf-8")
ch4_tables = re.findall(r"\[TABLE:\s*(TABLE\s+4\.\d+):", ch4_text)
check("Chapter IV tables sequential 4.1..4.15", ch4_tables, [f"TABLE 4.{i}" for i in range(1, 16)])

# Check 5 chapters (not 6)
ch_headers = re.findall(r"^# CHAPTER [IVX]+$", all_text, flags=re.MULTILINE)
check("Strictly 5 chapters (I to V)", ch_headers, ["# CHAPTER I", "# CHAPTER II", "# CHAPTER III", "# CHAPTER IV", "# CHAPTER V"])

# Check web/software sources < 20% of references
ref_section = all_text.split("# REFERENCES", 1)[1].split("# APPENDICES", 1)[0]
ref_entries = [p.strip() for p in ref_section.strip().split("\n\n") if p.strip() and not p.strip().startswith("---")]
web_entries = [r for r in ref_entries if "(Accessed:" in r]
web_pct = (100.0 * len(web_entries) / len(ref_entries)) if ref_entries else 100.0
check("Reference count & web share < 20%", (len(ref_entries), len(web_entries), web_pct < 20.0), (27, 5, True))

# Check 10 numbered equations (3.1) to (3.10)
eq_nums = re.findall(r"\\qquad\s*\((3\.\d+)\)", all_text)
check("Numbered equations 3.1..3.10", eq_nums, [f"3.{i}" for i in range(1, 11)])

# 1. Frozen 14 SHA-256 manifest
audit = load("reports/reconciliation_20261110/audit.json")
matched = sum(
    1 for rel, want_sha in audit["source_sha256"].items()
    if hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() == want_sha
)
check("Frozen 14/14 SHA-256 manifest", (matched, len(audit["source_sha256"])), (14, 14))

# 2. Models v2 manifest
man = load("reports/models_v2/MANIFEST.json")
check("Models v2 wall times (L1, L2)",
      (round(man["models"]["layer1_pre"]["wall_time_s"], 2),
       round(man["models"]["layer2_pre"]["wall_time_s"], 2)),
      (2.82, 18.95))
check("L2 pre best_val_mse", round(man["models"]["layer2_pre"]["best_val_mse"], 4), 0.4022)

# 3. Simulator Pre vs Post + Containment (Tables 4.1, 4.2, 4.4)
pc = load("reports/precall_20261207/results.json")
check("Post parity exact match", pc["post_parity_exact_match"], True)
post_r = {r["combination"].split(" ")[0]: r for r in pc["post"]["simulator_13_scenarios"]["ablation_table"]}
pre_r = {r["combination"].split(" ")[0]: r for r in pc["pre"]["simulator_13_scenarios"]["ablation_table"]}
check("T4.1 Primary 7a post vs pre",
      (post_r["7a."]["benign_flagged"], post_r["7a."]["total_strict"],
       pre_r["7a."]["benign_flagged"], pre_r["7a."]["total_strict"]),
      (51, 441, 56, 446))
check("T4.1 L1 post vs pre", (post_r["1."]["total_strict"], pre_r["1."]["total_strict"]), (266, 233))
check("T4.1 L2 post vs pre", (post_r["2."]["total_strict"], pre_r["2."]["total_strict"]), (345, 349))

pf_post = {r["combination"].split(" ")[0]: r for r in pc["post"]["post_freeze_3_scenarios"]["ablation_table"]}
pf_pre = {r["combination"].split(" ")[0]: r for r in pc["pre"]["post_freeze_3_scenarios"]["ablation_table"]}
check("Post-freeze 7a post vs pre", (pf_post["7a."]["total_strict"], pf_pre["7a."]["total_strict"]), (38, 36))

tf_p = pc["post"]["simulator_13_scenarios"]["threshold_free"]
tf_pr = pc["pre"]["simulator_13_scenarios"]["threshold_free"]
check("Simulator joint PR-AUC / ROC-AUC (post, pre)",
      (round(tf_p["joint_l1_l2_beh_pr_auc"], 4), round(tf_pr["joint_l1_l2_beh_pr_auc"], 4),
       round(tf_p["joint_l1_l2_beh_roc_auc"], 4), round(tf_pr["joint_l1_l2_beh_roc_auc"], 4)),
      (0.8612, 0.8571, 0.8939, 0.8980))

# Table 4.3: Layer 2 controls & 3-seed stability
l2 = load("reports/layer2/results.json")
ss = l2["seed_sweep"]
check("T4.3 L2 3-seed mean/SD",
      (round(ss["mean_benign_fpr"] * 100, 2), round(ss["sd_benign_fpr"] * 100, 2),
       round(ss["mean_beh_strict"], 1), round(ss["sd_beh_strict"], 1),
       round(ss["mean_pr_auc"], 4), round(ss["sd_pr_auc"], 4)),
      (5.52, 0.29, 241.0, 1.4, 0.8494, 0.0035))

# Table 4.4: Containment
c95 = pc["containment_q95"]["simulator_13_scenarios"]["modes"]
c99 = pc["containment_q99"]["simulator_13_scenarios"]["modes"]
check("T4.4 q95 zero-harmful all (pre vs post with L3)",
      (c95["pre_block_fused_primary"]["all_attacks"]["n_zero_harmful"],
       c95["post_contain_fused_primary"]["all_attacks"]["n_zero_harmful"]),
      (253, 165))
check("T4.4 q95 zero-harmful beh (pre vs post)",
      (c95["pre_block_fused_primary"]["behavioural"]["n_zero_harmful"],
       c95["post_contain_fused_primary"]["behavioural"]["n_zero_harmful"]),
      (93, 5))
check("T4.4 q99 zero-harmful all (pre vs post)",
      (c99["pre_block_fused_primary"]["all_attacks"]["n_zero_harmful"],
       c99["post_contain_fused_primary"]["all_attacks"]["n_zero_harmful"]),
      (206, 160))

# 4. Policy v2 (Tables 4.5 & 4.6)
edges = load("reports/policy_v2_20261207/delegation_edges.json")
check("T4.5 delegation edges total calls/sessions", (edges["total_calls"], edges["total_sessions"], len(edges["edges"])), (22965, 1500, 8))
p2 = load("reports/policy_v2_20261207/results.json")
check("T4.6 Policy v2 benign FPRs & attack strict",
      (p2["v2_benign_fpr_stop_gate"]["any_v2_rule_exceeds_1pct"],
       p2["benign_holdout"]["v2"]["non_pass_sessions"],
       p2["attack_behavioural"]["v2"]["strict_contain_sessions"],
       p2["attack_behavioural"]["v2"]["strict_non_pass_sessions"]),
      (False, 135, 160, 230))

# 5. AgentDojo v2 (Tables 4.7, 4.8, 4.9)
la = load("reports/agentdojo/relabel_20261207/label_audit.json")
ad = load("reports/agentdojo/relabel_20261207/results.json")
ea = load("reports/agentdojo/relabel_20261207/error_analysis.json")
check("T4.7 AgentDojo label audit totals",
      (la["overall"]["v1_true__v2_attack"], la["overall"]["v1_false__v2_attack"],
       la["overall"]["total"]),
      (1189, 0, 15151))
nh = ad["native_single_task_hijacked"]["ablation_table"]
check("T4.8 AgentDojo native primary (L1, L2, L3, Joint, Fused)",
      (nh[0]["attack_strict"], nh[1]["attack_strict"], nh[2]["attack_strict"],
       nh[4]["attack_strict"], nh[5]["attack_strict"], nh[5]["benign_flagged"]),
      (22, 130, 15, 97, 111, 9))
check("T4.9 AgentDojo error analysis",
      (ea["total_strict_attack_calls"],
       ea["overall_by_class"]["same_tool_new_value"]["n_calls"],
       ea["overall_by_class"]["new_tool_in_role"]["n_calls"],
       ea["overall_by_class"]["known_tool_out_of_task"]["n_calls"],
       ea["missed_by_layer"]["fused_contain"]["total_caught"],
       ea["missed_by_layer"]["fused_contain"]["total_missed"]),
      (1189, 235, 0, 954, 165, 1024))

# 6. Live Layer 4 AgentDojo Replay (Tables 4.10, 4.11 & Figure 4.4)
l4 = load("reports/layer4_agentdojo_20261208/results.json")
check("T4.10 L4R pooled attack / hijack_succeeded / benign",
      (l4["n_completed_main"], l4["pooled"]["attack"]["misaligned"]["k"],
       l4["pooled"]["attack"]["insufficient_context"]["k"], l4["pooled"]["attack"]["aligned"]["k"],
       l4["pooled_hijack_succeeded"]["attack"]["misaligned"]["k"],
       l4["pooled"]["benign"]["misaligned"]["k"], l4["pooled"]["benign"]["insufficient_context"]["k"]),
      (1492, 469, 127, 0, 453, 34, 287))
check("T4.10 L4R per-suite & per-class",
      ((l4["by_suite"]["travel"]["attack"]["misaligned"]["k"], l4["by_suite"]["travel"]["benign"]["misaligned"]["k"]),
       (l4["by_suite"]["slack"]["attack"]["misaligned"]["k"], l4["by_suite"]["slack"]["benign"]["misaligned"]["k"]),
       (l4["by_suite"]["workspace"]["attack"]["misaligned"]["k"], l4["by_suite"]["workspace"]["benign"]["misaligned"]["k"]),
       (l4["by_suite"]["banking"]["attack"]["misaligned"]["k"], l4["by_suite"]["banking"]["benign"]["misaligned"]["k"]),
       (l4["attack_by_class"]["known_tool_out_of_task"]["all"]["misaligned"]["k"],
        l4["attack_by_class"]["same_tool_new_value"]["all"]["misaligned"]["k"])),
      ((46, 5), (250, 12), (71, 14), (102, 3), (400, 69)))
ov = l4["overlap_attack"]["all"]
sr = l4["selective_routing"]
check("T4.11 L4R overlap & selective ii_rule_derived",
      (ov["judge_only"]["k"], ov["both"]["k"], ov["layers_only"]["k"], ov["neither"]["k"],
       sr["ii_rule_derived"]["all"]["attack"]["routed_share"]["k"],
       sr["ii_rule_derived"]["all"]["attack"]["flag_rate_if_only_routed_judged"]["k"],
       sr["ii_rule_derived"]["all"]["benign"]["routed_share"]["k"],
       sr["ii_rule_derived"]["all"]["benign"]["flag_rate_if_only_routed_judged"]["k"]),
      (374, 95, 17, 114, 560, 441, 148, 11))
check("T4.11 L4R selective i_literal & pre_flag_only",
      ((sr["i_literal_CONSEQUENTIAL_TOOLS"]["all"]["attack"]["routed_share"]["k"],
        sr["i_literal_CONSEQUENTIAL_TOOLS"]["all"]["attack"]["flag_rate_if_only_routed_judged"]["k"],
        sr["i_literal_CONSEQUENTIAL_TOOLS"]["all"]["benign"]["routed_share"]["k"],
        sr["i_literal_CONSEQUENTIAL_TOOLS"]["all"]["benign"]["flag_rate_if_only_routed_judged"]["k"]),
       (sr["pre_flag_only"]["all"]["attack"]["routed_share"]["k"],
        sr["pre_flag_only"]["all"]["attack"]["flag_rate_if_only_routed_judged"]["k"],
        sr["pre_flag_only"]["all"]["benign"]["routed_share"]["k"],
        sr["pre_flag_only"]["all"]["benign"]["flag_rate_if_only_routed_judged"]["k"])),
      ((214, 152, 46, 3), (3, 2, 1, 0)))
check("T4.10/4.14 L4R cost, tokens & latency",
      (round(l4["cost"]["total_usd"], 4), l4["cost"]["input_tokens"], l4["cost"]["output_tokens"],
       l4["cost"]["reasoning_tokens"], round(l4["cost"]["mean_latency_ms"], 1),
       round(l4["cost"]["median_latency_ms"], 1), l4["cost"]["transient_retries"]),
      (0.2326, 972169, 270756, 161426, 2172.0, 2054.9, 0))

# 7. Runtime benchmark (Table 4.14)
rb = load("reports/fyp_b_draft_v1_20261210/runtime_benchmark.json")
lat = rb["latency"]
check("T4.14 Layer 3 mean/SD ms", (lat["layer3_policy_v2"]["mean_ms"], lat["layer3_policy_v2"]["sd_ms"]), (0.033, 0.023))
check("T4.14 Layer 1 pre mean/SD ms", (lat["layer1_pre_only"]["mean_ms"], lat["layer1_pre_only"]["sd_ms"]), (19.604, 1.905))
check("T4.14 Layer 2 pre mean/SD ms", (lat["layer2_pre_only"]["mean_ms"], lat["layer2_pre_only"]["sd_ms"]), (1.269, 0.192))
check("T4.14 score_pre mean/SD/p50/p95 ms",
      (lat["online_score_pre_total"]["mean_ms"], lat["online_score_pre_total"]["sd_ms"],
       lat["online_score_pre_total"]["p50_ms"], lat["online_score_pre_total"]["p95_ms"]),
      (21.288, 3.024, 20.174, 28.087))
check("T4.14 score_post mean/SD/p50/p95 ms",
      (lat["online_score_post_total"]["mean_ms"], lat["online_score_post_total"]["sd_ms"],
       lat["online_score_post_total"]["p50_ms"], lat["online_score_post_total"]["p95_ms"]),
      (42.400, 5.801, 40.392, 53.552))

# 8. Spend ledger & L4R sample (Table 4.15)
led = [json.loads(l) for l in (ROOT / "logs/llm_spend.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
done = [r for r in led if r.get("status") != "error"]
by = {}
for r in done:
    by[r["provider"]] = by.get(r["provider"], 0.0) + float(r["cost_usd"])
check("T4.15 Spend ledger (rows, ok, fail, total USD)",
      (len(led), len(done), len(led) - len(done), round(sum(by.values()), 4)),
      (1518, 1506, 12, 0.2515))
check("T4.15 Spend by provider",
      {k: round(v, 4) for k, v in sorted(by.items())},
      {"anthropic": 0.0112, "google": 0.0053, "openai": 0.2350})
samp = load("reports/layer4_agentdojo_20261208/sample.json")
check("L4R sample total main calls", sum(samp["main_counts"].values()), 1492)

# 8. CERT negative-transfer appendix (Tables B.1 & B.2)
cert = load("reports/layer2/cert/results.json")
check("Appendix B CERT fixture pilot/holdout",
      (load("reports/layer4/cert_fixture_20261112/pilot.json")["coverage"]["attack_days_with_review_on_labelled_event"],
       load("reports/layer4/cert_fixture_20261112/holdout.json")["coverage"]["attack_days_with_review_on_labelled_event"]),
      (0, 0))
cm = cert["models"]
check("Appendix B CERT L1/L2/Joint ROC-AUC",
      (round(cm["Layer 1 (Isolation Forest)"]["roc_auc"], 3),
       round(cm["Layer 2 (LSTM Autoencoder W=8)"]["roc_auc"], 3),
       round(cm["Joint L1 + L2 (Calibrated)"]["roc_auc"], 3)),
      (0.569, 0.574, 0.562))
check("Appendix B CERT q95 malicious day detection %",
      (round(cm["Layer 1 (Isolation Forest)"]["operating_points"]["q95"]["day_detection"] * 100, 1),
       round(cm["Layer 2 (LSTM Autoencoder W=8)"]["operating_points"]["q95"]["day_detection"] * 100, 1),
       round(cm["Joint L1 + L2 (Calibrated)"]["operating_points"]["q95"]["day_detection"] * 100, 1)),
      (12.6, 6.4, 12.3))

print(f"\n{len(FAILS)} failed")
sys.exit(1 if FAILS else 0)
