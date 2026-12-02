"""Rebuild narrative reports from saved evidence without retraining or rescoring.

Run from the repository root: python reports/reconcile_saved_reports.py
Original narratives are archived once. Raw results and model files are never edited.
"""
from pathlib import Path
import hashlib
import json
import shutil

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
AUDIT = REPORTS / "reconciliation_20261110"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def data(rel):
    return json.loads(read(rel))


def table(headers, rows):
    def line(values):
        return "| " + " | ".join(str(v).replace("|", "\\|") for v in values) + " |"
    return "\n".join([line(headers), line(["---"] * len(headers)), *map(line, rows)])


def snapshot(rel):
    dest = AUDIT / "originals" / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        shutil.copy2(ROOT / rel, dest)


def main():
    AUDIT.mkdir(parents=True, exist_ok=True)
    for rel in ["HANDOFF.md", "README.md", "reports/fyp_b_progress_report_1.md",
                "reports/fyp_b_progress_report_2.md", "reports/professor_summary.md"]:
        snapshot(rel)
    sources = ["reports/layer1/results.json", "reports/layer2/results.json",
               "reports/fusion/results.json", "reports/agentdojo/results.json",
               "reports/layer2/cert/results.json"]
    protected = sources + ["detection/features.py", "detection/isolation_forest.py",
        "models/layer1_iforest.joblib", "models/layer2_lstm_ae.joblib", "policy.yaml",
        "logs/benign_train.jsonl", "logs/benign_calib.jsonl", "logs/benign_holdout.jsonl",
        "logs/attack_behavioural.jsonl"]
    hashes = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in protected}
    l2 = data(sources[1])
    fusion = data(sources[2])
    ad = data(sources[3])
    meta = l2["model_meta"]
    findings = []
    for view, result in fusion.items():
        for row in result["ablation_table"]:
            if row["total_strict"] > row["total_anywhere"]:
                findings.append({"source": sources[2], "view": view,
                    "row": row["combination"], "strict": row["total_strict"],
                    "anywhere": row["total_anywhere"],
                    "finding": "Strict exceeds anywhere: alarm definitions differ."})
    for view in ["workday_stream_view", "native_single_task_view"]:
        # Older snapshots may use a shorter native-view key.
        if view not in ad:
            continue
        for row in ad[view]["ablation_table"]:
            if row["attack_strict"] > row["attack_anywhere"]:
                findings.append({"source": sources[3], "view": view,
                    "row": row["detector"], "strict": row["attack_strict"],
                    "anywhere": row["attack_anywhere"],
                    "finding": "Strict exceeds anywhere: alarm definitions differ."})
    corrections = [
        ["Simulator L2 input", "30 features", f"{meta['input_dim']} features (16 base + 5 transition + 8 tool indicators)"],
        ["Training sessions", "850 learning / 150 validation", f"{meta['n_learn_sessions']} learning / {meta['n_val_sessions']} validation"],
        ["Training windows", "10,636 / 1,886", f"{meta['n_learn_windows']:,} / {meta['n_val_windows']:,}"],
        ["Calibration sessions", "500", f"{meta['n_calib_sessions_total']:,} total; {meta['n_calib_sessions_eligible']} L2 eligible"],
        ["Network bridge", "Dropout and learned positional embedding", "Linear + Tanh; fixed window-position one-hot; no dropout in network"],
        ["L2 calibrated score", "Log-squashing", "Empirical CDF rank (not a probability of attack)"],
        ["Three model seeds", "42, 43, 44", ", ".join(str(r['seed']) for r in l2['seed_sweep']['runs'])],
        ["Long-session L2 FPR", "5.71%; length bias eliminated", "14.63% for 26+ calls; bias remains (length-conditioned variant 7.32%)"],
        ["Order control", "Proves chronological reasoning", "Supports order sensitivity; shuffled data are distribution-shifted"],
        ["AgentDojo workday", "5 tasks; 24.4% L2 recall", "4 tasks; saved L2 strict count 37/892 (4.2%), provisional metric"],
        ["CERT q95 detection", "41.2% L1 / 45.2% combined", "12.6% L1 / 6.4% L2 / 12.3% combined malicious user-days"],
        ["Fusion primary", "85% validated detection", "442/520 is a saved development result, not yet a validated consistent-alarm comparison"],
        ["Runtime", "All layers enforce", "L3 enforces; L1/L2 shadow scoring; fusion is offline; L4 unbuilt"],
    ]
    audit = """# Saved-result reconciliation, 10 November 2026

Scope: compare local narrative reports, saved JSON/Markdown outputs and evaluator source.
This is an evidence audit, not a new experiment. No models were retrained, no thresholds
were tuned, and no raw result files were changed. Old narratives are preserved in `originals/`.

## Corrections

""" + table(["Item", "Previous narrative", "Evidence-backed correction"], corrections)
    audit += """

## Evaluation defects still requiring a separate correction and rerun

1. `detection/fusion.py:evaluate_three_layers` and
   `detection/agentdojo/evaluate.py:_evaluate_view` define strict statistical catches
   using the OR of call/window and session thresholds, but their anywhere counts
   use only session flags. Their benign FPR also uses session flags. These are
   different operating points, so strict can exceed anywhere. Do not compare
   these columns as nested sets or describe their recall/FPR pair as one detector.
2. Fused strict attribution gates on a full-session joint flag plus individual-layer
   strict membership. It does not establish that the fused alarm itself fired on
   the malicious call. A later cover call can supply the joint session flag.
   Recompute one causal per-call alarm mask per configuration, using identical
   rules on benign and attack records; derive strict and anywhere from that mask.
3. Layer 3's fusion anywhere map is built from its strict set, omitting cover-only
   CONTAIN events. Use all calls for anywhere and only malicious calls for strict.
4. AgentDojo's native split hashes trace IDs, whereas the design calls for task-group
   separation. Check underlying task overlap across model runs before claiming
   unseen-task generalisation. Workday streams reuse source tasks and are not
   independent real workdays. Attack cover records also have policy flags cleared;
   replay policy consistently on all records for a fair comparison.
5. Saved simulator reports are development evidence. The design's separate final
   fresh-benign/attack stage is not established by these files. Post-freeze labels
   alone do not prove chronology or a one-shot final evaluation.

The machine-readable audit enumerates strict-greater-than-anywhere rows rather
than silently changing their values. Saved JSON is the authority for what was
recorded, not proof that the experiment was methodologically valid.

## Document status

The two Markdown progress reports and professor summary are reconciled source drafts.
Existing `FYP_B_Progress_Report_1/2.docx` and `.pdf`, plus the old figure PNGs,
are historical exports and contain superseded claims. Do not submit them as current.
Regenerate exports after the evaluation definitions and results are corrected.
The build tracker is also historical; the current handoff takes precedence.
"""
    (AUDIT / "audit.md").write_text(audit, encoding="utf-8")
    (AUDIT / "audit.json").write_text(json.dumps({"date": "2026-11-10",
        "scope": "saved evidence reconciliation; no evaluation rerun",
        "source_sha256": hashes, "metric_definition_findings": findings,
        "corrections": corrections}, indent=2), encoding="utf-8")

    notice = """> Reconciled source draft, 10 November 2026. This document uses the saved local
> evidence, with limitations below. Previous Word/PDF exports are superseded.
> Evaluation counts are recorded development results, not new measurements.

"""
    original1 = (AUDIT / "originals/reports/fyp_b_progress_report_1.md").read_text(encoding="utf-8")
    # Preserve the existing architecture discussion, replace the empirical section.
    pr1 = original1.split("## 3. Empirical Evaluation", 1)[0]
    pr1 = pr1.replace("---\n", "---\n\n" + notice, 1)
    pr1 += """## 3. Reconciled evaluation and interpretation

The saved Layer 1 report below uses session-level detection including cover-only
flags. Its Layer 3 counts include non-blocking findings; they are not containment
rates. Do not mix these counts with the different strict-attribution operating
points in the fusion report. The latter require the correction described in
`reconciliation_20261110/audit.md` before making a fair recall/FPR comparison.

""" + read("reports/layer1/results.md").replace("# Layer 1 evaluation", "### Saved Layer 1 evaluation", 1)
    pr1 += """

### Current contribution and next milestone

The enforcement gate, deterministic rules, structured logging, review queue and
shadow anomaly scoring are implemented. The simulator establishes controlled
behaviour, not production security effectiveness. Layer 2 now exists; Layer 4 is
the next implementation milestone after evaluation accounting is corrected.
No historical test count is asserted as a current verification result here.
"""
    (REPORTS / "fyp_b_progress_report_1.md").write_text(pr1, encoding="utf-8")

    pr2 = """# Agentic AI Security Monitor
## Layer 2 and three-layer evaluation: reconciled evidence
*Progress Report 2 of 4 | Final Year Project (FYP-B)*

**Mahmoud Ashraf Mahmoud**  
Computer Engineering (AI Honours), UCSI University  
Academic Supervisor: Prof Chow Li Sze

""" + notice + """## 1. Implemented architecture

Layer 2 is implemented in `detection/sequences.py` and
`detection/lstm_autoencoder.py`. The saved simulator model metadata records:

""" + table(["Property", "Recorded value"], [
        ["Window / minimum calls", f"{meta['window_size']} / {meta['min_calls']}"],
        ["Feature mode / dimension", f"{meta['feature_mode']} / {meta['input_dim']}"],
        ["Learning / validation sessions", f"{meta['n_learn_sessions']} / {meta['n_val_sessions']}"],
        ["Learning / validation windows", f"{meta['n_learn_windows']} / {meta['n_val_windows']}"],
        ["Calibration total / eligible sessions", f"{meta['n_calib_sessions_total']} / {meta['n_calib_sessions_eligible']}"],
        ["Hidden / latent dimensions", f"{meta['hidden_dim']} / {meta['latent_dim']}"],
        ["Canonical seed / epochs run", f"{meta['seed']} / {meta['epochs_ran']}"],
    ]) + """

The current network uses a one-layer LSTM encoder, Linear(32,16) plus Tanh
bottleneck, and a decoder receiving the repeated latent vector concatenated with
an 8-dimensional fixed positional one-hot. The decoder is LSTM(24,32) followed
by Linear(32,29). There is no dropout or learned positional embedding in this
implementation. The 29-dimensional input comprises 16 non-lifetime base features,
5 transition features and 8 tool indicators including the unknown-tool slot.

Causal windows are left padded. The mask excludes padded slots from reconstruction
loss; the encoder processes zero-filled padded positions. Scores are calibrated
with empirical CDF ranks, not log-squashing and not probabilities of maliciousness.
Cold-start prefixes below four calls remain unscored by L2. Statistical fusion
falls back to L1 where L2 is unavailable. L3 policy decisions remain separate.

L2 scoring is visible in the live demo as shadow telemetry. Offline fusion is
implemented; it is not a pre-execution blocking policy. Some behavioural inputs
depend on execution outcomes, so current-call post-outcome scores cannot prevent
that same call. No fresh latency measurement is claimed in this revision.

## 2. Interpretation and limits

- L2 flags 54/985 eligible benign sessions (5.48%), or 54/1000 total sessions
  (5.40%). These denominators explain the two legitimate FPR values.
- Long-session false alarms remain: 14.63% for 26+ calls versus 2.19% for
  eligible sessions in the 1-10 bucket. Removing lifetime features did not
  eliminate length bias. The length-conditioned variant is separate from the
  primary detector and must not use a future final session length online.
- The saved L2 behavioural strict count is 240/320. The controls support order
  sensitivity, but shuffling also changes the input distribution and does not
  prove semantic understanding or universal generalisation.
- Fusion and AgentDojo strict/anywhere counts use inconsistent alarm definitions.
  The tables below preserve recorded outputs for traceability, with all affected
  recall/FPR comparisons provisional. In particular, 442/520 (85.0%) is a saved
  fusion result, not a validated headline performance claim.
- CERT is human activity telemetry, not agent telemetry. Its weak overall results
  are a limitation: at q95, L1 catches 12.6%, L2 6.4%, and joint fusion 12.3% of
  malicious user-days. Fusion does not improve this overall measure.
- AgentDojo results are replay of published traces, not new end-to-end attacks
  prevented by the monitor. Native evaluation here uses 892 hijack-succeeded
  traces; it is not detection over all 2,800 attacked traces. Splitting and
  per-call label validity need checking before generalisation claims.

See `reconciliation_20261110/audit.md` for exact discrepancies and evaluator fixes.

## 3. Saved Layer 2 evaluation

""" + read("reports/layer2/results.md") + """

## 4. Saved fusion evaluation (provisional accounting)

Do not interpret strict and anywhere as nested sets until a shared causal alarm
definition is implemented. Do not treat the saved pass flags as independent validation.

""" + read("reports/fusion/results.md") + """

## 5. Saved AgentDojo evaluation (provisional accounting)

These are separately fitted benchmark models. Workday streams are constructed
from four tasks; repeated source traces reduce independence. The following saved
metadata supplies the actual model list, rather than the older narrative list.

""" + read("reports/agentdojo/results.md") + """

## 6. Saved CERT evaluation

""" + read("reports/layer2/cert/results.md") + """

## 7. Progress Report 3 scope

First correct and rerun evaluation accounting using frozen models and a source
manifest. Then implement the semantic judge described in
`decisions/0003-layer4-semantic-judge.md`. Its proposed inputs include the trusted
user request, the exact proposed tool arguments, and available prior evidence.
Missing context must produce an uncertain decision, not invented intent.
Layer 4 has not been built or evaluated; no detection gain is claimed for it.
"""
    (REPORTS / "fyp_b_progress_report_2.md").write_text(pr2, encoding="utf-8")
    summary = """# Supervisor summary, reconciled 10 November 2026

Layers 1, 2 and 3 are implemented. The live demo shows L1/L2 shadow scores;
L3 enforces policy. Offline fusion and replay evaluations exist. Layer 4 is designed
but not implemented. The old handoff, figures and Word/PDF exports are historical.

The saved simulator L2 model has 29 input features, an 8-call window and a 16-value
latent representation. It was fitted on 1,275 learning and 225 validation sessions,
with 1,000 calibration sessions (967 L2 eligible). The model seed is 0.

On saved benign holdout data, L2 flags 54/985 eligible sessions (5.48%). Long-session
FPR is still 14.63% for 26+ calls. Order controls support sensitivity to sequence
order, not proof of semantic understanding. On CERT, q95 malicious-day recall is
12.6% for L1, 6.4% for L2 and 12.3% for fusion: transfer remains weak.

**Evaluation blocker:** fusion and AgentDojo strict catches can exceed anywhere
catches because those columns use different alarm definitions. The saved 85.0%
fusion recall must not be presented as validated at the accompanying FPR until
both are recomputed from identical causal alarm masks. AgentDojo is offline replay
with constructed workdays, not an end-to-end prevention experiment.

Next: fix evaluation accounting, freeze the corrected baseline, then implement
Layer 4 in shadow mode. Compare full judging with a selective route that includes
normal-looking consequential actions; relying only on anomaly flags would miss
the known semantic blind spots. No Layer 4 improvement is claimed yet.

Sources: `layer2/results.json`, `fusion/results.json`, `agentdojo/results.json`,
`layer2/cert/results.json`; details and SHA-256 manifest in
`reconciliation_20261110/audit.md` and `audit.json`.
"""
    (REPORTS / "professor_summary.md").write_text(summary, encoding="utf-8")
    for path, expected in hashes.items():
        assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == expected, path
    print(f"Reconciled 3 narrative drafts; {len(findings)} incompatible count rows recorded.")
    print("Protected model, policy, corpus and raw JSON hashes unchanged.")


if __name__ == "__main__":
    main()
