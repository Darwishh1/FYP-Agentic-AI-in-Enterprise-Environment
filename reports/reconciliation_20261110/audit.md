# Saved-result reconciliation, 10 November 2026

Scope: compare local narrative reports, saved JSON/Markdown outputs and evaluator source.
This is an evidence audit, not a new experiment. No models were retrained, no thresholds
were tuned, and no raw result files were changed. Old narratives are preserved in `originals/`.

## Corrections

| Item | Previous narrative | Evidence-backed correction |
| --- | --- | --- |
| Simulator L2 input | 30 features | 29 features (16 base + 5 transition + 8 tool indicators) |
| Training sessions | 850 learning / 150 validation | 1275 learning / 225 validation |
| Training windows | 10,636 / 1,886 | 15,382 / 3,085 |
| Calibration sessions | 500 | 1,000 total; 967 L2 eligible |
| Network bridge | Dropout and learned positional embedding | Linear + Tanh; fixed window-position one-hot; no dropout in network |
| L2 calibrated score | Log-squashing | Empirical CDF rank (not a probability of attack) |
| Three model seeds | 42, 43, 44 | 0, 1, 2 |
| Long-session L2 FPR | 5.71%; length bias eliminated | 14.63% for 26+ calls; bias remains (length-conditioned variant 7.32%) |
| Order control | Proves chronological reasoning | Supports order sensitivity; shuffled data are distribution-shifted |
| AgentDojo workday | 5 tasks; 24.4% L2 recall | 4 tasks; saved L2 strict count 37/892 (4.2%), provisional metric |
| CERT q95 detection | 41.2% L1 / 45.2% combined | 12.6% L1 / 6.4% L2 / 12.3% combined malicious user-days |
| Fusion primary | 85% validated detection | 442/520 is a saved development result, not yet a validated consistent-alarm comparison |
| Runtime | All layers enforce | L3 enforces; L1/L2 shadow scoring; fusion is offline; L4 unbuilt |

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
