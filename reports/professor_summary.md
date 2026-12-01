# Supervisor summary, reconciled 10 November 2026

For the later Layer 4 implementation and CERT replay, see the
[12 November supervisor update](layer4/cert_fixture_20261112/professor_summary.md).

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
