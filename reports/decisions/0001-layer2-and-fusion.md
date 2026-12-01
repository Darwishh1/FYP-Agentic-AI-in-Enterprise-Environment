# Proposed protocol: Layer 2 and score fusion

Date: 27 October 2026. Status: proposed for discussion before the next model build.

## Evidence and scope

Layer 1 is built and operates in shadow mode. The completed CERT experiment
reports weak overall transfer: role-conditioned PR-AUC 0.220 and malicious-day
detection 13.3% at 6.5% holdout FPR, compared with role-blind PR-AUC 0.275 and
detection 11.8% at 2.8% FPR. These results do not establish a benefit at an equal
false-positive rate. Seeds share one dataset, so their standard deviation is
algorithmic variation rather than uncertainty across independent samples.

The next question is whether ordered history adds detection beyond the existing
per-call features, rolling summaries and policy rules. Layer 2 and fusion should
be separate experimental milestones, with the current Layer 1 implementation
and its results preserved. No live gate changes are part of the first milestone.

## Layer 2 experiment

Proposed files: `detection/sequences.py`, `detection/lstm_autoencoder.py`,
`detection/train_layer2.py`, `detection/evaluate_layer2.py`, and focused tests.
Use a separate optional CPU dependency file rather than adding a deep-learning
installation requirement to every existing rule-engine command.

1. Start on the enterprise simulator's existing benign splits. Derive the same
   18 causal feature definitions from records ordered by session and turn. Never
   use labels, IDs, Layer 3 verdicts or generation timestamps as inputs.
2. Fit normalisation and all learned feature baselines using benign training data
   only. Divide that split by whole sessions for optimisation and early stopping;
   calibration and holdout records cannot choose epochs or model architecture.
3. Predeclare a small CPU LSTM autoencoder: eight-call windows, 32 hidden units,
   16 latent units, batch size 128, maximum 20 epochs, and three model seeds.
   These are initial proposed settings, not claims that this architecture works.
4. Build windows within a single session. Preserve agent changes within it; never
   concatenate unrelated sessions. Prefix windows use a padding mask and score
   only real steps, with at least four observed calls. Report coverage for shorter
   sessions rather than assigning them zero anomaly and calling them normal.
5. Measure reconstruction error without reading future calls. Fit the window
   threshold and a distinct session-maximum threshold on benign calibration data.
   The primary session operating point is a nominal 5% false-positive rate.
6. Reuse the frozen feature path online and offline and test prefix invariance,
   session isolation, mask handling, label independence and score persistence.
7. Keep model artefacts and generated results in distinct Layer 2 paths. Preserve
   every seed, report confidence intervals and observed FPR, and retain misses.

This is initially a post-call detector because rows, bytes and sandbox outcomes
become available after execution. It can inform subsequent actions or session
review; it cannot be credited with preventing the call whose output it reads.

## Controls required before interpreting a result

- Evaluate Layer 1, Layer 2 and Layer 3 separately on identical observed records.
- Include an unordered-window summary baseline and a shuffled-order control.
  An LSTM beating a per-call forest does not by itself demonstrate order learning.
- Report behavioural and rule-targeted scenarios separately, plus session length
  and scoring coverage. A detector learning only long sessions is a limitation.
- Existing scenarios, including B-107, have already guided the design discussion.
  Their results remain development results. Final evaluation requires additional
  attack scenarios written after the Layer 2 design is frozen.
- CERT user-days reset history at midnight. This protocol cannot test a claim
  about multi-day Scenario 2 detection. Cross-day modelling would require a
  separate, explicitly defined chronological user-stream experiment.

## Fusion milestone after Layer 2 is measured

Proposed files: `detection/fusion.py`, an offline ablation runner and focused tests.
Start with a transparent OR of calibrated statistical flags as the baseline.
Do not fit a weighted stacker on the small development attack suite.

Report Layer 1 alone, Layer 2 alone, Layer 3 alone, each relevant pair and all
three. An OR of two individually calibrated 5% flags is not automatically a 5%
combined detector. Any joint statistical threshold must be calibrated on benign
calibration data; its achieved holdout FPR is then measured without adjustment.

Preserve `policy_status` separately from statistical scores. Existing Layer 3
CONTAIN findings must never be diluted by low statistical scores. WARN and ALERT
remain allowed operations under the current gate. Statistical alerts initially
remain advisory; automatic session suspension requires a later enforcement
decision and checkpointed history across process restarts.

The current rule engine alone exceeds the desired 5% session flag rate. A fusion
that includes every non-PASS rule finding cannot fall below that rate. Report the
policy and statistical alert contributions explicitly; do not silently relabel
WARN findings to make a combined false-positive target appear satisfied.

## Acceptance and decisions still needed

The Layer 2 milestone is complete when a reproducible training command, causal
scoring implementation, calibration, controls, tests and an honest evaluation
report exist. Improved detection is an experimental outcome, not an acceptance
condition. Fusion follows that evidence and is evaluated offline before any live
enforcement change. Layers 2 and 4 must not be labelled as working in a demo until
their measured outputs exist.

Confirm this scope and the additional CPU dependency before implementation. The
state schema, gate, Layer 1 feature design and live enforcement stay protected
until a separate integration decision is agreed.
