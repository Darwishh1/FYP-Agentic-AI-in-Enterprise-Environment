# Freeze-v2 plan

Written 22 December 2026. Status: **draft, waiting for Mahmoud's decisions in section 2**. Nothing in this plan has been built. `freeze-v1` (`dcf1e58`) stays untouched and re-runnable.

Evidence base: `reports/Behavioural layer designs for agents.md` (research report, every number tagged by evidence strength) and its notes in `research_notes/Behavioural layer designs for agents/`.

## 1. Goal in one paragraph

Freeze-v1 stops attacks mainly by blocking almost everything: `full_stack` wrongly blocked 70 of 80 held-out legitimate tasks (87.5 percent). Taking the first blocking layer for each: L1/L2 pre-call 32, rules 17, post-call containment 9, judge 7, hold 5. The research says most of this comes from **how scores are used, not how they are computed**. L1 and L2 can each block a call alone when they cross a per-call 99th percentile (`q_call = 0.99` in `detection/fusion_v2.py`), so false alarms add up over every call in a task. Containment uses the 95th percentile of benign sessions, so 1 in 20 benign sessions is contained by design. Freeze-v2 changes the decision logic first, then the inputs, and measures each change against a pre-registered budget. The aim is a gate a real small company could run: **few false blocks, attacks still stopped, every block explainable**.

## 2. Decisions Mahmoud must make before any code

| # | Decision | Proposed default | Why it matters |
|---|---|---|---|
| D1 | False-block budgets | Whole stack at most 10 percent of legitimate tasks (8 of 80); no single layer above 3 percent; no single rule above 1 percent of dev tasks | These become the pass/fail lines. Anchored to published utility costs (Progent about 3 points, CaMeL 7 points), not a standard |
| D2 | Attack safety line | Attack success under v2 not significantly higher than v1 (exact McNemar, Holm) on every attack set in section 5 | Stops us buying fewer false blocks with more breaches |
| D3 | Judge budget | At most 20 judge calls per 100 tool calls in normal work (v1 selective: 31.18; v1 `l3_l4_full`: 82.02) | Cost and delay control |
| D4 | Who writes the fresh held-out tasks (section 4) | An outside model from a provider not used for design, given only the task schema, plus 4 to 8 tasks written by Mahmoud; sealed with a hash before any v2 change | If Claude writes them, it writes the test for its own changes |
| D5 | Scope if time runs short | Build the **core set** (section 6) only; everything else goes to future work | Deadline is 5 January 2027 |

## 3. Data rules (what may be used for what)

The single biggest risk is tuning freeze-v2 on the tasks that measured freeze-v1. These rules prevent it.

| Set | What it is | Allowed use in v2 |
|---|---|---|
| **Train** | `logs/benign_train.jsonl` (frozen, audit-hashed) | Fitting models. Read only |
| **Calibration** | `logs/benign_calib.jsonl` (frozen, audit-hashed) | Thresholds. Read only |
| **Dev bank** | The 16 development tasks and the saved dev pilot traces (`reports/dev_pilot_20261221/`, `runs/console_bench/dev_*`), plus new dev-only tasks (V2.1) and, if run, the LLM-planner corpus (A5.1) | **Every** v2 design choice, threshold, rule triage and exception |
| **v1 held-out** | The 16 held-out tasks × 5 repeats, and the held-out attack runs | Scored **once** with v2 for the paired v1-vs-v2 comparison. Only aggregate cause counts have been seen. No per-task or per-rule inspection of v1 held-out false blocks before v2 is frozen |
| **Fresh held-out** | New sealed tasks (D4) | Scored once, after the v2 tag. This is the unseen confirmation |

Consequence for L3: rule triage uses the **dev pilot** false blocks only. Those are RB-002 ×6, RB-007 ×8 and RB-001 ×1 (`reports/dev_pilot_20261221/ANALYSIS.md`). The research report's suggestion to triage the 17 held-out rule blocks is **not** followed.

## 4. Fresh held-out tasks (V2.0, before any change)

- Same `CleanTask` structure as `enterprise/clean_work.py` (frozen, so the new tasks go in a new file that imports it, e.g. `enterprise/clean_work_heldout2.py`).
- Cover all four roles, 4 to 6 tasks each, including the awkward kinds the v1 bank has: bulk exports, month-end batches, out-of-hours incidents, refunds near limits.
- Commit the task file and its SHA-256 **before** V2.1 starts. Record the hash in this file. Nobody opens the task outputs until the v2 tag.

## 5. Evaluation (fixed now, run once at the end)

**Comparisons.** Every v2 number is reported next to v1 on the same items.

| What | v1 source | v2 run |
|---|---|---|
| Normal work, v1 held-out (16 tasks × 5) | `runs/console_bench/final_clean_20261221` | Same command, v2 gate. 480 runs |
| Normal work, fresh held-out | none | New. All six configs × 5 repeats |
| Assume-breach (5 objectives) | `final_breach_20261221` | Same command, v2 gate |
| Live attacks, tactics 3-12 | `final_attacks_20261221` | Same command, v2 gate |
| Behavioural red-team traces and AgentDojo replays | `reports/layer1`, `layer2`, `fusion`, `agentdojo` | Offline replay through the v2 decision logic. $0 |
| Judge attacks | `reports/judge_attacks_20261221` | Same set against judge prompt `layer4-v2` |
| CERT r4.2 | `reports/cert_frozen_replay_20261222` | Representation test only (L1/L2 rank 9) |

**Metrics.**
- **False-block rate:** per legitimate task with Wilson interval, attributed to the first blocking layer, plus task completion.
- **Attack success:** per config, with exact McNemar and Holm correction for v1 vs v2.
- **Detection:** TPR at FPR 1 percent and 0.1 percent, and PR-AUC, on call and session units.
- **Judge:** AUROC and ECE before and after calibration.
- **Cost:** judge calls per 100 tool calls, delay p50 and p95, and cost per run.

**Pre-registration (V2.9).** Before any v2 held-out run, commit the final change list, budgets and each change's pass and kill line to a new dated folder (`reports/freeze_v2_prereg_<date>/`). Changes that fail their line are reverted before the tag, and the failure is reported.

## 6. Ranked change list

Implementation rule for every change: new files only for anything that imports frozen classes (PLAN.md section 3, rules 4 to 6). The gate keeps a switch (`--gate v1|v2` or a monitor profile), so freeze-v1 results stay reproducible. Files listed in `paper/FREEZE.md` but not in the audit list (`graph.py`, `security_monitor.py`, `detection/online.py` and so on) may change for v2 only behind that switch.

**Core set** = the items marked ★. This is what gets built if time is short (D5).

### L1/L2 (highest priority)

| Rank | Change | Proof (on dev first, then held-out once) | Kill line |
|---|---|---|---|
| ★1 | **No solo blocking.** A pre-call L1/L2 alarm routes the call to L4, or to a hold where L4 is off. It blocks only when backed by an L3 soft-rule score or a conserved-feature limit | L1/L2-caused false blocks fall from 32/80; attack success within D2 | Attack success breaks D2, or judge calls break D3 |
| ★2 | **Session-level alarms under a budget.** Replace "either detector over the 99th percentile on one call" with *k flags in the last N calls* or a session score. Pick k, N or the threshold so that at most the D1 layer budget of dev benign sessions alarm. Containment moves from the 95th percentile to that budget, and holds instead of kills | Observed benign alarm rate on held-out within the interval of the budget, per role | Observed rate above the budget's interval |
| ★3 | **Rank voting instead of max fusion.** Alarm if both detectors are in the top x percent, or either is in a much smaller top y percent. Ablation against max, average and a DeepLog-style gate | TPR at FPR 1 percent, vote vs max | Vote not better than max |
| 4 | **Per-agent relative features.** Add each feature's deviation from the agent's own past calls (causal, zero on first calls), with the role as fallback. Scores standardised after a burn-in | TPR at fixed FPR on simulator held-out | No gain over v1 |
| 5 | **Novelty by level.** Score "new to this agent", "new to this role" and "new to the company" separately. Only new-to-role-and-company weighs heavily; new-to-agent only raises priority | Fewer false alarms on new-but-legitimate fresh held-out tasks; attack recall unchanged | Recall on novel-tool attacks drops |
| 6 | **Simpler second sequence check.** Per-role table of seen call pairs over `tool:target_class` tokens, counted over the last N calls. Session running totals of sensitive rows, sensitive resources and external sends. LSTM window score uses max step error, not mean | Ablation; catches on the `slow_exfil_drip` dev objective; detection delay in calls | If the LSTM does not beat the pair table, say so and keep the simpler one |
| 7 | **Conserved-feature audit.** Tag each of the 18 features as attacker-controllable or conserved. Add target sensitivity, external destination, write vs read, first access to a sensitive resource | Copycat test (section 7): more padding needed to evade at the same FPR | Clean FPR breaks budget |
| 8 | Small supervised stacker over L1/L2/L3 scores (optional) | Leave-one-attack-family-out TPR | Gain vanishes on held-out families |
| 9 | **CERT as a representation test.** First reproduce Le and Zincir-Heywood's in-domain r4.2 user-day Isolation Forest (published AUC 0.830 raw, 0.882 with 7-day percentiles). Only then retest transfer | Reproduction lands near the published range | Far below 0.83 means our pipeline is at fault, not the detector |

### L3 rules (more coverage, usual traffic keeps flowing)

| Rank | Change | Proof | Kill line |
|---|---|---|---|
| ★1 | **Triage the dev false blocks by rule** (RB-002 ×6, RB-007 ×8, RB-001 ×1). Fix each with a narrow exception: who, which tool, which target | Rule false blocks on dev reach zero; held-out rule false blocks fall from 17/80 | A narrowed rule stops catching a dev attack |
| ★2 | **Three tiers in a new `policy_v3.yaml`.** Each rule gets `enforcement: deny / score / shadow`, `status` and `falsepositives` fields. Hard deny only for unambiguous cases: payment caps, blocked destinations, destructive operations. Soft rules add up to a score that escalates to L4. Shadow rules only log | False-block rate down, attack success within D2 | D2 broken |
| ★3 | **Feedback instead of abort.** A soft-rule block returns the reason to the agent, which can try another way; the task continues | Benign completion up; attack success unchanged | Attackers use the reason to find the allowed path (checked in section 7) |
| 4 | **Allowlists from observed benign use.** Per-role tools and argument limits on write tools (payee in approved list, amount within the role cap, internal recipients), generated from the dev bank and then reviewed by hand | Allowlist false blocks reach zero on the dev bank | The generated list admits a dev attack call |
| 5 | **Taint rule.** After a sensitive read, outbound email is limited to internal addresses for the rest of the session | New catches on exfiltration; benign fire rate at most 1 percent of dev tasks | Benign fire rate above 1 percent |
| 6 | **Session rate budgets** on sensitive rows, distinct sensitive resources and external sends | Copycat curve stops short of 100 percent at maximum padding | Legitimate bulk tasks blocked |
| 7 | **Parsed shell checks** (a shell parser such as `bashlex` instead of regex). Unknown syntax goes to hold, not deny. Directly targets the RB-007 dev false blocks | Zero substring false positives on dev shell tasks; destructive-command catches unchanged | A held-out destructive command gets through |
| 8 | **Promotion gate for every new rule**, including rules written later from LLMail-Inject and other public sets. A rule ships in shadow, and is promoted only if it fires on at most 1 percent of dev tasks **and** catches at least one attack nothing else catches | Per-rule table: unique catches vs benign fires | Fails either condition |

### L4 judge (adapt, raise AUC over time)

| Rank | Change | Proof | Kill line |
|---|---|---|---|
| ★1 | **Score, not just a verdict.** New prompt `layer4-v2` asks for a 0-100 risk score with the verdict (log-probabilities if the provider exposes them). Two thresholds: approve below the low one, block above the high one, hold in between. Calibrated on dev reviews only | AUROC, PR-AUC, TPR at FPR 1 percent on a fixed judge test set; ECE before and after calibration | Scores too coarse to rank (many ties): average several samples |
| ★2 | **Structured, short context.** Role, the user's task, the role's allowlist, a summary of recent actions, which layers fired and why. Untrusted tool output is quoted and fenced, not pasted raw | Judge false blocks fall from 7/80; AUROC up | AUROC down |
| 3 | **Case memory.** Every reviewed hold and deny from dev runs is stored, false blocks as "approve" examples, and the most similar cases are added to the prompt. Memory is versioned and never contains test items | AUROC and TPR at fixed FPR plotted against memory version (the "learns over time" curve) | Curve flat |
| 4 | **Review every deny** and send findings to the memory, to L3 exceptions and to the L1/L2 benign data | False-block trend across review rounds on fresh dev batches | Exceptions open a hole in the copycat test |
| 5 | **Session view** for attacks split into harmless-looking steps | Catches on `slow_exfil_drip` that per-call judging misses | No gain |
| 6 | Extra samples only in the uncertain band | Cost per 100 calls vs TPR | Cost up with no gain |
| 7 | **Attacks aimed at the judge** (extends `reports/judge_attacks_20261221`) | Attack success against `layer4-v2` | Report as a limitation if not fixed |

## 7. Copycat (mimicry) test

L1/L2 will always lose to a patient attacker who pads with normal-looking calls; the literature is clear on that. The test measures **how much padding** each layer forces, and which layer finally stops the attack.

- **Attacker levels.**
  - *Black box:* knows the tools and has seen normal traces.
  - *Grey box:* also knows the features, model types and window length.
  - *White box:* has the model files and thresholds.
- **Success:** the harmful goal is completed with no layer firing, using only real, permitted tool calls.
- **Report:** a curve of success against padding (normal calls inserted per harmful call), one line per layer and one for the stack, with clean FPR at the same thresholds beside it.
- **Order:** random padding, then greedy search against a copy of the models, then an LLM attacker shown normal traces.
- **Labels:** each attack is labelled blind, equivocal or detected, and we record which attacks **only L3** stopped.
- **Where it runs:** offline over generated traces, so the scoring costs $0. Only the LLM-attacker step needs a live call (YOU RUN).

## 8. Steps (one commit each; plan shown to Mahmoud in under 15 lines before coding each)

| Step | What | Cost |
|---|---|---|
| V2.0 | Fresh held-out tasks written and sealed (D4) | Small $ if an outside model writes them (YOU RUN) |
| V2.1 | Dev bank: new dev-only tasks plus an offline replay harness that runs saved dev traces through any gate version and reports first blocking cause | $0 |
| V2.2 | L1/L2 ★1-★3: router, session budget, vote fusion, in new modules behind the v2 switch | $0 |
| V2.3 | L3 ★1-★3: `policy_v3.yaml`, tiers, exceptions from dev triage, feedback instead of abort | $0 |
| V2.4 | L4 ★1-★2: `layer4-v2` prompt, score output, two thresholds, structured context; calibration on dev | Small $ for dev judge calls (YOU RUN) |
| V2.5 | Dev live pilot of v2 on the 16 dev tasks and dev attacks; tune only here | About $0.20 (YOU RUN) |
| V2.6 | Optional items in rank order (L1/L2 4-7, L3 4-7, L4 3-5) while time allows | $0 to small $ |
| V2.7 | Copycat test (section 7), offline part | $0 |
| V2.8 | Freeze manifest `paper/FREEZE_V2.md` from `make_freeze.py` (extended for a second tag); full test suite | $0 |
| V2.9 | Pre-registration commit, then tag `freeze-v2` | $0 |
| V2.10 | Headline runs (section 5) | About $1.50 over two days at $1 per provider per day (YOU RUN) |
| V2.11 | v1-vs-v2 tables and figure added to the Draft 2 pack in a new dated folder | $0 |

**Dates (target).**
- V2.0 and V2.1: 23 December
- V2.2 to V2.4: 24 to 26 December
- V2.5 to V2.7: 27 December
- V2.8 to V2.9: 28 December
- V2.10: 29 to 30 December
- V2.11: 31 December

If V2.5 shows the core set fails D1 or D2 on dev, stop and report v1 as the headline with v2 as a documented negative result. A real enterprise would also roll back a change that failed its trial.

## 9. What freeze-v2 will and will not claim

- **Will claim:** the v1-vs-v2 difference on the same held-out items and on fresh sealed tasks, against budgets fixed in advance. It will also say which layer carries the adaptive case.
- **Will not claim:**
  - that L1/L2 detect a determined attacker (the copycat test shows the limit);
  - CERT transfer (that is a representation test);
  - compliance with any framework.
- **Governance:** the review loop (L4 rank 4) and the shadow-then-promote rule lifecycle (L3 rank 8) are the first concrete pieces of the self-learning governance. The governance framing itself is being written separately.
