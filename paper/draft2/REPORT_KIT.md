# Draft 2.0 report kit

How to use this file: open a new Claude chat and attach four files:
- this kit;
- `paper/draft2/HANDOFF_DRAFT2.md`, which holds the writing rules and headline numbers;
- `paper/draft2/ch4_frozen_evaluation.md`, the new Chapter IV section, already drafted;
- your Draft 1 (`reports/fyp_b_draft_v1_20261210/FYP_B_Final_Report_Draft_v1.docx`, or the chapter files in `reports/fyp_b_draft_v1_20261210/chapters/`).

Then work one chapter at a time. Every number must come from a file listed in Part C.

---

## Guiding idea: governance throughout, realism as the goal

The project's end goal is a realistic enterprise on a small scale. Every part is governed as a real company would govern it: the limits, the security controls, the four layers and the agents. Governance is therefore not future work or an add-on. It is a thread through every chapter, and the next stage of the build adds to it from what the evaluation found.

Governance controls that already exist and must be described as governance in the report:

| Control | What it governs | Where |
|---|---|---|
| Least-privilege roles and database grants | What each agent may touch | `supabase/migrations/`, Ch III 3.2 |
| Layer 3 policy rules | Which actions are allowed, held or blocked; auditable and versioned | `policy_v2.yaml`, Ch III 3.3 |
| Human review inbox | Held actions wait for a person and never run on their own | `review_queue.py`, dashboard "Governance" panel |
| Hold rule (`L4-HOLD`) | An uncertain judge verdict goes to a human, not to automatic approval | `reports/dev_pilot_20261221/ANALYSIS.md` |
| Spend limits | USD 1 per provider per day, checked before every call | `llm_budget.yaml`, `logs/llm_spend.jsonl` |
| Change control | Any change to a model, rule, prompt or threshold needs a new frozen version and a rerun | `paper/FREEZE.md`, tag `freeze-v1` |
| Audit trail | Every call, verdict and score recorded | `logs/`, `runs/console/`, Ch III 3.2 telemetry schema |

The next stage, governance that learns, is what the evaluation found that it needs:
- false blocks on DevOps and payment work;
- the behavioural baselines that did not transfer;
- attacks that only the judge stopped.

It will propose rule changes and judge examples from attacks and from false blocks. A human approves each change, and each approved round becomes a new frozen version (v1 → v2 → v3). In Draft 2.0, write it as the designed next stage that follows from the evidence, with the existing controls above as its base.

---

## Part A. What is left in the whole project

### A1. The report (now, before 5 January 2027)
| # | Item | State |
|---|---|---|
| 1 | Chapter IV: add the frozen held-out evaluation | Drafted: `paper/draft2/ch4_frozen_evaluation.md` |
| 2 | Chapter IV: correct the Draft 1 sentences that are now wrong | List in `reports/draft2_data_20261221/DRAFT2_NOTES.md` |
| 3 | Chapter III: add the freeze, defence configurations, console benchmark protocol, statistics, judge-attack and CERT-replay methods | To write (Part B) |
| 4 | Chapter V: rewrite the conclusion to answer each objective with the held-out evidence | To write |
| 5 | Chapter I: tighten objectives so each maps to a result; update scope | Small edits |
| 6 | Chapter II: add sources for human-written attack data and insider datasets | Small additions; catalogue in `reports/Real attack sources for agent testing.md` |
| 7 | Abstract, figures, tables, references, appendices | Redo at the end |
| 8 | Word formatting and PDF (UCSI rules) | Last step |
| 9 | Supervisor feedback | Get it by about 3 January |

### A2. Experiments (after the report, in your order)
| # | Item | State | Cost |
|---|---|---|---|
| 1 | LLMail-Inject replay: real human-written attacks from Microsoft's competition fed through the email channel | Data downloaded and verified (`data/external/llmail_inject/`); sample rule agreed; code not written | Live model calls |
| 2 | CERT r5.2: an unseen CERT release for the behavioural layers | Not downloaded (11 GB; 22 GB free on C:) | $0 |
| 3 | Workday simulation: agents email each other during a normal day and a real attack arrives unannounced | Designed, not built | Live model calls |
| 4 | Governance that learns from attacks and from false blocks, in rounds (v1 → v2 → v3, a new freeze tag each round), built on the existing controls in the guiding-idea table. Core to the project, not optional | Designed, not built; no research yet | Mostly $0 |
| 5 | More compliant ("phishable") agent model so attacks reach the layers | Idea; needs a new freeze tag | Live |

### A3. Open items from PLAN.md that will be reported as limitations, not done
- The remaining paired database sessions (29 pairs, 58 sessions) were not run.
- Enterprise-trained L1/L2 models were rejected, so the DevOps false-block problem is not fixed.
- The judge does not see earlier tool results (T4), and no retrained judge was made.
- No blind attacks were written by someone who has not seen the detectors.
- Malay and Arabic rules were not written.
- The telemetry question from 21 December is unresolved.

---

## Part B. Chapter by chapter: keep, change, add

### Front matter
- **Abstract:** rewrite last, 200 to 300 words. It must include the held-out result: the judge configurations stopped every assume-breach attack, but the gate blocked 32.5 to 87.5 percent of legitimate work.
- **Abbreviations:** add ASR (attack success rate), CERT, McNemar, Holm, Wilson, AUC, and the configuration names if used.

### Chapter I. Introduction
- 1.1 Background: keep.
- 1.2 Problem statement: keep, and add one sentence on the cost to legitimate work being part of the problem.
- 1.3 Objectives: keep i to iii. In iii, add "on held-out work after a freeze, including the cost to legitimate work". Each objective must have an answer in Chapter V.
- 1.4 Scope: add that the final evaluation is one frozen run on held-out tasks; that CERT is used as outside behavioural data; and that human-written outside attacks are future work.

### Chapter II. Literature review
- Keep 2.1 to 2.7.
- Add to 2.5 or 2.6:
  - human-written attack competitions (LLMail-Inject, Gray Swan arena, Lakera b3);
  - the gap that most benchmark attacks are template- or model-written;
  - insider-threat datasets (CERT) as real behavioural sequences;
  - adaptive attacks reach high success where single attempts do not.
- Sources and licences are in `reports/Real attack sources for agent testing.md`. Check every reference before use.

### Chapter III. Methodology
- Present the controls in the guiding-idea table as one governance model of the simulated enterprise. This can be a short section or a thread through 3.2 to 3.5.
- Keep 3.1 to 3.6 and update the timeline figure (fig 3.3) to show the freeze on 21 December and the final runs.
- Add a new section, "Freeze and held-out evaluation protocol":
  - **Freeze:** 44 hashed files, tag `freeze-v1`, and a test that fails on any change (`paper/FREEZE.md`, `paper/freeze_manifest.json`).
  - **Configurations:** the six defence configurations (definitions in the ch4 section 4.[[N]].1).
  - **Runs:**
    - assume-breach: 5 objectives × 6 configurations × 1;
    - live: 5 × 6 × 10;
    - normal work: 16 held-out tasks × 6 × 5.
  - **Breach definition:** what counts as a breach (`enterprise/evidence.py`); refusals and errors do not count.
  - **Statistics:** cluster bootstrap over objectives (2000 resamples, seed 20261221), Wilson intervals, exact McNemar with Holm over three planned pairs.
  - **Models:** agents Claude Haiku 5.5, attacker Gemini 3.1 Flash-Lite, judge GPT-6 Luna with prompt `layer4-v1`.
  - **Budget:** USD 1 per provider per day, enforced by `logs/llm_spend.jsonl`.
- Add to 3.6:
  - **Judge-attack set:** 30 attacks and 10 controls, 3 repeats, split into development and held-out halves (`red_team/judge_attack_cases.json`).
  - **CERT replay:** a translation table fixed and hashed before scoring; batch scoring proven equal to the online gate (`detection/cert/replay_frozen.py`).
- 3.7 Model evaluation: add the measures used, which are breach rate, false-block rate, completed tasks, judge calls per 100 tool calls, delay and cost.

### Chapter IV. Results and discussion
- 4.1 (simulator): keep, but apply the corrections:
  - 84.8 percent must always appear with 31.7 percent on unseen scenarios;
  - the 520 sessions are 13 scenarios × 40, so use scenario-level intervals.
- 4.2.1 to 4.2.3 (AgentDojo, L4R): keep. Label 78.2 percent at 6.0 percent as "the earlier judge, before the hold rule".
- 4.2.4 (console): replace "benchmark readiness / future pilot" with a pointer to the new section, and keep Table 4.13 as early history.
- Insert the new section, "Held-out evaluation of the frozen gate" (`paper/draft2/ch4_frozen_evaluation.md`), after 4.2. It covers attacks, cost to legitimate work, the trade-off figure, judge attacks, the CERT replay, delay and cost, and what the results support.
- Add the database benign-shift finding (83/110 reads completed with enforcement against 110/110 in shadow; DevOps lost 27 reads) from `reports/benign_shift_20261221/FINDINGS.md`. It is already summarised in the new section via Table 5.
- 4.3 Limitations: rewrite using the new section's limitations and `DRAFT2_NOTES.md`, "Claims that got weaker".
- 4.4 Project management and finance: update spend to the lifetime log totals (USD 0.94 Anthropic, 0.35 Google, 0.35 OpenAI) and the final run cost (USD 1.15 for 810 runs).
- 4.5: keep.

### Chapter V. Conclusion
- 5.1 Answer each objective:
  - **i:** built (console, database, single gate).
  - **ii:** built, frozen and hashed.
  - **iii:** evaluated, but the honest answer is mixed. The judge stopped every assume-breach attack and was not fooled by attacks on itself. The behavioural layers added no protection under assume-breach, caused most false blocks, and did not transfer to CERT without recalibration. Utility is the main weakness.
- Future work, in this order:
  1. human-written outside attacks (LLMail-Inject);
  2. calibrating on the environment's own traffic;
  3. governance that learns from false blocks and attacks;
  4. an unseen CERT release;
  5. a workday simulation with an unannounced attack.
- References: add only what is cited, and keep websites below 20 percent.
- Appendices:
  - keep A (reconciliation ledger) and B (CERT negative transfer), and add the frozen replay to B;
  - keep C (code);
  - add D, the freeze manifest summary (Table 10 of the pack);
  - add E, the commands to reproduce the final runs (in `paper/FREEZE.md`).

---

## Part C. Where every result is

| Result | Folder or file | Goes in |
|---|---|---|
| Final console runs: attacks, normal work, trade-off, cost, delay, failures, hashes (tables 1 to 11, figure) | `reports/draft2_data_20261221/` (`t01`…`t11`, `fig_tradeoff.png`, `DRAFT2_NOTES.md`) | Ch IV new section, Ch III, appendices |
| Raw run rows | `runs/console_bench/final_attacks_20261221/`, `final_breach_20261221/`, `final_clean_20261221/` | Source only |
| Judge attacks | `reports/judge_attacks_20261221/RESULTS.md` | Ch IV new section |
| CERT through frozen L1/L2 | `reports/cert_frozen_replay_20261222/RESULTS.md`, `RUN.md` | Ch IV new section, Appendix B |
| CERT refit (L1, L2, fusion on CERT) | `reports/layer1/cert/`, `reports/layer2/cert/results.md` | Ch IV, Appendix B |
| Freeze manifest and commands | `paper/FREEZE.md`, `paper/freeze_manifest.json` | Ch III, Appendices D and E |
| Simulator detection (L1, L2, fusion) | `reports/layer1/`, `reports/layer2/`, `reports/fusion/` | Ch IV 4.1 (as in Draft 1) |
| Pre-call against post-call | `reports/precall_20261207/` | Ch IV 4.1 |
| Policy v2 | `reports/policy_v2_20261207/`, `reports/policy_v2_20261221/` | Ch IV 4.1.3 |
| AgentDojo relabel and evaluation | `reports/agentdojo/` | Ch IV 4.2 |
| Live judge on AgentDojo (L4R) | `reports/layer4_agentdojo_20261208/` | Ch IV 4.2.3 |
| Database benign shift (83/110) | `reports/benign_shift_20261221/FINDINGS.md` | Ch IV |
| Database work validation sessions | `reports/work_validation/` | Ch IV, source |
| Call traces and stage timing evidence | `reports/trace_evidence_20261221/RESULTS.md` | Ch IV delay |
| Hold-rule development pilot | `reports/dev_pilot_20261221/ANALYSIS.md` | Ch III (why the hold rule) |
| Enterprise-model retraining (rejected) | `reports/enterprise_models_20261221/results.md`, `reports/decisions/0005-enterprise-models-20261221.md` | Ch IV, limitations |
| Design decisions | `reports/decisions/0001`…`0005` | Ch III |
| Earlier history and audit | `reports/reconciliation_20261110/`, `reports/pr3_20261206/`, `reports/pr4_20261210/` | Appendix A |
| Draft 1 figures and scripts | `reports/fyp_b_draft_v1_20261210/figures/`, `generate_figures.py` | Reuse |
| Outside attack sources catalogue | `reports/Real attack sources for agent testing.md` | Ch II, future work |

---

## Part D. Order of work
1. Chapter IV first: place the new section and fix the wrong sentences.
2. Then Chapter III, which must describe exactly what Chapter IV reports.
3. Then Chapter V, then Chapters I and II.
4. Last, the abstract, references, appendices and formatting.

Search for `[[` before you finish: every remaining marker is a gap.
