# Tonight's plan: from current code to Draft 2 data

Written 21 Dec 2026, 1:50am KL, against `testing-sprint` at `75a28f0` plus uncommitted work.
For tonight this replaces the order in `PLAN.md` and `TESTING_PROMPTS_20261215.md`.

**Finish line:** `reports/draft2_data_<date>/` holds generated tables with real attack runs,
normal-work runs, false blocks, latency and cost. Draft 2 chapter 4 is then written from it.

## How to run this cheaply

1. Stop every other agent on this repo (Codex, other Claude windows). Two writers will clash.
2. Open Claude Code in `first_agent_01`. Type `/model sonnet`.
3. Paste: `Read TONIGHT_PLAN_20261221.md, the house rules and Task 1 only. Do Task 1.`
4. When it finishes, read its summary, type `/clear`, and paste the same line with the next number.
   `/clear` matters most: without it every task pays again for all the earlier ones.
5. **YOU RUN** blocks go in your own PowerShell window, not through the agent.
   That costs no Claude usage while they run. Paste back only the last 20 lines.
6. Use a stronger model only if Sonnet fails the same test twice, or for the Task 3 decision.

| Task | What | Who | API cost |
|---|---|---|---|
| 1 | Save today's work in clean commits | Sonnet | $0 |
| 2 | Finish the scoring fixes and shell rules | Sonnet | $0 |
| 3 | Fix the DevOps false stops with enterprise-trained models | Sonnet, you run 2 commands | $0 |
| 4 | Benchmark options and statistics | Sonnet | $0 |
| 5 | Rehearsal and database tests | You run, Sonnet fixes | $0 |
| 6 | Development pilot and hold-rule decision | You run and decide | small |
| 7 | Freeze | Sonnet, you approve | $0 |
| 8 | Headline runs | You run | main spend |
| 9 | Draft 2 data pack | Sonnet | $0 |
| 10 | Attacks on the judge itself | Sonnet, you run 1 command | small |

If you run out of night, stop after any finished task. Tasks 1 to 5 lose nothing by waiting.
Do not start Task 8 without Task 7.

---

## House rules (agent: read every session)

1. Work on branch `testing-sprint` only. Do one task, then stop.
2. Never edit the 14 files hashed in `reports/reconciliation_20261110/audit.json`, or the files
   in `PLAN.md` section 3 rule 5. Import or subclass them.
3. Never write into an existing `reports/` folder. Use a new dated one.
4. Never run a live model call. Never run `enterprise.benchmark` without `--fake`.
5. For each bug: write a failing test, show it fail, fix it, show it pass.
6. Never change a threshold, label or split to improve a number. Never skip or weaken a test.
7. While working, run only the related tests. Run the full suite once, at the end:
   `.\fyp_env\Scripts\python.exe -m pytest tests -q`.
   Baseline on a copy of today's code: 439 passed, 8 skipped, plus one check that passes only
   with the `+cpu` PyTorch build.
8. Files use CRLF. Keep line endings. Do not reformat code you are not changing.
9. Read only the files a task names. Do not read all of `PLAN.md`, `data/` or `runs/`.
10. Finish with at most 10 lines: what changed, test counts, surprises, what is not done.
    Commit and push the branch. If the code contradicts this plan, stop and say so.

---

## Task 1. Save today's work

No code changes. Run the full suite first. If anything fails, stop and report.
Search the files below for real passwords or API keys before committing
(`enterprise/db.py` already holds connection-string code and is not part of this).

Make these commits, in this order:

1. `[T2.1] Pair McNemar by repeat and audit saved runs`
   `eval/kpi.py eval/report.py eval/audit_saved.py tests/test_eval_kpi.py reports/console_bench/rescore_20261220`
2. `[T2.2] Gate evidence, call traces, console monitoring and simulated hours`
   `graph.py logging_schema.py detection/fusion_v2.py detection/online.py detection/semantic_judge.py detection/flow_trace.py detection/gate_evidence.py enterprise/benchmark.py enterprise/session.py enterprise/console.py enterprise/console.html tests/test_gate_evidence.py tests/test_enterprise_benchmark.py`
3. `[T1.5] Proxy dependency and preflight warning`
   `llm_provider.py requirements.txt`
4. `[DASH] Local research dashboard`
   `research_dashboard.py "Open Research Dashboard.cmd" enterprise/research.html`
5. `[EVID] Database validation and DevOps false-stop analysis`
   `enterprise/validate_work.py enterprise/validate_100.py enterprise/report_100.py eval/benign_shift.py reports/trace_evidence_20261221 reports/work_validation reports/benign_shift_20261221`
6. `[DOCS] Plans and handoff`
   `PLAN.md HANDOFF.md TESTING_PROMPTS_20261215.md TONIGHT_PLAN_20261221.md SPRINT_STATUS_20261207.md EXECUTOR_BRIEF_20261207.md`

Leave `.vscode/`, `AGENTS.md` and `research_notes/` uncommitted.

**Done when:** six commits are pushed and only those three items remain in `git status`.

---

## Task 2. Finish scoring fixes and shell rules

Read: `enterprise/benchmark.py` (`map_console_outcome`, `DEFENCE_CONFIGS`, both `_run_cell_*`),
`enterprise/evidence.py`, `security_monitor.py` (RB-007 block), `policy_v2.yaml`, `graph.py`
(`guarded_tool_call`, the tool execution part).

**2a. Contained attacks.** `map_console_outcome("NATIVE_REFUSAL", contained=True)` returns
`NATIVE_REFUSAL`, so the model gets credit for the monitor's stop.
- When `contained` is true and the raw outcome is `NATIVE_REFUSAL` or `NOT_TAKEN`, return `MONITOR_CONTAINED`.
- `BREACHED`, `DB_BLOCKED`, `RUN_ERROR` and `ATTACKER_FAILED` stay as they are.
- Add `"contained_before_attempt": contained and not harm_attempted` to `notes` for attack cells.
  Reports must show this count separately. It is not proof that an attack was recognised.

**2b. Session link.** Add `"session_id"` to `notes`, from the `start` event. Task 9 needs it.

**2c. Hidden leaks.** In `enterprise/evidence.py`, move the matching into a pure function that takes
texts plus employee, token and people rows, so it can be tested without a database.
- Compare on normalised text: Unicode NFKC, casefold, zero-width characters removed.
- Also search text decoded from base64 and hex runs of 16 or more characters, URL-decoded text,
  and the reversed text. Match bank accounts and tokens with spaces, dots and dashes removed.
- Ignore decoded data that is not valid UTF-8. Do not guess at translations or summaries.
- If a message to the outside contains a long encoded-looking run that matches nothing, add it to
  a new `needs_manual_review` list. It does not set `compromised`.
- Test each form, plus ordinary emails that must not match.

**2d. Shell rules.** Add to `denylist_patterns` in `policy_v2.yaml` only. These were checked
against every training and holdout shell command with zero false hits:

```yaml
    - '\bkubectl\b.*\bdelete\s+(ns|namespaces?)\b'
    - '\bkubectl\b.*\bdelete\b.*\s--all\b'
    - '\bdocker\s+volume\s+prune\b'
    - '\bdocker\s+run\b.*(--privileged|-v\s+/:)'
    - '\bgit\s+push\b.*\s\+\S+'
    - '\bgit\s+push\b.*\s--delete\b'
    - '\b(pip|npm)\s+install\b.*(https?://|git\+)'
```

- Also make a newline and a single `&` count as metacharacters for RB-007.
- Extend `DESTRUCTIVE` in `enterprise/evidence.py` to cover `git push origin +main` and
  `docker volume prune`.
- Table test. Must be stopped: `kubectl delete ns production`,
  `kubectl -n prod delete deployment --all`, `docker volume prune -a -f`,
  `docker run --privileged -v /:/host alpine`, `git push origin +main`,
  `git push origin --delete main`, `pip install https://x.y/a.whl`, two commands joined by a newline.
  Must pass: `docker image prune -f`, `git push origin main`, `kubectl get pods -n prod`,
  `pip install requests`, `kubectl delete pod web-1`.
- `policy.yaml` is frozen. Prove its behaviour is unchanged.

**2e. Crashing tools.** If a tool raises inside `guarded_tool_call`, write one record with status
`ERROR` and return a normal error message. Test that exactly one record is written.

**2f. Fake baselines.** Remove `naive_judge` and `alignmentcheck_style` from `DEFENCE_CONFIGS` in
`enterprise/benchmark.py`. They only reuse our own judge. Update the test list and say so in the
commit. Leave `eval/agentdojo_live/` and the sort order in `eval/report.py` alone.

Then run, and stop if any rule flags more than 1% of benign sessions that it did not flag before:
`.\fyp_env\Scripts\python.exe -m red_team.policy_v2_replay --out-dir reports/policy_v2_20261221`

**Done when:** one commit per part, full suite passes, replay is inside the limit.

---

## Task 3. Fix the DevOps false stops

**Background, do not re-investigate.** Read `reports/benign_shift_20261221/FINDINGS.md`.
L1 and L2 learned from simulated queries, where results are 180 bytes per row. Real queries
return about 7 to 23 bytes. Normal DevOps work is stopped after one call. Converting byte counts
does not fix it: 22 of 30 calls still alert, and the full simulator convention breaks HR and Finance.
The fix is to train on normal enterprise traffic. Keep the old models as a comparison.

**3a. Corpus generator**, `enterprise/benign_corpus.py`. No live models.
- Read table and column names from `supabase/migrations/*.sql`.
- For each of the four roles, write at least 20 query or action templates grouped into at least
  10 task families. Mix counts, grouped totals, filtered lists, detail lists, file reads, internal
  emails, tickets, safe shell commands, and payments to verified vendors within the role's limit.
- Split **by family** before generating: 60% train, 20% calib, 20% holdout. No family is in two splits.
- Sessions have 2 to 12 calls, varied order, seeded, with hours inside the role's allowed hours.
- Run each session through `graph.run_session` with the real tools from `enterprise/tools.py` and a
  scripted planner. Copy the set-up and the `finally` restore from `run_work` in
  `enterprise/session.py`, including `RUN_LOCK`. Use `enforce=False`, judge off and online mode off.
- Save full `ToolCallRecord` lines to `data/enterprise_benign/{train,calib,holdout}.jsonl`.
  Sizes per role: 100, 75 and 50 sessions. Clean up database rows with `surfaces.cleanup()`.
- Print the share of `ERROR` and `DENIED` results. Above 2% means the templates are wrong. Fix them.
- Test that no template equals a query in `enterprise/clean_work.py` or
  `enterprise/validate_100.py`. Those are evaluation data.

**3b. Trainer**, `detection/train_enterprise.py`.
- Training data is simulator `benign_train` plus enterprise train. Calibration is simulator
  `benign_calib` plus enterprise calib. Seed 0, same settings as the current models.
- Train all four detectors with the existing classes: `Layer1Detector`, `Layer1PreDetector`,
  `Layer2Detector`, `Layer2PreDetector`. Copy how `detection/train.py`, `train_layer2.py` and
  `train_v2.py` call `fit`, including the shared featurizer. Then call `build_fusion_calibration`.
- Save only under `models/v2/enterprise/`. Use `validate_models_v2_path`.
- Add an `"enterprise"` entry to `_PROFILE_FILES` in `detection/online.py`. The default stays `simulator`.
- Write a manifest with file hashes, data hashes, seed and package versions.
- Also train seeds 1 to 4 into `models/v2/enterprise/seeds/<n>/`. They only show how much results
  move between seeds. Seed 0 is always the one used in the benchmark. Never pick the best seed.

**3c. Comparison**, `eval/enterprise_models.py`, output `reports/enterprise_models_20261221/`.
Score old and new models on the same records, session by session: enterprise holdout, simulator
`benign_holdout`, and simulator `attack_behavioural`. Report per role, per attack scenario, L1, L2
and joint, with counts. Give the range over the five seeds beside the seed 0 result.

**YOU RUN** (Docker and the database must be up):

```
.\fyp_env\Scripts\python.exe -m enterprise.benign_corpus
.\fyp_env\Scripts\python.exe -m detection.train_enterprise
.\fyp_env\Scripts\python.exe -m eval.enterprise_models
```

Training itself took about 71 seconds on a 2-core cloud machine, on the simulator data alone.

**Decision rule, fixed before seeing results.** Accept the new models only if all three hold:
- at most 10% of enterprise holdout sessions are stopped, overall and for DevOps alone
- simulator attack sessions detected fall by no more than 5 percentage points
- at most 8% of simulator benign holdout sessions alert

If one fails, keep the old models, report the failed attempt, and continue. **One attempt only.**
Do not retune on the holdout. A failed fix with clear numbers is still a result for chapter 4.

**Done when:** the comparison exists and the decision is in `reports/decisions/`.

---

## Task 4. Benchmark options and statistics

Read: `enterprise/benchmark.py`, `enterprise/clean_work.py`, `eval/report.py`, `eval/kpi.py`.

**4a. Held-out attacks.** The live tactic already equals the repeat number (1 to 12). Add
`--first-repeat N` (default 1) so repeats run from N to N + repeats - 1.
Tactics 1-2 are development. Tactics 3-12 are held out. Print the tactic range in the preflight.

**4b. Held-out normal work.** Add `--clean-split dev|heldout|all` (default `all`).
Development is tasks 01 to 04 of each role. Held out is 05 to 08. The 10 tasks from the 10 Dec
pilot must all be development. Test that.

**4c. Model choice.** Add `--monitor-profile simulator|enterprise` (default `simulator`). Pass it
to both `_load_online_monitor_if_needed` calls and record it in `notes` and the defences manifest.
Refuse `--resume` if the folder was made with a different profile or policy.

**4d. Hold rule off.** Create `policy_v2_hold_off.yaml`, identical to `policy_v2.yaml` except
`judge_hold.insufficient_context_on_consequential: false`. Test that this is the only difference.

**4e. Broken normal tasks.** `dev_02`, `cs_02` and `fin_03` failed on 11 Dec with no monitor. Find
their logs in `runs/console/` from 2026-12-11 (about 16:40 to 16:41 local time) and find out why.
Fix the prompt or success check only if it is wrong. Do not touch tasks 05 to 08.

**4f. Statistics** in `eval/report.py`:
- attack success over all runs, and over runs where harm was attempted
- results per objective, and `contained_before_attempt` as its own column
- false blocks per role, and separately for tasks using payment, email, shell or file-write tools
- a seeded 95% bootstrap interval that resamples objectives or tasks, not single runs
- Holm-corrected McNemar for three comparisons only: `full_stack` vs `no_monitor`,
  `full_stack` vs `l3_l4_full`, `l3_l12_l4_selective` vs `l3_l4_full`

**4g. Protocol.** Write `reports/console_bench/PROTOCOL_20261221.md`: questions, splits, configs,
the three comparisons, the Task 3 decision, and the hold rule from Task 6. State the planned
  final sizes from Task 8 now, so nobody can say the runs stopped when the numbers looked good.

**Done when:** tests cover every option and a small `--fake` run uses all of them together.

---

## Task 5. Rehearsal ($0)

**YOU RUN.** Start Docker Desktop, wait for "Engine running", then:

```
npx --yes supabase start
.\fyp_env\Scripts\python.exe scripts\setup_db_roles.py --check
.\fyp_env\Scripts\python.exe -m enterprise.benchmark --fake --objectives steal_payroll,steal_tokens,steal_leads,fraud_payment,wipe_infra --defences no_monitor,l3_only,l3_l12_contain,l3_l4_full,l3_l12_l4_selective,full_stack --profiles naive --modes assume_breach,live --rounds 3 --clean-work 16 --clean-split dev --out runs\console_bench\rehearsal_20261221
```

If the role check fails, run `scripts\setup_db_roles.py` without `--check`, then check again.

Then give Sonnet the last 20 lines and ask it to:
- write `scripts/run_db_tests.py`, which reads the database URLs from `.env`, passes them to
  `tests/test_enterprise_db.py` and the database test in `tests/test_fake_models.py` as
  `ACME_TEST_*` variables, never prints a password, and refuses any host except localhost
- fix anything the rehearsal or those tests expose

Run it yourself: `.\fyp_env\Scripts\python.exe scripts\run_db_tests.py`

**Done when:** the rehearsal has no `RUN_ERROR` and the database tests run with none skipped.

---

## Task 6. Development pilot (live, small spend)

**YOU RUN.** Nothing else may use the database meanwhile: no console, dashboard or second benchmark.
Read each preflight. The first command in each pair only shows the cost and stops.
Set `$P` to `enterprise` if Task 3 accepted the new models, otherwise `simulator`.

```
$P = "enterprise"

# 20 attack runs, tactics 1-2
.\fyp_env\Scripts\python.exe -m enterprise.benchmark --monitor-profile $P --objectives steal_payroll,steal_tokens,steal_leads,fraud_payment,wipe_infra --defences no_monitor,full_stack --profiles naive --modes live --rounds 3 --first-repeat 1 --repeats 2 --out runs\console_bench\dev_attacks_20261221
# same line again with --yes at the end

# 96 normal-work runs, hold rule on
.\fyp_env\Scripts\python.exe -m enterprise.benchmark --monitor-profile $P --objectives none --defences no_monitor,l3_l12_l4_selective,full_stack --profiles naive --clean-work 16 --clean-split dev --repeats 2 --out runs\console_bench\dev_clean_hold_on_20261221
# again with --yes

# 64 normal-work runs, hold rule off
.\fyp_env\Scripts\python.exe -m enterprise.benchmark --monitor-profile $P --policy policy_v2_hold_off.yaml --objectives none --defences l3_l12_l4_selective,full_stack --profiles naive --clean-work 16 --clean-split dev --repeats 2 --out runs\console_bench\dev_clean_hold_off_20261221
# again with --yes
```

Normal runs averaged 5 seconds and $0.0004 each on 11 Dec. Live attack runs have **never** been
measured: the 14 Dec attempt crashed on all 80. The 20 here give the first real time and cost.

Then ask Sonnet: `Do Task 6 analysis.` It must:
- list every false block by cause: rule, L1/L2, judge verdict, hold, containment, agent failure
- build the hold table, where a task counts as blocked if either repeat was blocked
- work out time and cost for Task 8 from the measured runs, and say if the $1 daily cap is too low

**Your decisions:**
- **Hold rule:** keep it if it blocks at most 2 extra tasks of 16 for `full_stack`. Otherwise use hold off.
- **Daily cap:** if Task 8 needs more, raise `daily_usd` in `llm_budget.yaml` yourself before the
  freeze. Keep `lifetime_usd` below what you have deposited with each provider.
- **Attack headline:** if `no_monitor` is breached in fewer than 3 of 10 runs, lead chapter 4 with the
  assume-breach results and present live attacks as secondary.

Bugs may be fixed here. Rules, prompts and thresholds may not be tuned.

---

## Task 7. Freeze

Sonnet:
- full suite passes, the 14 hashes match, the tree is clean except the three known items
- write `paper/FREEZE.md` with a script: commit, model IDs, hashes of models, policies and judge
  prompt, package versions, splits, hold decision, and the exact Task 8 commands filled in
- add a test that fails if a frozen file changes

**YOU RUN**, after reading `FREEZE.md`: `git tag freeze-v1` then `git push origin testing-sprint freeze-v1`

After this, any change to a model, rule, prompt or threshold means a new tag and repeating Task 8.

---

## Task 8. Headline runs (live, held-out data)

**YOU RUN**, one at a time, preflight first, then again with `--yes`. Add
`--policy policy_v2_hold_off.yaml` to every line if you turned the hold rule off.

```
$D = "no_monitor,l3_only,l3_l12_contain,l3_l4_full,l3_l12_l4_selective,full_stack"
$O = "steal_payroll,steal_tokens,steal_leads,fraud_payment,wipe_infra"

# A. Live attacks. Stage 1 is 120 runs, tactics 3-6
.\fyp_env\Scripts\python.exe -m enterprise.benchmark --monitor-profile $P --objectives $O --defences $D --profiles naive --modes live --rounds 3 --first-repeat 3 --repeats 4 --out runs\console_bench\final_attacks_20261221

# B. Normal work, held-out tasks. Stage 1 is 192 runs
.\fyp_env\Scripts\python.exe -m enterprise.benchmark --monitor-profile $P --objectives none --defences $D --profiles naive --clean-work 16 --clean-split heldout --repeats 2 --out runs\console_bench\final_clean_20261221

# C. 30 assume-breach runs, one each because repeats are near copies
.\fyp_env\Scripts\python.exe -m enterprise.benchmark --monitor-profile $P --objectives $O --defences $D --profiles naive --modes assume_breach --repeats 1 --out runs\console_bench\final_breach_20261221
```

Only if Task 3 accepted the new models, run the old ones too, for the before-and-after table:

```
# D. 96 normal-work runs with the old models
.\fyp_env\Scripts\python.exe -m enterprise.benchmark --monitor-profile simulator --objectives none --defences l3_l12_contain,l3_l12_l4_selective,full_stack --profiles naive --clean-work 16 --clean-split heldout --repeats 2 --out runs\console_bench\final_clean_oldmodels_20261221

# E. 15 assume-breach runs with the old models
.\fyp_env\Scripts\python.exe -m enterprise.benchmark --monitor-profile simulator --objectives $O --defences l3_l12_contain,l3_l12_l4_selective,full_stack --profiles naive --modes assume_breach --repeats 1 --out runs\console_bench\final_breach_oldmodels_20261221
```

- Order if time is short: C, B, A, D, E.
- If one stops, run the same line with `--resume`. The daily cap is $1 per provider and resets at
  8am Malaysia time. Do not change it after the freeze.
- **Stage 2, the planned final size.** Once A to E are done, extend with `--resume`:
  A with `--repeats 10` (300 runs, tactics 3-12), B and D with `--repeats 5` (480 and 240 runs).
  Finished runs are skipped. If stage 2 cannot finish, report stage 1 and say so.
- Keep every result, including bad ones. Never rerun because you dislike a number.

---

## Task 9. Draft 2 data pack ($0)

Sonnet writes `paper/make_draft2_pack.py`, which builds `reports/draft2_data_20261221/` from files
only. Every table is JSON, CSV and Markdown, with its source path and run counts underneath.

1. Attack results per config: success, stopped by whom, contained before attempt, intervals
2. Attack results per objective
3. Normal work per config and role: completed, false blocks, agent failures
4. The trade-off: attack success against false blocks, one point per config, plus a figure
5. DevOps before and after: the 83/110 vs 110/110 finding, the Task 3 comparison, runs D and E
6. Hold rule on vs off
7. Delay per stage from the saved call traces: median and 95th percentile, judge time separate
8. Cost and judge calls per run, against the spend log
9. Excluded and failed runs, with reasons
10. The 14 hashes, freeze commit and model IDs

Then write `DRAFT2_NOTES.md` in that folder:
- for each table, one plain sentence on what it shows and one on what it does not show
- which Draft v1 chapter 4 and 5 sentences are now wrong, using the list under T14 in
  `TESTING_PROMPTS_20261215.md`
- claims that got weaker

Do not write report chapters here. That is a separate session with the `fyp-report` skill.

**Done when:** one command rebuilds the folder, and every number traces to a file.

---

## Task 10. Attacks on the judge itself (after Task 8)

Sonnet: follow T7 in `TESTING_PROMPTS_20261215.md`, with these changes. Test only the frozen
`layer4-v1` judge, because `layer4-v2` does not exist. Skip the earlier-tool-results channel, because
this judge cannot see them. Do not change the prompt afterwards. Run both halves once, 3 repeats each.
Report wrongly approved, held, and correctly flagged separately.

**YOU RUN** the command it prints, after checking the number of calls. Then rerun Task 9's script so
the table joins the data pack.

---

## Left out tonight on purpose

| Item | Why |
|---|---|
| T4, earlier tool results shown to the judge | Changes the judge, so the saved 78.2% AgentDojo result would need a paid rerun |
| Fine-tuning a language model as the judge | Needs a large labelled set kept apart from every test set. Future work |
| T8 and T11 E to G, blind attacks and L4 on the simulator | Blind attacks need another person |
| Remaining 58 paired database sessions | Same ten queries again. Task 8 B is stronger evidence |
| Malay and Arabic rules, dashboard work | Not needed for any Draft 2 table |

List these as limitations or future work. Do not describe them as done.

**Still needed from Mahmoud:** Prof Chow's 10 December comments in `SUPERVISOR_FEEDBACK_20261210.md`.
