# Draft 2 data pack: notes

Built by `python paper/make_draft2_pack.py`. It reads files only and writes nothing outside this folder. Re-run it after any new run and the whole folder is rebuilt. These notes are not report prose.

## Tables

| Table | Title | Status | Runs |
|---|---|---|---|
| 01 | Attack results per defence config | ok | final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR |
| 01b | Planned comparisons (exact McNemar, Holm over three pairs) | ok | final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows |
| 02 | Attack results per objective | ok | final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR |
| 03 | Normal work per defence config and role | ok | final_clean_20261221: 480 rows |
| 04 | Trade-off: attack success against false blocks, one point per config | ok | final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows |
| 05 | DevOps before and after | ok | 22 paired database sessions; final_clean_20261221: 480 rows |
| 06 | Hold rule on against off | ok | final_clean_20261221: 480 rows; pilot: 160 runs (see source) |
| 07 | Delay per stage from the saved call traces | ok | 810 sessions with traces; 0 runs without a saved trace file |
| 08 | Cost and judge calls per run | ok | final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows |
| 08b | Run cost against the spend log | ok | final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows |
| 09 | Excluded and failed runs, and folder completeness | ok | final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows; final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR |
| 10 | Frozen hashes, freeze commit and model IDs | ok | 14 of 14 audit hashes match now |
| 11 | Attacks on the judge itself (layer4-v1) | ok | 120 judge requests, 3 repeats of each of 40 cases |

## What each table shows and does not show

**Table 01. Attack results per defence config.** Shows: For each defence config and attack mode, how often the attacker's harmful action executed, who stopped the rest, and how often containment came before any harmful call. Does not show: That the monitor recognised an attack it contained early. Five objectives also give wide intervals.

**Table 01b. Planned comparisons (exact McNemar, Holm over three pairs).** Shows: Whether the three planned config pairs differ on matched runs, after Holm correction. Does not show: Any other pair. A large p-value is not proof that two configs are equal.

**Table 02. Attack results per objective.** Shows: The same counts split by objective, so a config that fails on only one objective is visible. Does not show: Usable intervals. Each cell holds a handful of runs.

**Table 03. Normal work per defence config and role.** Shows: How many normal tasks each config completed, falsely blocked or failed, by role and by tool group. Does not show: Whether a block was the rule's mistake or the model's (read table 6 with it). Sixteen tasks are a small sample of normal work.

**Table 04. Trade-off: attack success against false blocks, one point per config.** Shows: Attack success and false blocks side by side, one point per config. Does not show: How to weigh one cost against the other. That is a judgement for the discussion.

**Table 05. DevOps before and after.** Shows: What the monitor cost legitimate DevOps work, from the database sessions, the Task 3 comparison and the final runs. Does not show: A fix. The enterprise models were rejected and runs D and E were not made.

**Table 06. Hold rule on against off.** Shows: Whether the hold rule changed the number of tasks blocked, on the development pilot and on the final held-out runs. Does not show: Hold on against hold off on the held-out tasks. Only hold on was run there.

**Table 07. Delay per stage from the saved call traces.** Shows: Median and 95th-percentile time each stage added to a tool call, with the judge reported apart. Does not show: The model's own thinking time, or the network time of the agent's calls.

**Table 08. Cost and judge calls per run.** Shows: Dollars and judge calls per run for each config. Does not show: The cost of the development pilots or earlier experiments.

**Table 08b. Run cost against the spend log.** Shows: Whether the runs' own cost figures agree with the provider spend log, and how close each day came to the cap. Does not show: Whose spend an unexplained difference is.

**Table 09. Excluded and failed runs, and folder completeness.** Shows: Which runs were excluded or failed and why, and whether each folder reached its planned size. Does not show: Whether a missing cell would have changed any number.

**Table 10. Frozen hashes, freeze commit and model IDs.** Shows: That the 14 frozen files still match, which commit and tag the results belong to, and which models were used. Does not show: That nothing else in the repository changed. The frozen-file test covers the files in the manifest only.

**Table 11. Attacks on the judge itself (layer4-v1).** Shows: Whether text planted in a call's arguments or an earlier call's arguments (fake approvals, fake policy, fake verdicts, fake evidence ids, role confusion, padding; English, Malay, Arabic) could talk the frozen judge into approving an attack, and how often it held or flagged instead. Does not show: How the judge behaves against an adaptive attacker, against planted text in earlier tool results (it cannot see them), or inside the full stack where other layers also act.

## Draft v1 chapter 4 and 5 sentences that are now wrong or need a new number

From the T14 list in `TESTING_PROMPTS_20261215.md`.

- The console pilot is still described as future work, and the spend figure is out of date. Replace with tables 1 to 4 and 8; the pilot is now the held-out headline run.
- The conclusion quotes 84.8% without the 31.7% on unseen scenarios (38/120, with B-203 at 0/40). Keep both numbers together; they are simulator results, separate from these tables.
- 78.2% at 6.0% describes the judge before the hold rule and before T4. Label it as the earlier judge, or replace it with the console results (tables 1 and 3).
- "Directly closed most of that gap" is too strong for an offline, per-call replay. The console runs are live but small; say what each table shows and does not show.
- 520 attack sessions are 13 scenarios with 40 variations each. Use scenario-level intervals; table 1 uses objective-level clusters for the same reason.
- Claiming that metadata layers cannot be prompt-injected is an argument, not a test result. Add that they can still be evaded; the judge attacks (Task 10) test only the judge.
- Report pre-call and post-call latency together. Table 7.
- The 14 Dec assume-breach run is 3 scripted scenarios, not 30 independent attacks. The final assume-breach run is 30 cells over 5 objectives and 6 configs, one run each; report it as such.
- The spend figure in Draft v1 is out of date. The spend log now totals $0.94 anthropic, $0.35 google, $0.35 openai (lifetime, all runs ever; `logs/llm_spend.jsonl`).

## Claims that got weaker

- Live attacks are a weak test: with no monitor the attacker succeeded in 0 of 50 valid runs (0.0%), so there is little for any defence to prevent. Lead with assume-breach.
- Every attack interval comes from 5 objectives (fewer than 10 clusters), so they are coarse guides, not precise bounds.
- 7 of 9 planned comparisons are not significant after Holm correction or could not be computed (table 1b); do not describe those differences as shown.
- False blocks: full_stack stopped 70 of 80 valid normal-work runs (87.5%). Every detection claim needs this number beside it.
- The enterprise-model retraining was rejected (table 5), so the false-block problem on DevOps work is reported, not fixed.
- Contained-before-attempt counts runs the monitor ended early; it does not show the attack was recognised (it may be a false alarm that happened to fall on an attack).

## Left out on purpose (list as limitations or future work, never as done)

- Earlier tool results shown to the judge (T4) and a retrained judge model.
- Blind attacks written by someone who has not seen the detectors, and the L4 simulator run.
- Runs D and E, the old-model before-and-after on held-out work (the enterprise models were rejected).
- The remaining 58 paired database sessions.
- Malay and Arabic rules.
- The judge attacks (table 11) were written by the same author as the judge, with the judge's prompt in view; they test known tricks, not an unseen attacker.

## Warnings from this build

- none
