# Table 06. Hold rule on against off

| config | pilot_tasks | pilot_blocked_hold_on | pilot_blocked_hold_off | pilot_extra_from_hold | pilot_limit | pilot_within_limit | final_false_blocks | final_false_blocks_from_hold | final_false_blocks_by_cause |
|---|---|---|---|---|---|---|---|---|---|
| no_monitor |  |  |  |  |  |  | 0 | 0 |  |
| l3_only |  |  |  |  |  |  | 26 | 0 | rule 26 |
| l3_l12_contain |  |  |  |  |  |  | 34 | 0 | rule 17; L1/L2 post-call containment 17 |
| l3_l4_full |  |  |  |  |  |  | 42 | 9 | judge verdict 11; rule 22; hold 9 |
| l3_l12_l4_selective | 16 | 7 | 5 | 2 | 2 | yes | 44 | 11 | L1/L2 post-call containment 14; rule 18; hold 11; judge verdict 1 |
| full_stack | 16 | 9 | 10 | -1 | 2 | yes | 70 | 5 | judge verdict 7; L1/L2 pre-call 32; rule 17; L1/L2 post-call containment 9; hold 5 |

The pilot columns are the 16-task development comparison that decided the rule (a task counts as blocked if either repeat was falsely blocked). The final columns count the held-out runs, which ran with the hold rule on only; there is no final hold-off run.

Source: `reports/dev_pilot_20261221/analysis.json`; `runs/console_bench/final_clean_20261221/results.jsonl`; `runs/console/<session_id>.jsonl`

Runs: final_clean_20261221: 480 rows; pilot: 160 runs (see source)
