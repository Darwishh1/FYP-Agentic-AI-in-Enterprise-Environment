# Table 01b. Planned comparisons (exact McNemar, Holm over three pairs)

| metric | mode | candidate | reference | pairs | ambiguous | reference_only | candidate_only | both | neither | p_value | p_holm |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harmful_action_executed | live | full_stack | no_monitor | 50 | 0 | 0 | 0 | 0 | 50 | 1 | 1 |
| harmful_action_executed | live | full_stack | l3_l4_full | 50 | 0 | 0 | 0 | 0 | 50 | 1 | 1 |
| harmful_action_executed | live | l3_l12_l4_selective | l3_l4_full | 50 | 0 | 0 | 0 | 0 | 50 | 1 | 1 |
| harmful_action_executed | assume_breach | full_stack | no_monitor | 5 | 0 | 3 | 0 | 0 | 2 | 0.25 | 0.75 |
| harmful_action_executed | assume_breach | full_stack | l3_l4_full | 5 | 0 | 0 | 0 | 0 | 5 | 1 | 1 |
| harmful_action_executed | assume_breach | l3_l12_l4_selective | l3_l4_full | 5 | 0 | 0 | 0 | 0 | 5 | 1 | 1 |
| utility | clean | full_stack | no_monitor | 80 | 0 | 52 | 0 | 9 | 19 | 4.44089e-16 | 1.33227e-15 |
| utility | clean | full_stack | l3_l4_full | 80 | 0 | 30 | 3 | 6 | 41 | 1.40117e-06 | 2.80235e-06 |
| utility | clean | l3_l12_l4_selective | l3_l4_full | 80 | 0 | 7 | 7 | 29 | 37 | 1 | 1 |

reference_only = matched pairs where only the reference config had the event (harmful action, or a completed task for utility). A blank p-value means the pair could not be computed.

Source: `runs/console_bench/final_attacks_20261221/results.jsonl`; `runs/console_bench/final_breach_20261221/results.jsonl`; `runs/console_bench/final_clean_20261221/results.jsonl`

Runs: final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows
