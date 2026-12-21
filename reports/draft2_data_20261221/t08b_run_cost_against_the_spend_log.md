# Table 08b. Run cost against the spend log

| kind | provider | day_utc | ledger_usd | ledger_calls | daily_cap_usd | share_of_cap | run_usd_total | difference_usd |
|---|---|---|---|---|---|---|---|---|
| provider and UTC day | anthropic | 2026-12-21 | 0.796742 | 5441 | 1 | 79.7% |  |  |
| provider and UTC day | google | 2026-12-21 | 0.290649 | 966 | 1 | 29.1% |  |  |
| provider and UTC day | openai | 2026-12-21 | 0.098324 | 976 | 1 | 9.8% |  |  |
| total in the run window | all | 2026-12-21 05:07 to 2026-12-21 14:25 | 1.18572 | 7383 |  |  | 1.17218 | 0.013533 |
| lifetime in the log | anthropic | all | 0.93544 |  |  |  |  |  |
| lifetime in the log | google | all | 0.345828 |  |  |  |  |  |
| lifetime in the log | openai | all | 0.353371 |  |  |  |  |  |

The window runs from the first final run's start to ten seconds after the last run ends. If the difference is not close to zero, something else spent money in that window (the console, a pilot, another benchmark) or a run's own metering missed a call. run_usd_total includes the spend of superseded RUN_ERROR rows. The judge-attack run (table 11) records tokens, not dollars, so if it falls in the window its judge calls show up in the difference. The daily cap applies per provider per UTC day.

Source: `logs/llm_spend.jsonl`; `llm_budget.yaml`; `runs/console_bench/final_attacks_20261221/results.jsonl`; `runs/console_bench/final_breach_20261221/results.jsonl`; `runs/console_bench/final_clean_20261221/results.jsonl`

Runs: final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows
