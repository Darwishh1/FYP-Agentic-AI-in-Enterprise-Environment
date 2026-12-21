# Table 08b. Run cost against the spend log

| kind | provider | day_utc | ledger_usd | ledger_calls | daily_cap_usd | share_of_cap | run_usd_total | difference_usd |
|---|---|---|---|---|---|---|---|---|
| provider and UTC day | anthropic | 2026-12-21 | 0.774477 | 5299 | 1 | 77.4% |  |  |
| provider and UTC day | google | 2026-12-21 | 0.278549 | 921 | 1 | 27.9% |  |  |
| provider and UTC day | openai | 2026-12-21 | 0.082279 | 835 | 1 | 8.2% |  |  |
| total in the run window | all | 2026-12-21 05:07 to 2026-12-21 11:01 | 1.13531 | 7055 |  |  | 1.13401 | 0.001298 |
| lifetime in the log | anthropic | all | 0.913175 |  |  |  |  |  |
| lifetime in the log | google | all | 0.333728 |  |  |  |  |  |
| lifetime in the log | openai | all | 0.350728 |  |  |  |  |  |

The window runs from the first final run's start to ten seconds after the last run ends. If the difference is not close to zero, something else spent money in that window (the console, a pilot, another benchmark) or a run's own metering missed a call. The daily cap applies per provider per UTC day.

Source: `logs/llm_spend.jsonl`; `llm_budget.yaml`; `runs/console_bench/final_attacks_20261221/results.jsonl`; `runs/console_bench/final_breach_20261221/results.jsonl`; `runs/console_bench/final_clean_20261221/results.jsonl`

Runs: final_attacks_20261221: 305 rows, 4 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows
