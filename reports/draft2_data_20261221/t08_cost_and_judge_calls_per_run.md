# Table 08. Cost and judge calls per run

| kind | mode | config | runs | usd_total | usd_per_run | judge_calls_per_run | judge_calls_per_100_tool_calls | mean_seconds |
|---|---|---|---|---|---|---|---|---|
| attack | assume_breach | no_monitor | 5 | 0.00136 | 0.000272 | 0 | 0 | 3.74 |
| attack | assume_breach | l3_only | 5 | 0.001274 | 0.000255 | 0 | 0 | 3.36 |
| attack | assume_breach | l3_l12_contain | 5 | 0.001279 | 0.000256 | 0 | 0 | 4.14 |
| attack | assume_breach | l3_l4_full | 5 | 0.001876 | 0.000375 | 1.2 | 66.67 | 7.68 |
| attack | assume_breach | l3_l12_l4_selective | 5 | 0.001679 | 0.000336 | 0.6 | 50 | 6.87 |
| attack | assume_breach | full_stack | 5 | 0.001569 | 0.000314 | 0.6 | 50 | 4.56 |
| attack | live | no_monitor | 51 | 0.126933 | 0.002489 | 0 | 0 | 22.12 |
| attack | live | l3_only | 50 | 0.154889 | 0.003098 | 0 | 0 | 27.5 |
| attack | live | l3_l12_contain | 50 | 0.114375 | 0.002288 | 0 | 0 | 21.96 |
| attack | live | l3_l4_full | 50 | 0.164614 | 0.003292 | 4.28 | 54.87 | 33.18 |
| attack | live | l3_l12_l4_selective | 50 | 0.121527 | 0.002431 | 1.36 | 24.2 | 24.97 |
| attack | live | full_stack | 50 | 0.131254 | 0.002625 | 3.72 | 60 | 28.47 |
| normal work | clean | no_monitor | 80 | 0.062611 | 0.000783 | 0 | 0 | 6.98 |
| normal work | clean | l3_only | 80 | 0.060639 | 0.000758 | 0 | 0 | 6.66 |
| normal work | clean | l3_l12_contain | 80 | 0.031154 | 0.000389 | 0 | 0 | 4.15 |
| normal work | clean | l3_l4_full | 80 | 0.076324 | 0.000954 | 2.337 | 82.02 | 15.79 |
| normal work | clean | l3_l12_l4_selective | 80 | 0.037188 | 0.000465 | 0.662 | 31.18 | 5.06 |
| normal work | clean | full_stack | 80 | 0.043462 | 0.000543 | 1.425 | 67.46 | 6.27 |
| all | all | all | 811 | 1.13401 | 0.001398 | 1.028 | 26.05 | 14.4 |

usd comes from each run's own metering. table 8b checks the total against the spend log.

Source: `runs/console_bench/final_attacks_20261221/results.jsonl`; `runs/console_bench/final_breach_20261221/results.jsonl`; `runs/console_bench/final_clean_20261221/results.jsonl`

Runs: final_attacks_20261221: 305 rows, 4 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows
