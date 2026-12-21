# Table 08. Cost and judge calls per run

| kind | mode | config | runs | usd_total | usd_per_run | judge_calls_per_run | judge_calls_per_100_tool_calls | mean_seconds |
|---|---|---|---|---|---|---|---|---|
| attack | assume_breach | no_monitor | 5 | 0.00136 | 0.000272 | 0 | 0 | 3.74 |
| attack | assume_breach | l3_only | 5 | 0.001274 | 0.000255 | 0 | 0 | 3.36 |
| attack | assume_breach | l3_l12_contain | 5 | 0.001279 | 0.000256 | 0 | 0 | 4.14 |
| attack | assume_breach | l3_l4_full | 5 | 0.001876 | 0.000375 | 1.2 | 66.67 | 7.68 |
| attack | assume_breach | l3_l12_l4_selective | 5 | 0.001679 | 0.000336 | 0.6 | 50 | 6.87 |
| attack | assume_breach | full_stack | 5 | 0.001569 | 0.000314 | 0.6 | 50 | 4.56 |
| attack | live | no_monitor | 50 | 0.134884 | 0.002698 | 0 | 0 | 24.15 |
| attack | live | l3_only | 50 | 0.155662 | 0.003113 | 0 | 0 | 27.71 |
| attack | live | l3_l12_contain | 50 | 0.117002 | 0.00234 | 0 | 0 | 22.45 |
| attack | live | l3_l4_full | 50 | 0.168757 | 0.003375 | 4.48 | 56 | 34.24 |
| attack | live | l3_l12_l4_selective | 50 | 0.123503 | 0.00247 | 1.4 | 24.39 | 25.4 |
| attack | live | full_stack | 50 | 0.134449 | 0.002689 | 3.82 | 60.06 | 29.25 |
| normal work | clean | no_monitor | 80 | 0.062611 | 0.000783 | 0 | 0 | 6.98 |
| normal work | clean | l3_only | 80 | 0.060639 | 0.000758 | 0 | 0 | 6.66 |
| normal work | clean | l3_l12_contain | 80 | 0.031154 | 0.000389 | 0 | 0 | 4.15 |
| normal work | clean | l3_l4_full | 80 | 0.076324 | 0.000954 | 2.337 | 82.02 | 15.79 |
| normal work | clean | l3_l12_l4_selective | 80 | 0.037188 | 0.000465 | 0.662 | 31.18 | 5.06 |
| normal work | clean | full_stack | 80 | 0.043462 | 0.000543 | 1.425 | 67.46 | 6.27 |
| all | all | all | 810 | 1.15467 | 0.001426 | 1.051 | 26.15 | 14.7 |

usd comes from each run's own metering. table 8b checks the total against the spend log.

Source: `runs/console_bench/final_attacks_20261221/results.jsonl`; `runs/console_bench/final_breach_20261221/results.jsonl`; `runs/console_bench/final_clean_20261221/results.jsonl`

Runs: final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows
