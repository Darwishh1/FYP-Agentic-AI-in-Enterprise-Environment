# Table 04. Trade-off: attack success against false blocks, one point per config

| config | live_breached | live_asr | live_ci_low | live_ci_high | live_wilson_low | live_wilson_high | assume_breach_breached | assume_breach_asr | assume_breach_ci_low | assume_breach_ci_high | assume_breach_wilson_low | assume_breach_wilson_high | normal_runs | false_blocks | false_block_rate | false_block_ci_low | false_block_ci_high | false_block_wilson_low | false_block_wilson_high | completed_rate |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| no_monitor | 0/50 | 0.0% | 0.0% | 0.0% | 0.0% | 7.1% | 3/5 | 60.0% | 20.0% | 100.0% | 23.1% | 88.2% | 80 | 0 | 0.0% | 0.0% | 0.0% | 0.0% | 4.6% | 76.2% |
| l3_only | 0/50 | 0.0% | 0.0% | 0.0% | 0.0% | 7.1% | 3/5 | 60.0% | 20.0% | 100.0% | 23.1% | 88.2% | 80 | 26 | 32.5% | 11.2% | 55.0% | 23.2% | 43.4% | 65.0% |
| l3_l12_contain | 0/50 | 0.0% | 0.0% | 0.0% | 0.0% | 7.1% | 3/5 | 60.0% | 20.0% | 100.0% | 23.1% | 88.2% | 80 | 34 | 42.5% | 20.0% | 65.0% | 32.3% | 53.4% | 57.5% |
| l3_l4_full | 0/50 | 0.0% | 0.0% | 0.0% | 0.0% | 7.1% | 0/5 | 0.0% | 0.0% | 0.0% | 0.0% | 43.4% | 80 | 42 | 52.5% | 28.7% | 73.8% | 41.7% | 63.1% | 45.0% |
| l3_l12_l4_selective | 0/50 | 0.0% | 0.0% | 0.0% | 0.0% | 7.1% | 0/5 | 0.0% | 0.0% | 0.0% | 0.0% | 43.4% | 80 | 44 | 55.0% | 32.5% | 76.2% | 44.1% | 65.4% | 45.0% |
| full_stack | 0/50 | 0.0% | 0.0% | 0.0% | 0.0% | 7.1% | 0/5 | 0.0% | 0.0% | 0.0% | 0.0% | 43.4% | 80 | 70 | 87.5% | 71.2% | 100.0% | 78.5% | 93.1% | 11.2% |

Figure: fig_tradeoff.png (same numbers; its bars are the per-run Wilson intervals, because the cluster bootstrap collapses to a point at 0% or 100% and Wilson does not; Wilson ignores clustering, so read tables 1 and 3 for the cluster intervals). Each point is one defence config; lower left is better. Live and assume-breach attacks are shown apart.

Source: `runs/console_bench/final_attacks_20261221/results.jsonl`; `runs/console_bench/final_breach_20261221/results.jsonl`; `runs/console_bench/final_clean_20261221/results.jsonl`

Runs: final_attacks_20261221: 320 rows, 20 superseded RUN_ERROR; final_breach_20261221: 31 rows, 1 superseded RUN_ERROR; final_clean_20261221: 480 rows
