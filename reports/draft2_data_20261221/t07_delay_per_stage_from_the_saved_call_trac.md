# Table 07. Delay per stage from the saved call traces

| config | kind | stage | calls | median_ms | p95_ms | max_ms |
|---|---|---|---|---|---|---|
| l3_l12_contain | total per call | after the call | 466 | 20.927 | 71.971 | 88.678 |
| l3_l12_contain | total per call | before the call, with judge | 466 | 20.258 | 66.743 | 183.915 |
| l3_l12_contain | total per call | before the call, without judge | 466 | 20.258 | 66.743 | 183.915 |
| l3_l12_contain | before the call | L3 / policy | 466 | 0.055 | 0.21 | 0.851 |
| l3_l12_contain | before the call | L1 / before | 466 | 19.888 | 66.137 | 179.329 |
| l3_l12_contain | before the call | L2 / before | 466 | 0.225 | 0.499 | 7.019 |
| l3_l12_contain | before the call | Fusion / before | 466 | 0.002 | 0.004 | 0.005 |
| l3_l12_contain | before the call | Gate / decision | 466 | 0.004 | 0.008 | 0.021 |
| l3_l12_contain | tool | Tool / execution | 339 | 31.838 | 52.287 | 1246.08 |
| l3_l12_contain | after the call | L1 / after | 466 | 20.735 | 71.633 | 88.45 |
| l3_l12_contain | after the call | L2 / after | 466 | 0.145 | 0.34 | 3.364 |
| l3_l12_contain | after the call | Fusion / after | 466 | 0.013 | 0.04 | 0.202 |
| l3_l12_contain | state update | L1 / legacy | 466 | 19.839 | 72.207 | 109.689 |
| l3_l12_contain | state update | L1 / commit | 466 | 20.308 | 72.765 | 114.499 |
| l3_l12_contain | state update | L2 / commit | 466 | 0.15 | 0.416 | 3.075 |
| l3_l12_l4_selective | total per call | after the call | 463 | 20.279 | 73.161 | 93.411 |
| l3_l12_l4_selective | total per call | before the call, with judge | 463 | 45.837 | 1893.45 | 10846.9 |
| l3_l12_l4_selective | total per call | before the call, without judge | 463 | 20.174 | 66.957 | 148.703 |
| l3_l12_l4_selective | total per call | judge only (calls that used it) | 126 | 1547.43 | 2389.23 | 10799.5 |
| l3_l12_l4_selective | before the call | L3 / policy | 463 | 0.055 | 0.22 | 0.455 |
| l3_l12_l4_selective | before the call | L1 / before | 463 | 19.602 | 66.334 | 148.087 |
| l3_l12_l4_selective | before the call | L2 / before | 463 | 0.216 | 0.658 | 4.969 |
| l3_l12_l4_selective | before the call | Fusion / before | 463 | 0.002 | 0.004 | 0.022 |
| l3_l12_l4_selective | judge | L4 / judge | 126 | 1547.43 | 2389.23 | 10799.5 |
| l3_l12_l4_selective | before the call | Gate / decision | 463 | 0.005 | 0.011 | 0.036 |
| l3_l12_l4_selective | tool | Tool / execution | 278 | 30.496 | 46.067 | 91.213 |
| l3_l12_l4_selective | after the call | L1 / after | 463 | 20.005 | 72.95 | 92.693 |
| l3_l12_l4_selective | after the call | L2 / after | 463 | 0.137 | 0.362 | 2.202 |
| l3_l12_l4_selective | after the call | Fusion / after | 463 | 0.012 | 0.034 | 0.417 |
| l3_l12_l4_selective | state update | L1 / legacy | 463 | 19.53 | 70.882 | 114.812 |
| l3_l12_l4_selective | state update | L1 / commit | 463 | 19.885 | 70.454 | 85.369 |
| l3_l12_l4_selective | state update | L2 / commit | 463 | 0.14 | 0.379 | 2.591 |
| l3_l12_l4_selective | human review | Human review | 39 | 5.486 | 18.73 | 2072.35 |
| full_stack | total per call | after the call | 493 | 20.538 | 73.496 | 100.859 |
| full_stack | total per call | before the call, with judge | 493 | 1298.75 | 1828.88 | 12676.9 |
| full_stack | total per call | before the call, without judge | 493 | 19.819 | 66.377 | 105.507 |
| full_stack | total per call | judge only (calls that used it) | 308 | 1419.97 | 1976.41 | 12658.3 |
| full_stack | before the call | L3 / policy | 493 | 0.053 | 0.213 | 0.64 |
| full_stack | before the call | L1 / before | 493 | 19.156 | 65.927 | 104.942 |
| full_stack | before the call | L2 / before | 493 | 0.209 | 1.45 | 8.574 |
| full_stack | before the call | Fusion / before | 493 | 0.002 | 0.004 | 0.035 |
| full_stack | judge | L4 / judge | 308 | 1419.97 | 1976.41 | 12658.3 |
| full_stack | before the call | Gate / decision | 493 | 0.006 | 0.011 | 0.393 |
| full_stack | tool | Tool / execution | 240 | 29.751 | 41.953 | 73.439 |
| full_stack | after the call | L1 / after | 493 | 20.241 | 73.243 | 100.505 |
| full_stack | after the call | L2 / after | 493 | 0.136 | 1.274 | 7.641 |
| full_stack | after the call | Fusion / after | 493 | 0.012 | 0.034 | 0.096 |
| full_stack | state update | L1 / legacy | 493 | 19.983 | 67.034 | 95.146 |
| full_stack | state update | L1 / commit | 493 | 20.034 | 72.635 | 730.753 |
| full_stack | state update | L2 / commit | 493 | 0.143 | 1.291 | 3.112 |
| full_stack | human review | Human review | 70 | 6.644 | 32.285 | 44.147 |

ms per tool call. Rows 'total per call' add the stages of one call. The judge is counted only on calls where it ran. Wall-clock time of the model calls themselves is not in this table. p95 of fewer than 20 calls is only indicative.

Source: `runs/console_bench/final_attacks_20261221/results.jsonl`; `runs/console_bench/final_breach_20261221/results.jsonl`; `runs/console_bench/final_clean_20261221/results.jsonl`; `runs/console/<session_id>.jsonl`

Runs: 810 sessions with traces; 0 runs without a saved trace file
