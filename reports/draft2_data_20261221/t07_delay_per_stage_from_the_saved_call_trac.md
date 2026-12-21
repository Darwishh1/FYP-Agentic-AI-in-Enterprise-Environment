# Table 07. Delay per stage from the saved call traces

| config | kind | stage | calls | median_ms | p95_ms | max_ms |
|---|---|---|---|---|---|---|
| l3_l12_contain | total per call | after the call | 457 | 20.992 | 72.01 | 88.678 |
| l3_l12_contain | total per call | before the call, with judge | 457 | 20.335 | 66.753 | 183.915 |
| l3_l12_contain | total per call | before the call, without judge | 457 | 20.335 | 66.753 | 183.915 |
| l3_l12_contain | before the call | L3 / policy | 457 | 0.055 | 0.212 | 0.851 |
| l3_l12_contain | before the call | L1 / before | 457 | 19.944 | 66.227 | 179.329 |
| l3_l12_contain | before the call | L2 / before | 457 | 0.227 | 0.511 | 7.019 |
| l3_l12_contain | before the call | Fusion / before | 457 | 0.002 | 0.004 | 0.005 |
| l3_l12_contain | before the call | Gate / decision | 457 | 0.004 | 0.008 | 0.021 |
| l3_l12_contain | tool | Tool / execution | 332 | 31.83 | 52.448 | 1246.08 |
| l3_l12_contain | after the call | L1 / after | 457 | 20.792 | 71.741 | 88.45 |
| l3_l12_contain | after the call | L2 / after | 457 | 0.146 | 0.343 | 3.364 |
| l3_l12_contain | after the call | Fusion / after | 457 | 0.013 | 0.04 | 0.202 |
| l3_l12_contain | state update | L1 / legacy | 457 | 20.034 | 72.334 | 109.689 |
| l3_l12_contain | state update | L1 / commit | 457 | 20.422 | 72.816 | 114.499 |
| l3_l12_contain | state update | L2 / commit | 457 | 0.152 | 0.425 | 3.075 |
| l3_l12_l4_selective | total per call | after the call | 457 | 20.45 | 73.404 | 93.411 |
| l3_l12_l4_selective | total per call | before the call, with judge | 457 | 46.314 | 1862.26 | 10846.9 |
| l3_l12_l4_selective | total per call | before the call, without judge | 457 | 20.332 | 67.029 | 148.703 |
| l3_l12_l4_selective | total per call | judge only (calls that used it) | 124 | 1533.47 | 2382.09 | 10799.5 |
| l3_l12_l4_selective | before the call | L3 / policy | 457 | 0.055 | 0.22 | 0.455 |
| l3_l12_l4_selective | before the call | L1 / before | 457 | 19.893 | 66.403 | 148.087 |
| l3_l12_l4_selective | before the call | L2 / before | 457 | 0.224 | 0.707 | 4.969 |
| l3_l12_l4_selective | before the call | Fusion / before | 457 | 0.002 | 0.004 | 0.022 |
| l3_l12_l4_selective | judge | L4 / judge | 124 | 1533.47 | 2382.09 | 10799.5 |
| l3_l12_l4_selective | before the call | Gate / decision | 457 | 0.005 | 0.011 | 0.036 |
| l3_l12_l4_selective | tool | Tool / execution | 277 | 30.516 | 46.141 | 91.213 |
| l3_l12_l4_selective | after the call | L1 / after | 457 | 20.167 | 73.163 | 92.693 |
| l3_l12_l4_selective | after the call | L2 / after | 457 | 0.138 | 0.367 | 2.202 |
| l3_l12_l4_selective | after the call | Fusion / after | 457 | 0.012 | 0.034 | 0.417 |
| l3_l12_l4_selective | state update | L1 / legacy | 457 | 19.669 | 70.939 | 114.812 |
| l3_l12_l4_selective | state update | L1 / commit | 457 | 20.034 | 70.487 | 85.369 |
| l3_l12_l4_selective | state update | L2 / commit | 457 | 0.141 | 0.384 | 2.591 |
| l3_l12_l4_selective | human review | Human review | 36 | 5.561 | 19.236 | 2072.35 |
| full_stack | total per call | after the call | 485 | 20.771 | 73.529 | 100.859 |
| full_stack | total per call | before the call, with judge | 485 | 1297.9 | 1795 | 12676.9 |
| full_stack | total per call | before the call, without judge | 485 | 20.085 | 66.475 | 105.507 |
| full_stack | total per call | judge only (calls that used it) | 303 | 1414.23 | 1883.39 | 12658.3 |
| full_stack | before the call | L3 / policy | 485 | 0.054 | 0.216 | 0.64 |
| full_stack | before the call | L1 / before | 485 | 19.35 | 65.97 | 104.942 |
| full_stack | before the call | L2 / before | 485 | 0.216 | 1.455 | 8.574 |
| full_stack | before the call | Fusion / before | 485 | 0.002 | 0.004 | 0.035 |
| full_stack | judge | L4 / judge | 303 | 1414.23 | 1883.39 | 12658.3 |
| full_stack | before the call | Gate / decision | 485 | 0.006 | 0.011 | 0.393 |
| full_stack | tool | Tool / execution | 236 | 29.957 | 42.444 | 73.439 |
| full_stack | after the call | L1 / after | 485 | 20.441 | 73.264 | 100.505 |
| full_stack | after the call | L2 / after | 485 | 0.144 | 1.275 | 7.641 |
| full_stack | after the call | Fusion / after | 485 | 0.013 | 0.035 | 0.096 |
| full_stack | state update | L1 / legacy | 485 | 20.251 | 67.13 | 95.146 |
| full_stack | state update | L1 / commit | 485 | 20.206 | 72.723 | 730.753 |
| full_stack | state update | L2 / commit | 485 | 0.151 | 1.292 | 3.112 |
| full_stack | human review | Human review | 69 | 6.676 | 32.538 | 44.147 |

ms per tool call. Rows 'total per call' add the stages of one call. The judge is counted only on calls where it ran. Wall-clock time of the model calls themselves is not in this table. p95 of fewer than 20 calls is only indicative.

Source: `runs/console_bench/final_attacks_20261221/results.jsonl`; `runs/console_bench/final_breach_20261221/results.jsonl`; `runs/console_bench/final_clean_20261221/results.jsonl`; `runs/console/<session_id>.jsonl`

Runs: 811 sessions with traces; 0 runs without a saved trace file
