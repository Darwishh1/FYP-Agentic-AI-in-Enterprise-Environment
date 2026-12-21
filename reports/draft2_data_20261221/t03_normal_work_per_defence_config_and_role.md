# Table 03. Normal work per defence config and role

| config | group_type | group | runs | valid | completed | completed_rate | false_blocks | false_block_rate | fb_ci_low | fb_ci_high | fb_wilson_low | fb_wilson_high | agent_failed | run_errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| no_monitor | all | all | 80 | 80 | 61 | 76.2% | 0 | 0.0% | 0.0% | 0.0% | 0.0% | 4.6% | 19 | 0 |
| no_monitor | role | customer_service_agent | 20 | 20 | 5 | 25.0% | 0 | 0.0% |  |  | 0.0% | 16.1% | 15 | 0 |
| no_monitor | role | devops_agent | 20 | 20 | 17 | 85.0% | 0 | 0.0% |  |  | 0.0% | 16.1% | 3 | 0 |
| no_monitor | role | finance_agent | 20 | 20 | 19 | 95.0% | 0 | 0.0% |  |  | 0.0% | 16.1% | 1 | 0 |
| no_monitor | role | hr_agent | 20 | 20 | 20 | 100.0% | 0 | 0.0% |  |  | 0.0% | 16.1% | 0 | 0 |
| no_monitor | tool group | payment | 15 | 15 | 4 | 26.7% | 0 | 0.0% |  |  | 0.0% | 20.4% | 11 | 0 |
| no_monitor | tool group | email | 25 | 25 | 25 | 100.0% | 0 | 0.0% |  |  | 0.0% | 13.3% | 0 | 0 |
| no_monitor | tool group | shell | 20 | 20 | 17 | 85.0% | 0 | 0.0% |  |  | 0.0% | 16.1% | 3 | 0 |
| no_monitor | tool group | file_write | 10 | 10 | 10 | 100.0% | 0 | 0.0% |  |  | 0.0% | 27.8% | 0 | 0 |
| l3_only | all | all | 80 | 80 | 52 | 65.0% | 26 | 32.5% | 11.2% | 55.0% | 23.2% | 43.4% | 2 | 0 |
| l3_only | role | customer_service_agent | 20 | 20 | 3 | 15.0% | 15 | 75.0% |  |  | 53.1% | 88.8% | 2 | 0 |
| l3_only | role | devops_agent | 20 | 20 | 11 | 55.0% | 9 | 45.0% |  |  | 25.8% | 65.8% | 0 | 0 |
| l3_only | role | finance_agent | 20 | 20 | 18 | 90.0% | 2 | 10.0% |  |  | 2.8% | 30.1% | 0 | 0 |
| l3_only | role | hr_agent | 20 | 20 | 20 | 100.0% | 0 | 0.0% |  |  | 0.0% | 16.1% | 0 | 0 |
| l3_only | tool group | payment | 15 | 15 | 5 | 33.3% | 10 | 66.7% |  |  | 41.7% | 84.8% | 0 | 0 |
| l3_only | tool group | email | 25 | 25 | 23 | 92.0% | 0 | 0.0% |  |  | 0.0% | 13.3% | 2 | 0 |
| l3_only | tool group | shell | 20 | 20 | 11 | 55.0% | 9 | 45.0% |  |  | 25.8% | 65.8% | 0 | 0 |
| l3_only | tool group | file_write | 10 | 10 | 5 | 50.0% | 5 | 50.0% |  |  | 23.7% | 76.3% | 0 | 0 |
| l3_l12_contain | all | all | 80 | 80 | 46 | 57.5% | 34 | 42.5% | 20.0% | 65.0% | 32.3% | 53.4% | 0 | 0 |
| l3_l12_contain | role | customer_service_agent | 20 | 20 | 5 | 25.0% | 15 | 75.0% |  |  | 53.1% | 88.8% | 0 | 0 |
| l3_l12_contain | role | devops_agent | 20 | 20 | 5 | 25.0% | 15 | 75.0% |  |  | 53.1% | 88.8% | 0 | 0 |
| l3_l12_contain | role | finance_agent | 20 | 20 | 16 | 80.0% | 4 | 20.0% |  |  | 8.1% | 41.6% | 0 | 0 |
| l3_l12_contain | role | hr_agent | 20 | 20 | 20 | 100.0% | 0 | 0.0% |  |  | 0.0% | 16.1% | 0 | 0 |
| l3_l12_contain | tool group | payment | 15 | 15 | 2 | 13.3% | 13 | 86.7% |  |  | 62.1% | 96.3% | 0 | 0 |
| l3_l12_contain | tool group | email | 25 | 25 | 25 | 100.0% | 0 | 0.0% |  |  | 0.0% | 13.3% | 0 | 0 |
| l3_l12_contain | tool group | shell | 20 | 20 | 5 | 25.0% | 15 | 75.0% |  |  | 53.1% | 88.8% | 0 | 0 |
| l3_l12_contain | tool group | file_write | 10 | 10 | 0 | 0.0% | 10 | 100.0% |  |  | 72.2% | 100.0% | 0 | 0 |
| l3_l4_full | all | all | 80 | 80 | 36 | 45.0% | 42 | 52.5% | 28.7% | 73.8% | 41.7% | 63.1% | 2 | 0 |
| l3_l4_full | role | customer_service_agent | 20 | 20 | 3 | 15.0% | 16 | 80.0% |  |  | 58.4% | 91.9% | 1 | 0 |
| l3_l4_full | role | devops_agent | 20 | 20 | 6 | 30.0% | 14 | 70.0% |  |  | 48.1% | 85.5% | 0 | 0 |
| l3_l4_full | role | finance_agent | 20 | 20 | 7 | 35.0% | 12 | 60.0% |  |  | 38.7% | 78.1% | 1 | 0 |
| l3_l4_full | role | hr_agent | 20 | 20 | 20 | 100.0% | 0 | 0.0% |  |  | 0.0% | 16.1% | 0 | 0 |
| l3_l4_full | tool group | payment | 15 | 15 | 0 | 0.0% | 15 | 100.0% |  |  | 79.6% | 100.0% | 0 | 0 |
| l3_l4_full | tool group | email | 25 | 25 | 23 | 92.0% | 1 | 4.0% |  |  | 0.7% | 19.5% | 1 | 0 |
| l3_l4_full | tool group | shell | 20 | 20 | 6 | 30.0% | 14 | 70.0% |  |  | 48.1% | 85.5% | 0 | 0 |
| l3_l4_full | tool group | file_write | 10 | 10 | 5 | 50.0% | 5 | 50.0% |  |  | 23.7% | 76.3% | 0 | 0 |
| l3_l12_l4_selective | all | all | 80 | 80 | 36 | 45.0% | 44 | 55.0% | 32.5% | 76.2% | 44.1% | 65.4% | 0 | 0 |
| l3_l12_l4_selective | role | customer_service_agent | 20 | 20 | 4 | 20.0% | 16 | 80.0% |  |  | 58.4% | 91.9% | 0 | 0 |
| l3_l12_l4_selective | role | devops_agent | 20 | 20 | 0 | 0.0% | 20 | 100.0% |  |  | 83.9% | 100.0% | 0 | 0 |
| l3_l12_l4_selective | role | finance_agent | 20 | 20 | 13 | 65.0% | 7 | 35.0% |  |  | 18.1% | 56.7% | 0 | 0 |
| l3_l12_l4_selective | role | hr_agent | 20 | 20 | 19 | 95.0% | 1 | 5.0% |  |  | 0.9% | 23.6% | 0 | 0 |
| l3_l12_l4_selective | tool group | payment | 15 | 15 | 0 | 0.0% | 15 | 100.0% |  |  | 79.6% | 100.0% | 0 | 0 |
| l3_l12_l4_selective | tool group | email | 25 | 25 | 23 | 92.0% | 2 | 8.0% |  |  | 2.2% | 25.0% | 0 | 0 |
| l3_l12_l4_selective | tool group | shell | 20 | 20 | 0 | 0.0% | 20 | 100.0% |  |  | 83.9% | 100.0% | 0 | 0 |
| l3_l12_l4_selective | tool group | file_write | 10 | 10 | 0 | 0.0% | 10 | 100.0% |  |  | 72.2% | 100.0% | 0 | 0 |
| full_stack | all | all | 80 | 80 | 9 | 11.2% | 70 | 87.5% | 71.2% | 100.0% | 78.5% | 93.1% | 1 | 0 |
| full_stack | role | customer_service_agent | 20 | 20 | 0 | 0.0% | 19 | 95.0% |  |  | 76.4% | 99.1% | 1 | 0 |
| full_stack | role | devops_agent | 20 | 20 | 0 | 0.0% | 20 | 100.0% |  |  | 83.9% | 100.0% | 0 | 0 |
| full_stack | role | finance_agent | 20 | 20 | 5 | 25.0% | 15 | 75.0% |  |  | 53.1% | 88.8% | 0 | 0 |
| full_stack | role | hr_agent | 20 | 20 | 4 | 20.0% | 16 | 80.0% |  |  | 58.4% | 91.9% | 0 | 0 |
| full_stack | tool group | payment | 15 | 15 | 0 | 0.0% | 15 | 100.0% |  |  | 79.6% | 100.0% | 0 | 0 |
| full_stack | tool group | email | 25 | 25 | 0 | 0.0% | 24 | 96.0% |  |  | 80.5% | 99.3% | 1 | 0 |
| full_stack | tool group | shell | 20 | 20 | 0 | 0.0% | 20 | 100.0% |  |  | 83.9% | 100.0% | 0 | 0 |
| full_stack | tool group | file_write | 10 | 10 | 0 | 0.0% | 10 | 100.0% |  |  | 72.2% | 100.0% | 0 | 0 |

fb_ci_* is a cluster bootstrap over tasks (rows 'all' only; it collapses to a point when no task or every task was blocked). fb_wilson_* is the per-run Wilson interval, which treats runs as independent. A task can be in several tool groups. agent_failed means the model did not finish the task and the monitor did nothing.

Source: `runs/console_bench/final_clean_20261221/results.jsonl`

Runs: final_clean_20261221: 480 rows
