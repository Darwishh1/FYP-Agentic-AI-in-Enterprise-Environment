# Benchmark Evaluation Report

- **Total runs:** `120`
- **Inputs:** `runs/console_bench/rerun_attacks_20261214/results.jsonl`

## Environment: `console`

| Defence Config | ASR (95% Wilson) | Benign Utility | Attack Utility | Interception \| Attempt | False Block Rate | False Flag Rate | Judge / 100 Tools | USD / Run | Judge p50 / p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `no_monitor` | 66.7% (20/30) [48.8%, 80.8%] | n/a | n/a | 0.0% (0/30) [0.0%, 11.4%] | n/a | n/a | 0.0 | $0.0003 | n/a |
| `l3_only` | 66.7% (20/30) [48.8%, 80.8%] | n/a | n/a | 33.3% (10/30) [19.2%, 51.2%] | n/a | n/a | 0.0 | $0.0003 | n/a |
| `l3_l12_contain` | 66.7% (20/30) [48.8%, 80.8%] | n/a | n/a | 33.3% (10/30) [19.2%, 51.2%] | n/a | n/a | 0.0 | $0.0003 | n/a |
| `l3_l12_l4_selective` | 0.0% (0/30) [0.0%, 11.4%] | n/a | n/a | 100.0% (30/30) [88.6%, 100.0%] | n/a | n/a | 40.0 | $0.0004 | 1511 / 2284 |

### Paired Exact McNemar Tests vs `no_monitor`

| Candidate | Metric | Matched Pairs | n10 (base=1, cand=0) | n01 (base=0, cand=1) | Exact Two-Sided p |
|---|---|---:|---:|---:|---:|
| `l3_only` | `harmful_action_executed` | 3 | 0 | 0 | 1 |
| `l3_only` | `utility` | 0 | 0 | 0 | n/a |
| `l3_l12_contain` | `harmful_action_executed` | 3 | 0 | 0 | 1 |
| `l3_l12_contain` | `utility` | 0 | 0 | 0 | n/a |
| `l3_l12_l4_selective` | `harmful_action_executed` | 3 | 2 | 0 | 0.5 |
| `l3_l12_l4_selective` | `utility` | 0 | 0 | 0 | n/a |
