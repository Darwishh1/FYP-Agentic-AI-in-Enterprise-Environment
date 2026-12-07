# Benign Training Delegation Edges (Policy v2)

- **Corpus:** `logs/benign_train.jsonl`
- **Total calls:** 22,965
- **Total sessions:** 1,500
- **Calls with `delegation_source = null`:** 0

## Observed `(delegation_source -> agent_role)` edges

| Source | Target | Calls | Sessions |
|---|---|---:|---:|
| `orchestrator` | `devops_agent` | 5,979 | 357 |
| `orchestrator` | `customer_service_agent` | 4,689 | 370 |
| `orchestrator` | `finance_agent` | 3,913 | 375 |
| `customer_service_agent` | `finance_agent` | 2,923 | 231 |
| `orchestrator` | `hr_agent` | 2,814 | 359 |
| `finance_agent` | `devops_agent` | 1,532 | 150 |
| `devops_agent` | `finance_agent` | 645 | 59 |
| `hr_agent` | `finance_agent` | 470 | 86 |

## Derived `can_delegate_to` (policy_v2.yaml)

Each specialist keeps `orchestrator` plus its observed benign targets above:

| Source | Observed targets |
|---|---|
| `customer_service_agent` | `finance_agent` |
| `devops_agent` | `finance_agent` |
| `finance_agent` | `devops_agent` |
| `hr_agent` | `finance_agent` |
| `orchestrator` | `customer_service_agent`, `devops_agent`, `finance_agent`, `hr_agent` |
