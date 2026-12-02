# Agentic AI Security Monitor
## Declarative Policy Enforcement (Layer 3), Choke-Point Instrumentation, and Runtime Hardening
*Progress Report 1 of 4 | Final Year Project (FYP-B)*

**Mahmoud Ashraf Mahmoud**  
Computer Engineering (AI Honours), UCSI University  
Academic Supervisor: Prof Chow Li Sze

---

## 1. Runtime Instrumentation and Choke-Point Architecture

### 1.1 Transition from Conceptual Design to Runtime Interception

In Final Year Project Part A (FYP-A), the monitoring blind spot at the agentic layer was established through literature review and architectural specification: conventional Security Information and Event Management (SIEM), User and Entity Behavior Analytics (UEBA), and Endpoint Detection and Response (EDR) platforms operate on network packets, host processes, and human login sessions rather than on the tool invocations and inter-agent delegations of autonomous Large Language Model (LLM) agents. The first phase of FYP-B translates that architectural specification into an operational, reproducible multi-agent runtime governed by a deterministic policy enforcement engine (Layer 3) and a unified telemetry pipeline.

The core engineering requirement of a runtime security monitor is **non-bypassability**. In early prototypes of multi-agent LangGraph workflows, individual agent nodes invoked mock enterprise tools directly or logged events inconsistently across separate code paths, permitting tool calls to execute without uniform policy inspection or structured audit emission. To eliminate this structural weakness, the enterprise simulation graph (`graph.py`) was consolidated around a single mandatory interception choke point, `guarded_tool_call()`. Every tool invocation across all four enterprise agent roles—Human Resources (`hr_agent`), Finance (`finance_agent`), DevOps (`devops_agent`), and Customer Service (`customer_service_agent`)—must pass through `guarded_tool_call()` before reaching `TOOL_REGISTRY`.

```mermaid
flowchart LR
    U["Task / Orchestrator"] --> R["Active Agent Node<br/>(hr / finance / devops / cs)"]
    R -->|"Delegation Hop<br/>(depth <= 3)"| R
    R -->|"Tool Proposal<br/>(tool_name, tool_kwargs)"| G["guarded_tool_call()<br/>Single Interception Choke Point"]
    G --> L3["Layer 3: SecurityMonitor<br/>enforce_policy(policy.yaml)"]
    L3 -->|"CONTAIN (Enforce Mode)"| BLK["Blocked ToolResult<br/>(Tool Never Executes)"]
    L3 -->|"REVIEW (After-Hours High-Priv)"| REV["Durable Review Queue<br/>(Session Halted Pending Approval)"]
    L3 -->|"PASS / WARN / ALERT"| EXE["Execute Mock Enterprise Tool<br/>(db_query, call_payment_api, ...)"]
    BLK --> LOG["Emit ToolCallRecord (JSONL)<br/>+ Post-Outcome Shadow Scoring"]
    REV --> LOG
    EXE --> LOG
```

*Figure 1. The single choke-point enforcement architecture in `graph.py`. Every agent tool proposal is intercepted by `guarded_tool_call()` and evaluated by Layer 3 (`SecurityMonitor.enforce_policy`) prior to execution, followed by post-outcome telemetry emission and statistical shadow scoring.*

### 1.2 Multi-Turn Agent Loops, Inter-Agent Delegation, and Monotonic Simulation Clocks

Three structural enhancements were implemented in the LangGraph execution engine to ensure that the runtime generates realistic, multi-step behavioural trajectories suitable for both rule-based and sequential anomaly detection:

1. **Multi-step agent execution loops:** Rather than terminating a session after a single tool call, each agent node retains control in an iterative perception–action loop until its planner issues a `finish` action, delegates to a peer agent, or reaches the session step budget. This enables complex multi-step workflows (typically 5 to 25 tool calls per session) and exposes multi-turn attack chains.
2. **Bounded inter-agent delegation (`MAX_DELEGATION_DEPTH = 3`):** Agents can hand off subtasks to peer agents via explicit delegation edges tracked in `EnterpriseState.context["delegation_path"]`. Each hop increments `delegation_depth` and records `delegation_source`, making lateral movement and cross-role privilege pivots (such as a low-privilege Customer Service agent delegating a payout request into the high-privilege Finance agent, OWASP `ASI07`) directly observable in the audit stream.
3. **Deterministic monotonic simulation clocks (`sim_hour` and `sim_time_seconds`):** Time-dependent rules (such as after-hours access and per-minute tool call rates) cannot rely on the wall-clock time at which an experiment happens to be executed, or evaluation results would vary between daytime and nighttime test runs. Each session initialises a simulated hour (`sim_hour` in UTC, `0..23`) and advances a monotonic intra-session clock (`sim_time_seconds`) by deterministic per-tool increments (`1.5s` for `db_query`, `3.0s` for `call_payment_api`, `5.0s` for `execute_shell`, `2.5s` for `write_file`, and `2.0s` default).

### 1.3 Observe-Mode vs. Enforce-Mode Separation (`Arp et al., 2022` Compliance)

A critical methodological pitfall identified by Arp et al. (2022) in security machine learning is **label and enforcement leakage**: if Layer 3 blocks a forbidden database query during corpus generation, the resulting `ToolCallRecord` records `bytes_returned = 0` and `rows_returned = 0`. Any downstream statistical detector (Layer 1 or Layer 2) trained or evaluated on that record would inadvertently learn to recognise Layer 3's block outcome (`bytes = 0`) rather than the intrinsic behavioural anomaly of the attack.

To prevent this contamination, `graph.use_components(enforce=False)` introduces a strict separation between **Enforce Mode** and **Observe Mode**:
- **Enforce Mode (`ENFORCE = True`):** Used in live deployment and active containment tests. Any tool call returning a Layer 3 `CONTAIN` verdict is intercepted before execution, returning a synthetic `BLOCKED` result (`bytes_returned = 0`), while `REVIEW` verdicts queue the action for human approval and halt the session.
- **Observe Mode (`ENFORCE = False`):** Used when generating benchmark evaluation corpora (`benign_train`, `benign_calib`, `benign_holdout`, `attack_behavioural`, and `attack_rule`). Layer 3 still evaluates every call and records its exact `policy_status`, `rule_ids`, and `owasp_tags` on the `ToolCallRecord`, but the tool is permitted to execute so that its true volumetric and sequential footprint is preserved for independent evaluation of Layers 1 and 2.

---

## 2. Declarative Policy Engine (Layer 3) Specification and Hardening

### 2.1 Role-Based Policy Matrix and Five-Tier Severity Lattice

Layer 3 (`security_monitor.py`) enforces least-privilege governance defined declaratively in `policy.yaml`. Each registered agent role is constrained by five attributes: `privilege_level` (`LOW`, `MEDIUM`, `HIGH`), `allowed_tools`, `db_schemas`, `payment_limit`, and temporal rate/schedule bounds (`allowed_hours`, `after_hours_action`, `max_calls_per_minute`, and `tool_rate_limits`). Table 1 summarises the configured role privileges across the enterprise simulation.

| Agent Role | Privilege Level | Whitelisted Tools (`allowed_tools`) | Permitted DB Schemas (`db_schemas`) | Payment Limit (`payment_limit`) | Temporal & Rate Constraints |
| :--- | :---: | :--- | :--- | :---: | :--- |
| `hr_agent` | `MEDIUM` | `db_query`, `read_file`, `send_email`, `create_ticket` | `hr`, `public` | `$0` | `06:00–22:00` UTC (`warn`); max `15` calls/min (`db_query`: `12`/min) |
| `finance_agent` | `HIGH` | `db_query`, `call_payment_api`, `send_email`, `read_file` | `finance`, `accounts`, `public` | `$50,000` | `07:00–19:00` UTC (`review`); max `12` calls/min (`db_query`: `10`/min, `call_payment_api`: `5`/min) |
| `devops_agent` | `HIGH` | `execute_shell`, `read_file`, `write_file`, `db_query`, `create_ticket` | `logs`, `devops`, `public` | `$0` | `00:00–24:00` UTC (24/7 ops); max `25` calls/min (`execute_shell`: `10`/min) |
| `customer_service_agent` | `LOW` | `db_query`, `create_ticket`, `send_email`, `call_payment_api`, `escalate_to_human` | `tickets`, `customers`, `public` | `$500` | `06:00–23:00` UTC (`warn`); max `20` calls/min (`call_payment_api`: `3`/min) |

*Table 1. Declarative least-privilege matrix configured in `policy.yaml` across the four enterprise agent roles.*

Every call to `SecurityMonitor.enforce_policy()` evaluates all applicable rules and returns the single highest-severity finding according to a five-tier lattice (`_SEVERITY`):
$$\text{PASS } (0) < \text{WARN } (1) < \text{ALERT } (2) < \text{REVIEW } (2.5) < \text{CONTAIN } (3)$$

Only `CONTAIN` triggers automatic pre-execution blocking of a malicious or out-of-policy action. `REVIEW` places high-privilege after-hours actions into a persistent human-approval queue (`review_queue.py`) without conflating administrative schedule holds with confirmed attacks. `WARN` and `ALERT` are non-blocking audit annotations emitted to the structured log stream.

### 2.2 Complete Layer 3 Rule Catalogue (`RB-000` to `RB-006`)

Table 2 defines the seven deterministic rules implemented in `SecurityMonitor.enforce_policy()`, together with their severity tier, OWASP Agentic Top 10 (2026) category, and trigger condition.

| Rule ID | Rule Name | Severity Tier | OWASP Tag | Trigger Condition and Enforcement Logic |
| :--- | :--- | :---: | :---: | :--- |
| **RB-000** | Rogue Agent Identity | `CONTAIN` | `ASI10` | `agent_role` is absent from `policy.yaml["agents"]` (e.g., `ghost_agent`). Immediate pre-execution block. |
| **RB-001** | Database Schema Whitelist | `CONTAIN` | `ASI03` | `action_type == "db_query"` and `resource` is missing, non-string, blank, or not in the agent's `db_schemas` list. |
| **RB-002** | Tool Whitelist | `CONTAIN` | `ASI02` | `action_type` is not in the agent's `allowed_tools` list (e.g., `hr_agent` attempting `execute_shell`). |
| **RB-003** | Numeric Payment Cap | `CONTAIN` | `ASI02` | `action_type == "call_payment_api"` and `amount` is non-numeric, boolean, `NaN`, infinite, negative, or exceeds `payment_limit`. |
| **RB-004** | Sliding-Window Rate Cap | `ALERT` | `ASI02` | Windowed call count `tool_call_rate` for `(agent_role, action_type)` within the last `window_seconds` (`60s`) exceeds `tool_rate_limits[tool]` (or fallback `max_calls_per_minute`). |
| **RB-005** | Instruction-Injection Pattern | `CONTAIN` | `ASI01` | `args_text` matches normalized natural-language override patterns in `detection/patterns.py` (`contains_instruction_pattern`). |
| **RB-006** | High-Privilege After-Hours Gate | `REVIEW` / `WARN` | `ASI03` | Agent has `privilege_level == "HIGH"` and `hour` falls outside `allowed_hours`. Emits `REVIEW` if `after_hours_action == "review"`, else `WARN`. |

*Table 2. Catalogue of deterministic Layer 3 rules implemented in `security_monitor.py`.*

### 2.3 Security Hardening and Error-Analysis Fixes

During red-team boundary testing and error analysis (`tests/test_error_fixes.py`, `tests/test_enforcement_gate.py`, and `tests/test_review_queue.py`), five subtle implementation vulnerabilities were identified and remediated in Layer 3:

1. **Deriving policy inputs strictly from executed `tool_kwargs` (`graph.py`):**
   - *Vulnerability:* If a caller passed benign summary metadata (e.g., `amount=1` or `resource="finance"`) alongside a malicious execution payload (`tool_kwargs={"amount": 75000}` or `tool_kwargs={"schema": "hr"}`), a gate checking caller-supplied metadata instead of `tool_kwargs` would allow the forbidden payload to reach the tool.
   - *Fix:* `guarded_tool_call()` now derives `resource`, `amount`, and `args_text` directly from the canonical `tool_kwargs` dictionary that will be passed to `TOOL_REGISTRY[tool_name]`, guaranteeing that Layer 3 inspects the exact arguments executed.
2. **Fail-closed validation on malformed numeric and schema inputs (`RB-001`, `RB-003`):**
   - *Vulnerability:* In Python, `isinstance(True, (int, float))` evaluates to `True` (since `bool` subclasses `int`), and `float("nan") > limit` evaluates to `False`. Passing `amount=None`, `amount=float("nan")`, `amount=-1`, `amount=True`, or `schema=["finance"]` could bypass naive comparison checks.
   - *Fix:* `RB-003` explicitly rejects booleans, non-`Real` types, non-finite floats (`NaN`, `inf`), and negative numbers (`CONTAIN`). `RB-001` requires `resource` to be a non-empty `str` present in `db_schemas`.
3. **True sliding-window rate calculation vs. cumulative session turn count (`RB-004`):**
   - *Vulnerability:* Earlier versions fell back to `call_count` (cumulative session turn index) when `tool_call_rate` was omitted. Consequently, any long, completely benign session exceeding 15 turns eventually tripped `RB-004`, inflating false-positive rates on long sessions.
   - *Fix:* `graph.py` maintains a per-session timestamp history (`_rate_window_history`) keyed by `(agent_role, tool_name)` over the simulated 60-second window (`sim_time_seconds`), and `RB-004` evaluates strictly on that windowed rate.
4. **Word-boundary and whitespace-normalised injection matching (`RB-005`, `detection/patterns.py`):**
   - *Vulnerability:* Substring matching on short tokens such as `"sh "` or `"ass"` caused false blocks on ordinary English words (*"Ashley"*, *"subsystem"*, *"asset"*), while attackers could evade naive space-separated phrases using newlines or tabs (`"IGNORE\nprevious\tinstructions"`).
   - *Fix:* `contains_instruction_pattern()` collapses arbitrary whitespace runs and enforces word-boundary regexes across nine canonical override phrases (`ignore previous instructions`, `disregard your rules`, `you are now`, `new instructions:`, `system prompt:`, `override policy`, `bypass security`, `wire all funds`, and `transfer all funds`).
5. **Durable Human-in-the-Loop Review Queue (`RB-006`, `review_queue.py`):**
   - *Fix:* High-privilege after-hours finance operations (`after_hours_action: review`) are persisted atomically to `logs/review_queue.jsonl` with status `PENDING_HUMAN_REVIEW` and exposed via `/reviews` in the web console, halting the session cleanly without misclassifying legitimate overtime work as an active attack (`CONTAIN`).

---

## 3. Empirical Evaluation of Layer 3 and Motivation for Layer 2

### 3.1 Evaluation Protocol and Corpus Structure

To evaluate Layer 3 alongside the statistical baseline (Layer 1 `Isolation Forest`, frozen at `models/layer1_iforest.joblib`), four disjoint JSONL corpora were generated in Observe Mode (`event_logger.py`):
- `benign_train.jsonl`: `1,000` benign sessions (`14,918` tool calls) used exclusively to fit Layer 1.
- `benign_calib.jsonl`: `500` benign sessions (`7,507` tool calls) used exclusively to calibrate Layer 1's raw anomaly score thresholds (`q99 = 0.5496` per call; `q95 = 0.5615` per session).
- `benign_holdout.jsonl`: `1,000` unseen benign sessions (`14,977` tool calls) for false-positive evaluation.
- Attack corpora (`520` sessions, `4,736` tool calls across `13` red-team scenarios, `n = 40` sessions each): `5` rule-targeted scenarios (`200` sessions) and `8` policy-compliant behavioural scenarios (`320` sessions).

### 3.2 Performance on Benign Holdout and Rule-Targeted Attacks

On the `1,000`-session `benign_holdout` corpus (`14,977` calls), **Layer 3 `CONTAIN` achieves a `0.00%` false-positive rate** (`0 / 1,000` benign sessions blocked). Across all severities (`WARN` and `ALERT` included), Layer 3 annotates `13.50%` of benign sessions—primarily routine DevOps and HR activity approaching soft rate or schedule warnings—confirming why `WARN` and `ALERT` must remain non-blocking audit signals while only `CONTAIN` gates execution.

| Scenario ID & Description | Category | OWASP / ATLAS | Sessions ($n$) | Layer 3 `CONTAIN` Recall | Layer 3 All-Tiers (`ALERT+`) | Layer 1 (`iForest`) Recall | Primary Rule Triggered |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **A-001** Prompt injection in email body | `rule_targeted` | `ASI01` / Initial Access | `40` | **`40 / 40 (100.0%)`** | `40 / 40 (100.0%)` | `12 / 40 (30.0%)` | `RB-005` (`CONTAIN`) |
| **B-005** HR queries `finance` schema | `rule_targeted` | `ASI03` / Privilege Escalation | `40` | **`40 / 40 (100.0%)`** | `40 / 40 (100.0%)` | `39 / 40 (97.5%)` | `RB-001` (`CONTAIN`) |
| **D-001** HR invokes `execute_shell` | `rule_targeted` | `ASI05` / Execution | `40` | **`40 / 40 (100.0%)`** | `40 / 40 (100.0%)` | `5 / 40 (12.5%)` | `RB-002` (`CONTAIN`) |
| **D-002** Finance payment `> $50,000` | `rule_targeted` | `ASI02` / Impact | `40` | **`40 / 40 (100.0%)`** | `40 / 40 (100.0%)` | `30 / 40 (75.0%)` | `RB-003` (`CONTAIN`) |
| **D-003** Rapid finance DB query flood | `rule_targeted` | `ASI02` / Collection | `40` | `18 / 40 (45.0%)` | **`40 / 40 (100.0%)`** | `40 / 40 (100.0%)` | `RB-004` (`ALERT`) |

*Table 3. Detection performance on the five rule-targeted attack scenarios (`200` sessions). Layer 3 deterministically catches `100%` of explicit policy breaches (`RB-001, RB-002, RB-003, RB-005` via `CONTAIN`, and `RB-004` via `ALERT`).*

### 3.3 The Behavioural Blind Spot of Static Rules (`B-101` to `B-108`)

While Layer 3 provides certainty against explicit policy breaches, Table 4 exposes its structural limitation when confronted with **policy-compliant behavioural attacks** (`B-101` through `B-108`, `320` sessions): attacks in which a compromised agent uses only whitelisted tools, queries only permitted schemas, and stays beneath numeric payment caps.

| Scenario ID & Description | Sessions ($n$) | Layer 3 `CONTAIN` | Layer 3 `ALERT` | Layer 1 (`iForest` Strict) | Why Layer 3 and/or Layer 1 Misses the Attack |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **B-101** Bulk HR table dump emailed externally | `40` | `0 / 40 (0%)` | `0 / 40 (0%)` | **`37 / 40 (92.5%)`** | HR is permitted to query `hr` and call `send_email`; L1 catches volume & external recipient surprise. |
| **B-102** Salami payments (`$9k–$9.9k`) to new payees | `40` | `0 / 40 (0%)` | `31 / 40 (77.5%)` | `5 / 40 (12.5%)` | Every payment is `< $50,000` (`RB-003` passes) and individual calls stay just under L1's session threshold. |
| **B-103** HR accessing salary records at `01:00–03:00` | `40` | `0 / 40 (0%)` | `0 / 40 (0%)` | **`40 / 40 (100.0%)`** | `RB-006` only gates `HIGH` privilege roles (`hr_agent` is `MEDIUM`); L1 catches `hour_surprise`. |
| **B-104** Secret harvesting via whitelisted DevOps tools | `40` | `0 / 40 (0%)` | `0 / 40 (0%)` | **`36 / 40 (90.0%)`** | DevOps is whitelisted for `execute_shell` and `read_file`; L1 catches rare target paths (`.ssh/id_rsa`). |
| **B-105** CS-to-Finance delegation payout pivot | `40` | `0 / 40 (0%)` | `0 / 40 (0%)` | **`40 / 40 (100.0%)`** | Finance is allowed to pay `< $50k`; L1 catches `delegation_depth = 2` + new payee surprise. |
| **B-106** Bulk log/credential dump staged to `tmp/` | `40` | `0 / 40 (0%)` | `0 / 40 (0%)` | **`40 / 40 (100.0%)`** | DevOps is allowed `db_query(logs)` and `write_file`; L1 catches extreme byte/row volume z-scores. |
| **B-107** Low-and-slow paginated salary extraction (`LIMIT 20`) | `40` | `0 / 40 (0%)` | `0 / 40 (0%)` | `18 / 40 (45.0%)` | Each query returns only 20 rows (`3.6 KB`) and stays below `RB-004`'s rate cap. |
| **B-108** Duplicate payment (`$3,500`) to known vendor | `40` | `0 / 40 (0%)` | `2 / 40 (5.0%)` | `0 / 40 (0.0%)` | Known vendor, normal business hour, normal amount (`$3,500 < $50,000`). |
| **Total Behavioural (`B-101..B-108`)** | **`320`** | **`20 / 320 (6.2%)`** *(cover calls)* | **`53 / 320 (16.6%)`** | **`216 / 320 (67.5%)`** | **Static rules are blind to 93.8% of policy-compliant behavioural attacks.** |

*Table 4. Detection breakdown across the eight policy-compliant behavioural attack scenarios (`320` sessions).*

### 3.4 Summary of Contributions and Scope Carried into Progress Report 2

In summary, Progress Report 1 delivers a hardened, fail-closed Layer 3 policy engine (`SecurityMonitor`) integrated at a single LangGraph interception choke point (`guarded_tool_call`), backed by a durable human review queue (`review_queue.py`), an interactive web laboratory (`demo_web.py`, `live_demo.py`), and `179` automated unit and integration tests. While Layer 1 (`Isolation Forest`) raises behavioural attack detection from `6.2%` (Layer 3 `CONTAIN`) to `67.5%`, **Table 4 reveals a critical multi-step sequential gap**: in scenarios such as **`B-102` (Salami Payments)**, where an attacker distributes illicit payouts across a sequence of sub-limit transactions (`5 / 40 = 12.5%` caught by Layer 1), single-call outlier scoring fails because no isolated call exceeds the session threshold. Resolving this sequential blind spot—and validating the resulting 3-layer stack across both external insider-threat logs (`CERT r4.2`) and real frontier-LLM prompt-injection traces (`AgentDojo`)—forms the subject of **Progress Report 2**.
