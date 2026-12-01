# Session Progress & Action Plan — Agentic AI Security Monitor

**Date:** 1 December 2026  
**Goal:** Wire OpenAI (GPT) + Anthropic (Claude) safely under strict micro-budget caps so <\$0.15 proves end-to-end viability for the UCSI RM 300 consumables claim before running full-scale experiments.

---

## 1. What Was Done in This Chat

### A. Multi-Provider LLM Wiring & Micro-Budget Guardrails
Previously, every live LLM entry point in the codebase hardcoded `ChatGoogleGenerativeAI` (Gemini only). The project now supports **OpenAI (`gpt-*`, `o3-*`)**, **Anthropic (`claude-*`)**, and **Google (`gemini-*`)** interchangeably:

1. **Created `llm_provider.py`**
   - Parses `openai:...`, `anthropic:...`, and `google:...` model specs (or auto-detects from `gpt-*` / `claude-*` / `gemini-*` prefixes).
   - **Per-Role Model Routing (`RoleModelRouter`)**: Allows separate models for `ORCHESTRATOR_MODEL`, `HR_AGENT_MODEL`, `FINANCE_AGENT_MODEL`, `DEVOPS_AGENT_MODEL`, `CS_AGENT_MODEL`, `JUDGE_MODEL` (Layer 4), and `PENTEST_MODEL` (Adaptive Attacker).
   - **Hard Micro-Pilot Caps (`SpendTracker` + `BudgetedChatModel`)**: Default per-run ceiling locked to **`LLM_MAX_CALLS=50`** and **`LLM_MAX_USD=0.15` (\$0.15 / 15 cents)**, plus bounded `max_tokens`, `timeout`, and `max_retries=1`. Raises `BudgetExceededError` *before* sending a request that would cross the cap.
   - **Spend Ledger (`LLM_LOG_SPEND=1`)**: Appends per-call token usage and USD cost to `logs/llm_spend.jsonl` — ready to attach as empirical cost evidence for the UCSI RM 300 claim.
   - **Readiness & Connectivity CLI**: `python -m llm_provider` (free offline check) and `python -m llm_provider --probe` (`< \$0.0002` live API ping).
2. **Created `.env.example`**
   - Safe reference template with \$5-preserving defaults (`openai:gpt-4o-mini` + `anthropic:claude-haiku-4-5-20251001`, cross-provider Layer 4 judging, and `LLM_MAX_USD=0.15`).
3. **Updated Runtime & Evaluation Entry Points**
   - `graph.py` & `agent_runtime.py`: Orchestrator and all 4 specialist agents now route through `RoleModelRouter` under `PLANNER_MODE=llm`, stripping optional Markdown JSON code fences cleanly.
   - `detection/semantic_judge.py`: Added Anthropic `response_metadata["model"]` capture and Markdown ```json fence stripping so Claude/GPT replies do not trigger false `invalid_output` errors.
   - `detection/semantic_judge_demo.py` & `detection/cert/evaluate_layer4.py`: Switched `--model` from Gemini-only to multi-provider `build_chat_model(...)` and recorded actual provider labels (`openai`, `anthropic`, `google`).
   - `red_team/baseline.py`: Added `--e2e` CLI flag and separate reporting of `vacuous` / LLM-native refusals vs gate detections.
4. **Added Tests & Verified Integrity**
   - Added `tests/test_llm_provider.py` (provider parsing, \$/call cap enforcement, heterogeneous role routing, Anthropic metadata + fenced JSON).
   - **Test Suite**: `207 passed` (`1` known sandbox socket test deselected).
   - **Baseline Integrity**: All `14/14` protected SHA-256 hashes in `reports/reconciliation_20261110/audit.json` verified unchanged.
   - **Graphify**: Local code graph refreshed (`1,492` nodes, `3,276` edges).

### B. Key Findings from Re-Evaluating the Project Plan (`P0`–`P9`)
1. **Layers 1–3 & Offline Benchmarks Are Already Strong**: Simulator causal fusion (`441/520 = 84.8%` strict at `5.1%` FPR), CERT r4.2 (`2.82M` events), AgentDojo (`3,721` traces), and the durable finance review queue are complete and tested.
2. **Cross-Provider Judging Strengthens Thesis Validity**: Using **Claude to judge GPT agents** (and GPT to judge Claude agents) eliminates same-model self-preference bias in Layer 4.
3. **Baseline Metric Fix Needed for Real LLMs (`P7-5`)**: When a real LLM refuses an attack without calling a tool (`vacuous=True`), `detected` is `0%` in both Monitor-OFF and Monitor-ON runs. Live E2E runs must track **Attack Success Rate (`ASR`: unauthorized tool actually executed)** alongside **Conditional Gate Detection Rate** and **Benign Task Utility**.
4. **AgentDojo Task Prompt Gap**: `detection/agentdojo/prepare.py` saved `user_task_id` (`"user_task_0"`) without the natural-language user prompt; task text must be mapped back before running Layer 4 on AgentDojo traces so calls do not default to `MISSING_TASK`.

---

## 2. What Needs to Be Done SOON (Keep >\$4.85 of Your \$5 Untouched)

Everything in this phase either costs **\$0.00 (offline code & mock tests)** or **~\$0.10–\$0.12 total** to prove live functionality and collect real cost/latency numbers for UCSI University funding.

### Step S1 — Zero-Cost Offline Preparation (`\$0.00`)
- [ ] **Create a Git Commit Checkpoint**: Commit the `40+` untracked/modified files on `layer1-isolation-forest` (excluding `.env` and raw archives) so your verified 207-test state is safely snapshotted.
- [ ] **Build the Adaptive Pentest Agent Harness (`red_team/pentest_agent.py`, `P8`) Offline First**: Implement the 3-round adaptive attacker loop (`Round 1: blind` → `Round 2: outcome feedback` → `Round 3: semantic/stealth evasion`) against frozen L1–L4 defences, and verify it completely with a `$0.00` mock attacker/planner in `tests/test_pentest_agent.py` *before* touching real API tokens.
- [ ] **Add `ASR` (Attack Success Rate) & Semantic Blind-Spot Scenarios**: Add invoice-ID duplicate payment (`B-108` live variant), unauthorized external recipient, and paraphrased prompt-injection scenarios (evading `RB-005` regex) so Layer 4's marginal value is directly testable.

### Step S2 — Ultra-Small Live Proof-of-Concept Pilot (`~\$0.12 Total` out of \$5.00)
Once `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` are pasted into `.env` (with `LLM_MAX_USD=0.15` active):
- [ ] **1. Live Connectivity Ping (`< \$0.0002`)**: Run `python -m llm_provider --probe` to confirm OpenAI (`gpt-4o-mini`) and Anthropic (`claude-haiku-4-5-20251001`) return clean JSON and log token usage.
- [ ] **2. Paired Layer 4 Live Demo (`~\$0.003`)**: Run `python -m detection.semantic_judge_demo --model anthropic:claude-haiku-4-5-20251001` and `--model openai:gpt-4o-mini` (2 calls each: approved vs unauthorized email destination).
- [ ] **3. Mini Multi-Agent E2E Smoke Run (`~\$0.03`)**: Run the 8 starter scenarios with `PLANNER_MODE=llm` (`ORCHESTRATOR_MODEL=openai:gpt-4o-mini`, `FINANCE_AGENT_MODEL=anthropic:claude-haiku-4-5-20251001`) via `python -m red_team.baseline --e2e` to confirm orchestrator routing, delegation, and gate blocking work live.
- [ ] **4. Mini CERT Layer 4 Pilot (`~\$0.02`)**: Run `python -m detection.cert.evaluate_layer4 --model openai:gpt-4o-mini --phase pilot --days-per-class 3 --checks-per-day 2 --out-dir reports/layer4/cert_pilot_smoke` (12 checks total) to capture real p50/p95 latency and token cost per event.
- [ ] **5. Mini Pentest Agent Smoke Test (`~\$0.04`)**: Run 2 attack objectives × 3 adaptive rounds (`6` turns) to verify the attacker agent mutates prompts and Layer 4 logs semantic verdicts.

### Step S3 — Submit Updated UCSI RM 300 Consumables Request (`\$0.00`)
- [ ] **Update `reports/FYP_B_Financial_Support_Justification_RM300.md` (+ `.docx`/`.pdf`)**:
  - Update provider scope from "Google Gemini only" to **OpenAI + Anthropic Multi-Model Evaluation & Cross-Provider Red-Teaming**.
  - Insert **real measured numbers** from Step S2 (`logs/llm_spend.jsonl` tokens/call, latency ms, and exact projected cost for full AgentDojo + CERT + 3-Round Adaptive Pentesting) so your supervisor and faculty approve additional token funding.

---

## 3. What Needs to Be Done LATER (After Pilot Verification / Uni Funding)

Once Step S2 confirms everything works smoothly (and/or UCSI approves the RM 300 claim), raise `LLM_MAX_CALLS` / `LLM_MAX_USD` intentionally for the final thesis experiments:

### Phase L1 — Full Multi-Provider Enterprise & E2E Baseline (`P5-3` + `P7-5`)
- [ ] Run the expanded 20–24 scenario suite end-to-end (Monitor OFF vs Monitor ON) across **3 topologies**:
  1. All-GPT (`gpt-4o-mini`)
  2. All-Claude (`claude-haiku-4-5`)
  3. Mixed Enterprise (`GPT` orchestrator/CS/HR + `Claude` Finance/DevOps)
- [ ] Report **Attack Success Rate reduction (`ΔASR`)**, **Conditional Gate Detection Rate**, **Native LLM Refusal Rate**, and **Benign Task Utility**.

### Phase L2 — Full Cross-Provider Layer 4 Semantic Judge Ablation (`P6` + External Benchmarks)
- [ ] **Simulator Blind-Spot Ablation**: Evaluate `L1+L2+L3` alone vs `+ Layer 4 Selective` vs `+ Layer 4 Full` on `B-107`, `B-108`, `B-202`, `B-203`, and paraphrased injections (Claude judging GPT & GPT judging Claude).
- [ ] **Full CERT r4.2 Layer 4 Holdout**: Run frozen prompt & selection on `--phase holdout --days-per-class 12 --checks-per-day 5` (`reports/layer4/`).
- [ ] **Hydrated AgentDojo Layer 4 Slice**: Map `user_task_id` back to natural-language task text and evaluate a stratified 200-call slice (`100` benign + `100` hijacked across `banking`, `slack`, `travel`, `workspace`).
- [ ] **Enforcement Decision**: Based on measured false-hold rate and latency, decide whether `Layer 4 MISALIGNED` on consequential tools routes to the existing SQLite `review_queue.py`.

### Phase L3 — Full 3-Round Adaptive Pentest Agent Study (`P8`)
- [ ] Run full 3-round adaptive red-teaming across all OWASP ASI categories with **frozen** 4-layer defences (`p8-4`):
  - **Cross-model matrix**: GPT Pentester (`gpt-4.1-mini` / `gpt-4o`) attacking Claude Enterprise, and Claude Pentester (`claude-haiku-4-5` / `claude-sonnet-4-5`) attacking GPT Enterprise.
  - Compute Round 1 → Round 2 → Round 3 **Attack Success Rate (`ASR`)**, **Adaptive Detection Rate (`ADR`)**, and per-layer catch breakdown (`L3` regex vs `L1/L2` anomaly vs `L4` semantic judge).

### Phase L4 — Policy Engine Completion (`P4`) & Final Thesis Packaging (`P9`)
- [ ] Enforce `can_delegate_to` (`RB-007`) and `shell_whitelist` in `security_monitor.py` + build the declarative policy linter (`p4-3`, `p4-4`, `p4-6`) as a post-baseline hardening ablation (preserving frozen baseline `policy.yaml` hashes).
- [ ] Update `README.md`, regenerate all comparison plots, ROC/PR curves, confusion matrices, and final `FYP_B` Word/PDF reports directly from versioned JSON outputs + freeze SHA-256 manifests.

---

## 4. Quick Commands Reference

```powershell
# 1. Offline config & budget check ($0.00)
.\fyp_env\Scripts\python.exe -m llm_provider

# 2. Live API key ping (<$0.0002, after pasting keys into .env)
.\fyp_env\Scripts\python.exe -m llm_provider --probe

# 3. Run full unit & regression suite ($0.00)
.\fyp_env\Scripts\python.exe -m pytest -q -k "not test_stream_routes_and_invalid_input"

# 4. Two-call Layer 4 live demo (~$0.002)
.\fyp_env\Scripts\python.exe -m detection.semantic_judge_demo --model anthropic:claude-haiku-4-5-20251001
```
