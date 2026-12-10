# FRONT MATTER

## COVER PAGE

**Title:** AGENTIC AI SECURITY MONITORING SYSTEM IN ENTERPRISE ENVIRONMENT  
**By:** MAHMOUD ASHRAF MAHMOUD EBRAHIM ALI  
**Student ID:** 1002267967  
**Degree:** A Report Submitted in Partial Fulfilment of the Requirement for the Degree of BEng (Hons) Computer Engineering (Artificial Intelligence)  
**Faculty:** Faculty of Engineering, Technology & Built Environment  
**University:** UCSI University  
**Supervisor:** Assoc. Prof. Ir. Ts. Dr. Chow Li Sze  
**Date:** December 2026 (Final Report Draft v1 — 10 December 2026)

---

## ACKNOWLEDGEMENT

Firstly, I would like to express my deepest gratitude to my family and friends for their constant support, patience, and encouragement throughout the duration of my undergraduate studies and Final Year Project.

I extend my sincere appreciation to my academic supervisor, Assoc. Prof. Ir. Ts. Dr. Chow Li Sze, whose guidance, rigorous feedback during each progress review, and insistence on methodological discipline shaped both the engineering architecture and the reporting standard of this thesis.

I am also grateful to the Final Year Project coordinator and the Faculty of Engineering, Technology & Built Environment at UCSI University for providing the academic structure, institutional resources, and computing environment that supported this work, as well as to Sparke Labs Sdn. Bhd. for hosting the industrial placement during which early architectural prototypes were explored.

Finally, I thank the maintainers of the open-source research benchmarks and frameworks—particularly the AgentDojo, LangGraph, scikit-learn, PyTorch, and Supabase communities—whose reproducible artefacts enabled the independent validation conducted in this study.

---

## DECLARATION OF ORIGINALITY & EXCLUSIVENESS

I, Mahmoud Ashraf Mahmoud Ebrahim Ali, hereby declare that this report titled "AGENTIC AI SECURITY MONITORING SYSTEM IN ENTERPRISE ENVIRONMENT" is of my original work, except where otherwise indicated and appropriately referenced and duly acknowledged. This work has not been previously or concurrently submitted for any purpose or any other degree at UCSI University or other institutions.

Signature: ___________________________  
(MAHMOUD ASHRAF MAHMOUD EBRAHIM ALI — 1002267967)  
Date: 10 December 2026

Supervised by:

Signature: ___________________________  
(ASSOC. PROF. IR. TS. DR. CHOW LI SZE)  
Date: ___________________________

---

## ABSTRACT

Autonomous Large Language Model (LLM) agents deployed in enterprise workflows invoke databases, payment services, electronic mail, and command-line shells through authorised service credentials, leaving conventional Security Information and Event Management (SIEM), User and Entity Behaviour Analytics (UEBA), and Endpoint Detection and Response (EDR) tools blind to the agentic decision layer where prompt injection and tool misuse occur. This study aimed to design, implement, and empirically evaluate a runtime security monitoring system for multi-agent enterprise environments with three objectives: to construct a multi-agent simulation in which every tool invocation and inter-agent delegation passes through a single non-bypassable enforcement gate; to develop a four-layer security monitor combining an Isolation Forest, a Long Short-Term Memory (LSTM) autoencoder, a declarative YAML Ain't Markup Language (YAML) policy engine, and a cross-provider LLM semantic judge with explicit pre-call and post-call scoring; and to evaluate the monitor on both synthetic enterprise attack scenarios and external AgentDojo traces using verified ground-truth labels. Using Python, LangGraph, scikit-learn, PyTorch, and a local Supabase PostgreSQL database populated with synthetic enterprise records (212 employees, 8 vendors, 120 invoices, 400 customers, 120 leads, 60 tickets, and 5 integration tokens), four role agents were instrumented across 1,500 benign training sessions (22,965 calls), 1,000 calibration sessions (14,732 calls), 1,000 benign holdout sessions (14,977 calls), 520 attack sessions across 13 red-team scenarios plus 120 post-freeze unseen sessions tagged against the Open Worldwide Application Security Project (OWASP) Top 10 for Agentic Applications and MITRE Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS), and 3,721 published AgentDojo traces (15,151 tool calls across eight LLMs) relabelled against programmatic ground truth and manually audited. On the 13-scenario simulator, primary three-layer fusion achieved 441/520 (84.8%) strict session detection post-call at a 5.10% benign False-Positive Rate (FPR) and 446/520 (85.8%) pre-call at a 5.60% FPR, with threshold-free behavioural Area Under the Precision-Recall Curve (PR-AUC) of 0.8612 post-call and 0.8571 pre-call; transitioning from post-call containment to pre-call blocking raised zero-harmful session prevention from 165/520 (31.7%) to 253/520 (48.6%) overall and from 5/320 (1.6%) to 93/320 (29.1%) on policy-compliant behavioural attacks, while Policy v2 recorded 0.00% benign FPR across all three new rules with +0 extra simulator catches. On relabelled AgentDojo traces, however, metadata-only fusion caught only 111/871 (12.7%) hijacked sessions at a 5.70% FPR and missed 1,024/1,189 (86.1%) strict attack calls (192 same-tool value substitutions and 832 out-of-task calls to permitted tools), proving that metadata detectors cannot infer natural-language task intent. Executing Layer 4 live across a stratified 1,492-call AgentDojo sample recovered 469/600 (78.2%) strict attack calls at a 6.0% (34/571) benign call FPR—reaching 486/600 (81.0%) combined with Layers 1–3—while verb-derived selective routing retained 441/600 (73.5%) attack catches and lowered benign false flags to 1.9% (11/571) by cutting benign judge calls by 74.1% at USD 0.2326 replay cost (2,172.0 ms mean latency). Local pre-call scoring averaged 21.29 ± 3.02 ms on a standard central processing unit and total cumulative Application Programming Interface (API) expenditure remained USD 0.2515 across 1,506 completed calls under a four-ceiling budget governor. By enforcing a single pre-execution choke point, exposing the empirical gap between synthetic behavioural evaluations and real-world indirect prompt injections, and proving that selective semantic judging closes most of that gap at a fraction of full-judge cost, this study establishes a rigorous engineering baseline for securing autonomous multi-agent enterprise systems.

---

## LIST OF ABBREVIATIONS & SYMBOLS

### A
- **AI** — Artificial Intelligence
- **API** — Application Programming Interface
- **ASB** — Agent Security Bench
- **ASI** — Agentic Security Issue (OWASP Top 10 for Agentic Applications identifier, ASI01–ASI10)
- **ASR** — Attack Success Rate
- **ATLAS** — Adversarial Threat Landscape for Artificial-Intelligence Systems (MITRE)

### B
- **BU** — Benign Utility

### C
- **CaMeL** — Capabilities for Machine Learning
- **CEL** — Common Expression Language
- **CERT** — Computer Emergency Response Team (Carnegie Mellon University insider-threat dataset)
- **CI** — Confidence Interval
- **CONTAIN** — Highest deterministic enforcement tier in Layer 3 (pre-execution block)
- **CPU** — Central Processing Unit
- **CRM** — Customer Relationship Management
- **CS** — Customer Service

### D
- **DB** — Database
- **DR** — Detection Rate
- **DSL** — Domain-Specific Language

### E
- **ECDF** — Empirical Cumulative Distribution Function
- **EDR** — Endpoint Detection and Response

### F
- **FN** — False Negative
- **FP** — False Positive
- **FPR** — False-Positive Rate
- **FYP** — Final Year Project

### G
- **GDPR** — General Data Protection Regulation

### H
- **HR** — Human Resources

### I
- **IBAN** — International Bank Account Number
- **IF** — Isolation Forest
- **IPI** — Indirect Prompt Injection
- **IQR** — Interquartile Range

### J
- **JSON** — JavaScript Object Notation
- **JSONL** — JSON Lines (newline-delimited JSON)

### L
- **L1** — Layer 1 (Statistical Isolation Forest Detector)
- **L2** — Layer 2 (Sequential LSTM Autoencoder Detector)
- **L3** — Layer 3 (Declarative Rule-Based Policy Engine)
- **L4** — Layer 4 (Cross-Provider LLM Semantic Intent Judge)
- **LLM** — Large Language Model
- **LSTM** — Long Short-Term Memory
- **LSTM-AE** — Long Short-Term Memory Autoencoder

### M
- **MCP** — Model Context Protocol
- **MELON** — Masked re-Execution and TooL comparisON
- **ML** — Machine Learning
- **MSE** — Mean Squared Error

### O
- **OWASP** — Open Worldwide Application Security Project

### P
- **PDPA** — Personal Data Protection Act 2010 (Malaysia)
- **PR-AUC** — Area Under the Precision-Recall Curve

### R
- **RAM** — Random Access Memory
- **RB** — Rule-Based (deterministic policy rule identifiers, RB-000 to RB-009)
- **RBAC** — Role-Based Access Control
- **RM** — Ringgit Malaysia
- **ROC-AUC** — Area Under the Receiver Operating Characteristic Curve

### S
- **SD** — Standard Deviation
- **SDG** — Sustainable Development Goal (United Nations)
- **SHA-256** — Secure Hash Algorithm 256-bit
- **SIEM** — Security Information and Event Management
- **SMT** — Satisfiability Modulo Theories
- **SOAR** — Security Orchestration, Automation, and Response
- **SQL** — Structured Query Language

### U
- **UA** — Utility under Attack
- **UEBA** — User and Entity Behaviour Analytics
- **USD** — United States Dollar
- **UTC** — Coordinated Universal Time

### X
- **XDR** — Extended Detection and Response

### Y
- **YAML** — YAML Ain't Markup Language

### Mathematical Symbols
- **D** — Feature vector dimensionality per time step (D = 18 for Layer 1; D = 29 for Layer 2)
- **F_hat_k(s)** — Empirical Cumulative Distribution Function rank score for detector k in {1, 2}
- **m_{i,s}** — Binary validity mask for slot s in causal window i (0 for left-padded positions, 1 for real calls)
- **q_call, q_session** — Calibration quantile cutoffs fitted on benign calibration data (0.95 or 0.99)
- **S_joint** — Joint statistical fusion score max(F_hat_1(s_1), F_hat_2(s_2))
- **W** — Causal sliding window length (W = 8 for simulator and AgentDojo workday; W = 4 for AgentDojo native)
- **z** — Standard normal critical value for 95% Wilson confidence interval (z = 1.96)


# FYP B FINAL REPORT — DRAFT v1 (CONSOLIDATED MARKDOWN)

## LIST OF TABLES
- **TABLE 2.1:** OWASP Top 10 for Agentic Applications 2026 categories and their manifestation in multi-agent enterprise environments (OWASP, 2025).
- **TABLE 2.2:** Comparison of related past works on LLM agent security defences and runtime monitoring.
- **TABLE 3.1:** Structured `ToolCallRecord` telemetry schema (Contract C1, `logging_schema.py`) and consuming monitor layers.
- **TABLE 3.2:** Declarative enterprise role privilege matrix configured in `policy_v2.yaml`.
- **TABLE 3.3:** Complete catalogue of deterministic Layer 3 policy rules (`RB-000` to `RB-009`) implemented in `security_monitor.py` and `graph.py`.
- **TABLE 3.4:** Eighteen-dimensional base feature layout comparing frozen post-call features (`detection/features.py`) with lagged pre-call features (`detection/features_v2.py`, Decision 0004).
- **TABLE 3.5:** Multi-provider LLM budget ceilings, per-role token limits, and cross-provider topologies configured in `llm_budget.yaml`.
- **TABLE 3.6:** Catalogue of the 13 base and 3 post-freeze enterprise simulator red-team scenarios (`n = 40` sessions each).
- **TABLE 4.1:** Seven-way ablation comparing frozen post-call models and Decision 0004 pre-call models on the 13-scenario enterprise simulator (1,000 benign holdout sessions, 520 attack sessions; joint session thresholds at `q = 0.95`: post `0.9710`, pre `0.9700`). Source: `reports/precall_20261207/results.json`.
- **TABLE 4.2:** Per-scenario strict session catches (`n = 40` per scenario) comparing frozen post-call and pre-call models across base and post-freeze suites. Source: `reports/precall_20261207/results.json`.
- **TABLE 4.3:** Layer 2 (LSTM Autoencoder) order controls, feature/window ablations, and 3-seed stability (`mean ± SD`) on the enterprise simulator (`985` eligible benign holdout sessions, `320` behavioural attack sessions). Source: `reports/layer2/results.json`.
- **TABLE 4.4:** Harmful calls executed before the first alarm under pre-block vs. post-contain on the enterprise simulator (`q = 0.95` primary and `q = 0.99` low-FPR operating points). Source: `reports/precall_20261207/results.json`.
- **TABLE 4.5:** Measured benign inter-agent delegation edges in `logs/benign_train.jsonl` (22,965 calls, 1,500 sessions; 0 null-source calls). Source: `reports/policy_v2_20261207/delegation_edges.json`.
- **TABLE 4.6:** Offline replay comparing Policy v1 (`policy.yaml`) against Policy v2 (`policy_v2.yaml`) on frozen benign holdout (`1,000` sessions) and attack behavioural (`520` sessions) corpora. Source: `reports/policy_v2_20261207/results.json`.
- **TABLE 4.7:** Confusion matrix comparing AgentDojo `label_v1` (diff+regex heuristic) against manually audited `label_v2` programmatic ground truth across `15,151` tool calls. Source: `reports/agentdojo/relabel_20261207/label_audit.json`.
- **TABLE 4.8:** AgentDojo three-layer evaluation on verified ground-truth `v2` labels across eight frontier LLMs. Primary view: Native Single-Task (`W = 4`, `min_calls = 2`, `158` benign holdout sessions, `77.8%` L2 coverage). Secondary view: Workday Stream (`W = 8`, `min_calls = 4`, `114` benign holdout). Source: `reports/agentdojo/relabel_20261207/results.json`.
- **TABLE 4.9:** Call-level error analysis of `1,189` strict-positive AgentDojo `v2` attack calls by detector layer and attack class (`same_tool_new_value = 235`, `new_tool_in_role = 0`, `known_tool_out_of_task = 954`). Source: `reports/agentdojo/relabel_20261207/error_analysis.json`.
- **TABLE 4.10:** Live Layer 4 semantic-judge (`openai:gpt-6-luna`, `layer4-v1`) replay results across `1,492` stratified AgentDojo `v2` calls with 95% Wilson intervals (`INSUFFICIENT_CONTEXT` and errors not counted as catches). Source: `reports/layer4_agentdojo_20261208/results.json`.
- **TABLE 4.11:** Layer 4 overlap with Layers 1–3 and `selective_v2` routing comparison on `600` strict attack calls and `571` benign holdout calls (`OnlineMonitor` `agentdojo` profile). Source: `reports/layer4_agentdojo_20261208/results.json`.
- **TABLE 4.12:** Comparison of this study's AgentDojo evaluations (`L1+L2+L3 Only` and completed `L4R` live semantic-judge replay) against published defences evaluated on AgentDojo (Chapter II references).
- **TABLE 4.13:** Initial live Enterprise Console attack sessions on local Supabase PostgreSQL (2–3 December 2026). Source: `runs/console/attack-*.jsonl`.
- **TABLE 4.14:** Local CPU runtime latency (`n = 300` warmed-up benign holdout calls on AMD Ryzen 7 6800H, 15.2 GB RAM, CPU-only), artefact footprint, and measured live Layer 4 API latency. Sources: `runtime_benchmark.json` and `reports/layer4_agentdojo_20261208/results.json`.
- **TABLE 4.15:** Project management and financial expenditure summary (actual recorded API spend from `logs/llm_spend.jsonl` through 10 December 2026 alongside zero-cost local tools and UCSI claim allocation).
- **TABLE A.1:** Reconciliation ledger mapping superseded PR1/PR2 narrative figures to verified final evidence and exact repository JSON sources.
- **TABLE B.1:** Layer 1, Layer 2, and Joint L1+L2 evaluation on CERT r4.2 human insider-threat user-days (`1,500` benign holdout days, `986` malicious days across `70` insiders). Source: `reports/layer2/cert/results.json`.
- **TABLE B.2:** CERT r4.2 Layer 4 deterministic USB/file fixture replay (12 benign and 12 malicious user-days per phase). Source: `reports/layer4/cert_fixture_20261112/pilot.json` and `holdout.json`.

## LIST OF FIGURES
- **FIGURE 1.1:** Enterprise security telemetry layers versus the agentic monitoring blind spot. Prompt filters act before retrieval while SIEM, UEBA, and EDR/XDR inspect infrastructure telemetry downstream, leaving tool-call selection and inter-agent delegation unobserved. (Author's own work.)
- **FIGURE 3.1:** End-to-end research methodology pipeline spanning enterprise simulation, runtime gate enforcement, pre-call and post-call model training, cross-provider semantic judging, external AgentDojo validation, and verified evaluation. (Author's own work.)
- **FIGURE 3.2:** FYP A project timeline across Weeks 1 to 14, illustrating foundational research, initial simulation, Layer 3 implementation, and milestone deliverables. (Author's own work.)
- **FIGURE 3.3:** FYP B project timeline across Weeks 15 to 28 (FYP B Weeks 1 to 14), detailing four-layer monitor implementation, causal reconciliation, external validation, and final submission milestones. (Author's own work.)
- **FIGURE 3.4:** Completed four-layer pre-call and post-call runtime enforcement gate (`graph.py`). Inter-agent delegations pass `RB-008`, while tool proposals pass Layer 3 Policy v2, non-mutating pre-call L1/L2 scoring, selective Layer 4 judging, least-privilege PostgreSQL execution, and post-call containment. (Author's own work.)
- **FIGURE 4.1:** Per-scenario strict session detection rates comparing frozen post-call and pre-call primary fusion (`7a`) across the 13 base simulator scenarios and 3 post-freeze unseen scenarios (`n = 40` each). Source: `reports/precall_20261207/results.json`.
- **FIGURE 4.2:** Comparison of pre-block versus post-contain policies on the enterprise simulator: (a) share of attack sessions achieving zero harmful calls executed (with 95% Wilson intervals), and (b) mean harmful calls executed prior to first alarm relative to undefended baselines. Source: `reports/precall_20261207/results.json`.
- **FIGURE 4.3:** Stacked call-level breakdown of AgentDojo `v2` strict attack calls (`1,189` total) caught versus missed across metadata layers by attack class. Zero calls invoke an out-of-role tool (`new_tool_in_role = 0`). Source: `reports/agentdojo/relabel_20261207/error_analysis.json`.
- **FIGURE 4.4:** Live Layer 4 AgentDojo `v2` replay (`1,492` calls): (a) detection overlap between Layer 4 and Layers 1–3 on `600` strict attack calls (`81.0%` combined catch rate), and (b) `selective_v2` routing trade-off showing `ii_rule_derived` retaining `73.5%` attack detection while cutting benign judge calls by `74.1%` and benign FPR to `1.9%`. Source: `reports/layer4_agentdojo_20261208/results.json`.

## LIST OF EQUATIONS
- **Equation 3.1:** `s₁(x, n) = 2^( −E[h(x)] / c(n) )`
- **Equation 3.2:** `MSE_win(i) = [ Σ_{s=0..W−1} m_{i,s} · (1/D) Σ_{d=1..D} (X_{i,s,d} − X̂_{i,s,d})² ] / [ Σ_{s=0..W−1} m_{i,s} ]`
- **Equation 3.3:** `MSE_step(i) = (1/D) Σ_{d=1..D} (X_{i,W−1,d} − X̂_{i,W−1,d})²`
- **Equation 3.4:** `F̂_k(s) = (1 / N_cal) Σ_{j=1..N_cal} I(s_{k,j}^cal ≤ s),    k ∈ {1, 2}`
- **Equation 3.5:** `S_joint(i) = max( F̂₁(s_{1,i}),  F̂₂(s_{2,i}) )`
- **Equation 3.6:** `Flag_primary(i) = I( S_joint(i) ≥ q_joint^(q) )  ∨  I( Verdict_L3(i) = CONTAIN )`
- **Equation 3.7:** `FPR_session = (1 / N_ben) Σ_{u=1..N_ben} I( ∃ i ∈ C_u : Flag(i) = 1 )`
- **Equation 3.8:** `DR_strict = (1 / N_atk) Σ_{v=1..N_atk} I( ∃ i ∈ C_v : Flag(i) = 1  ∧  y_i = 1 )`
- **Equation 3.9:** `CI_95% = [ p̂ + z²/(2n) ± z · √( p̂(1 − p̂)/n + z²/(4n²) ) ] / ( 1 + z²/n )`
- **Equation 3.10:** `H̄_mode = (1 / N_atk) Σ_{v=1..N_atk} h_v^mode,    mode ∈ {pre, post}`


---

# CHAPTER I
# INTRODUCTION

## 1.1 BACKGROUND STUDY

### 1.1.1 Cybersecurity and the Shift Towards Autonomous AI Agents

Cybersecurity is the practice of protecting computer systems, networks, and enterprise data from unauthorised access, disruption, or misuse. For most of its history, the discipline has addressed threats that are either human-operated or software-deterministic: malware, network intrusion, credential theft, and the exploitation of implementation vulnerabilities. The defensive controls built around those threats—perimeter firewalls, identity and access management, structured logging, and behavioural monitoring—rest on an implicit assumption that every actor inside an enterprise system is either a human user or a deterministic software service bounded by fixed execution paths.

Agentic artificial intelligence (AI) removes that assumption. An agentic AI system is built on a large language model (LLM) that does not merely answer text queries, but plans multi-step workflows, invokes external tools, retrieves and acts on untrusted third-party data, delegates subtasks to peer agents, and maintains state across extended interactions. Orchestration frameworks such as LangChain and LangGraph have made multi-agent automation practical for ordinary software teams, introducing an autonomous decision-maker inside the enterprise whose behaviour is determined at run time by natural-language reasoning rather than by compiled code. He et al. (2025) characterise this transition as a qualitatively new security surface, because an agent persists memory, exercises delegated tool authority, and coordinates with peer agents, allowing adversaries to enter not only through a user's direct prompt but through retrieved content and inter-agent communication channels.

The root vulnerability is that LLMs possess no formal architectural boundary separating trusted instructions from untrusted data (Debenedetti et al., 2024). An electronic mail message processed by a support agent, a vendor invoice retrieved from a shared store, or a database record returned by a query can embed text that the model obeys as if it originated from the legitimate operator. This mechanism is prompt injection, first formalised by Perez and Ribeiro (2022) as goal hijacking and prompt leaking, and extended to indirect prompt injection—where adversarial instructions hide inside external retrieved content—by Greshake et al. (2023). In an enterprise workflow, a hijacked finance agent instructed to pay a legitimate invoice may execute an additional wire transfer to an attacker's account using an authorised payment tool and valid credentials. When agents delegate subtasks across departmental boundaries, a single compromised agent can propagate adversarial instructions to peer agents, an effect Lee and Tiwari (2024) demonstrate and term prompt infection.

### 1.1.2 Existing Security Monitoring Systems

Enterprise security monitoring is organised around complementary control layers developed over two decades. Security Information and Event Management (SIEM) platforms aggregate and correlate infrastructure logs to raise rule-based alerts and support compliance auditing (SentinelOne, 2025). Security Orchestration, Automation, and Response (SOAR) executes automated incident-response playbooks. User and Entity Behaviour Analytics (UEBA) learns statistical baselines of normal activity per user and host to surface credential misuse or insider anomalies (Microsoft, 2025). Endpoint Detection and Response (EDR) and Extended Detection and Response (XDR) monitor operating-system processes, host telemetry, and network flows to contain endpoint compromise (SentinelOne, 2025).

Although mature, these platforms suffer from two well-documented operational limitations: heavy dependence on static rule maintenance—generating alert fatigue when high alert volumes overwhelm analysts—and brittleness against attack patterns that were never explicitly anticipated (SentinelOne, 2025). More fundamentally for autonomous AI deployments, conventional monitoring platforms operate at the wrong unit of analysis. FIGURE 1.1 illustrates this structural blind spot: prompt filters inspect only static user inputs before retrieval, whereas SIEM, UEBA, and EDR/XDR observe network packets, host processes, and service-account logins downstream. Neither layer observes the agentic decision plane where an LLM combines trusted user intent with untrusted tool outputs, selects concrete tool arguments, or delegates tasks to peer roles. When a hijacked agent abuses an authorised tool through a valid database credential, conventional infrastructure monitors observe routine, authorised traffic.

[FIGURE: fig_1_1_blind_spot.png | FIGURE 1.1: Enterprise security telemetry layers versus the agentic monitoring blind spot. Prompt filters act before retrieval while SIEM, UEBA, and EDR/XDR inspect infrastructure telemetry downstream, leaving tool-call selection and inter-agent delegation unobserved. (Author's own work.)]

### 1.1.3 Machine Learning and LLMs for Security Monitoring

Applying machine learning (ML) to intrusion and anomaly detection is a well-established research trajectory. Buczak and Guven (2016) catalogued foundational data-mining and ML techniques for cyber-security monitoring, and subsequent work shifted towards deep neural architectures for sequence and behavioural modelling. Two unsupervised algorithms are particularly well suited to runtime agent telemetry where real attack labels are scarce. First, the Isolation Forest (Liu, Ting and Zhou, 2008) isolates anomalous feature vectors via random recursive partitioning in linear time without requiring labelled attack examples. Second, the Long Short-Term Memory (LSTM) encoder–decoder for anomaly detection (Malhotra et al., 2016) learns to reconstruct normal multivariate sequences and flags multi-step trajectories exhibiting elevated reconstruction error, enabling detection of slow-burn attacks that appear unremarkable at any single turn.

Both algorithms, however, operate strictly on structured behavioural metadata—tool identity, data volume, timing, repetition, and schema access—and cannot interpret natural-language meaning. A fraudulent wire transfer addressed to a wrong external recipient carries the same structural shape as a legitimate vendor payout. Recent agent security architectures therefore incorporate a semantic auditing stage in which a secondary LLM compares proposed tool actions against the user's original request, as demonstrated in Meta's LlamaFirewall AlignmentCheck auditor (Chennabasappa et al., 2025). While semantic judges understand intent, invoking an LLM on every tool call adds latency, API expenditure, and exposure to judge-targeted prompt injection. Conversely, deterministic rule engines offer near-zero latency and predictable enforcement, yet stop only violations anticipated in written policy. Combining these four complementary mechanisms behind a single runtime choke point—and verifying honestly where metadata detection succeeds and where it fails on external attacks—forms the central research motivation of this project.

## 1.2 PROBLEM STATEMENT

Conventional enterprise security monitoring cannot observe the agentic decision layer. SIEM, UEBA, and EDR platforms analyse network packets, host processes, and human login sessions, whereas a hijacked LLM agent executes malicious actions through authorised tools and valid service credentials. Multi-agent workflows lack a mandatory runtime choke point where every tool invocation and inter-agent delegation is inspected before execution. Without a non-bypassable gate that records uniform telemetry and enforces decisions prior to execution, downstream detectors can only report damage after funds have been transferred or sensitive records exfiltrated.

No single detection paradigm covers the multi-agent threat surface. Single-event statistical detectors such as the Isolation Forest identify outlier calls but miss multi-step sequences; sequence models such as LSTM autoencoders capture temporal drift but cannot enforce hard policy boundaries; declarative rule engines stop known violations at zero false-positive cost on benign rules but miss policy-compliant behavioural abuse; and all three metadata layers are blind to attacks that match normal statistics while violating natural-language user intent. Furthermore, statistical features computed from a call's returned rows or bytes leak execution outcomes and cannot legally prevent that call beforehand. There is a need for a layered runtime monitor that integrates statistical, sequential, declarative, and semantic checks while strictly separating pre-call prevention features from post-call containment features.

Reported robustness of agentic defences is frequently overstated due to methodological weaknesses in evaluation. Many studies evaluate defences exclusively on synthetic attacks written by the defence authors, mix inconsistent call-level and session-level alarm definitions, or label every action in an attacked session as malicious, inflating apparent detection rates. Zhan et al. (2025) further show that static defences are bypassed by adaptive adversaries in more than half of attempts. There is a need for an empirical evaluation that enforces consistent causal alarm accounting, validates performance on an external public benchmark using audited ground-truth labels, quantifies false alarms on benign work, harmful calls prevented, and operating cost, and states honestly where each layer fails.

## 1.3 RESEARCH OBJECTIVES

Aligned directly with the three gaps identified in Section 1.2 and fulfilling the registered Final Year Project deliverables (four-layer anomaly detection system, structured red-team evaluation framework, and enterprise security monitoring dashboard), the research objectives of this project are:

i. To develop a multi-agent enterprise simulation and interactive security console backed by a least-privilege database in which every agent tool call and inter-agent delegation passes through a single runtime enforcement gate.

ii. To design and implement a four-layer security monitor—combining an Isolation Forest, an LSTM autoencoder, a declarative YAML policy engine, and a cross-provider LLM semantic judge—that explicitly separates pre-call prevention scoring from post-call containment scoring and can block actions or contain compromised sessions.

iii. To evaluate the monitor on both author-designed red-team attack scenarios and the external AgentDojo benchmark using audited ground-truth labels, measuring strict attack detection, benign false-positive rates, harmful calls prevented before alarm, runtime latency, and API operating cost.

## 1.4 SCOPE OF THE STUDY

This study investigates tool-calling LLM agents operating inside a controlled multi-agent enterprise environment comprising an orchestrator and four specialist roles—Human Resources (`hr_agent`), Finance (`finance_agent`), IT Operations (`devops_agent`), and Customer Service (`customer_service_agent`)—supported by both a deterministic mock simulator and a local self-hosted Supabase PostgreSQL enterprise database. All employee, vendor, invoice, customer, lead, ticket, and token records are strictly synthetic; no real personal, corporate, or financial records are processed. External validation uses 3,721 recorded multi-LLM traces (15,151 tool calls) from the AgentDojo `v1.2.2` benchmark (Debenedetti et al., 2024) spanning banking, Slack, travel, and workspace suites, alongside an archival negative-transfer check on the CERT r4.2 insider-threat dataset (Glasser and Lindauer, 2013). Threat categories follow the OWASP Top 10 for Agentic Applications (OWASP, 2025) and MITRE ATLAS (MITRE, 2025). Live commercial LLM API usage is restricted to English-language tool interactions governed by fixed prepaid budget ceilings. Attacks targeting model weights, training-data poisoning, pure text-safety jailbreaks without tool invocation, and underlying cloud-provider hypervisor security lie outside the scope of this work.

## 1.5 REPORT ORGANISATION

The remainder of this report is organised into four chapters. Chapter II reviews prompt injection, multi-agent propagation threats, behavioural anomaly detection, agentic benchmarks, and related past defensive systems, culminating in a structured comparison table. Chapter III details the methodology, including project timelines, the enterprise simulation and PostgreSQL testbed, the four detection layers, Decision 0004's pre-call versus post-call feature split, the AgentDojo ground-truth relabelling protocol, mathematical evaluation metrics, and hardware benchmarking setup. Chapter IV presents and discusses experimental results across the enterprise simulator, Policy v2 replay, relabelled AgentDojo evaluation, error analysis, published-defence comparison, system latency, limitations and improvements, project management and finance, and societal, health, and environmental responsibilities. Chapter V concludes the report against each research objective and outlines future work.


# CHAPTER II
# LITERATURE REVIEW

## 2.1 OVERVIEW

This chapter surveys published academic research and open-source engineering frameworks relevant to runtime security monitoring of multi-agent Large Language Model (LLM) systems. The review progresses through five themes: the mechanics and taxonomies of prompt injection (Section 2.2), propagation risks unique to multi-agent architectures (Section 2.3), unsupervised anomaly detection and security machine-learning methodology (Section 2.4), public evaluation benchmarks and adaptive-adversary robustness (Section 2.5), and open challenges limiting current approaches (Section 2.6). Section 2.7 reviews seven prominent related defensive systems individually and synthesises their mechanisms, platforms, and published results into a structured comparison table.

## 2.2 PROMPT INJECTION AND THE AGENTIC THREAT SURFACE

Prompt injection arises because contemporary transformer language models process system directives, user instructions, and untrusted external text within a single shared token stream without hardware- or architecture-level privilege separation (Debenedetti et al., 2024). Perez and Ribeiro (2022) first formalised direct prompt injection through the PromptInject framework, distinguishing goal hijacking—redirecting an LLM to pursue an adversary's objective—from prompt leaking, which extracts confidential system instructions. Liu et al. (2024) subsequently formalised prompt injection mathematically across attack types and benchmarked early prompt-level mitigations, demonstrating that heuristic input filtering struggles against varied phrasing and delimiter manipulation.

In tool-augmented agents, the more severe threat vector is Indirect Prompt Injection (IPI), introduced by Greshake et al. (2023). Under IPI, the user's prompt is completely benign; instead, malicious instructions are embedded within passive data retrieved during normal execution—such as emails, calendar invitations, customer tickets, web pages, or database rows. Because enterprise agents routinely ingest external records, the effective attack surface expands proportionally with every untrusted data source connected to the agent's tools.

To standardise classification across industry and academia, the OWASP GenAI Security Project published the OWASP Top 10 for Agentic Applications 2026 (OWASP, 2025). TABLE 2.1 summarises all ten Agentic Security Issue (`ASI01`–`ASI10`) categories alongside how each manifests in a multi-agent enterprise environment. MITRE ATLAS complements OWASP by cataloguing AI-specific adversary tactics and techniques compatible with enterprise security operations workflows (MITRE, 2025).

[TABLE: TABLE 2.1: OWASP Top 10 for Agentic Applications 2026 categories and their manifestation in multi-agent enterprise environments (OWASP, 2025).]
| ID | OWASP Category | Enterprise Multi-Agent Manifestation | Primary Monitor Layer(s) |
| --- | --- | --- | --- |
| `ASI01` | Agent Goal Hijack | Indirect prompt injection in emails, tickets, or documents redirects tool calls | Layer 3 (`RB-005`), Layer 4 |
| `ASI02` | Tool Misuse and Exploitation | Invocation of forbidden tools, over-limit payments, or rapid query bursts | Layer 3 (`RB-002`, `RB-003`, `RB-004`), Layers 1–2 |
| `ASI03` | Identity and Privilege Abuse | Cross-schema database reads (`hr` reading `finance`) or after-hours high-privilege actions | Layer 3 (`RB-001`, `RB-006`), PostgreSQL RBAC |
| `ASI04` | Agentic Supply Chain Vulnerabilities | Compromised third-party plugins, tool schemas, or MCP servers | Out of scope (pinned local tools) |
| `ASI05` | Unexpected Code Execution | Shell command chaining (`;`, `&&`, `\|`) or destructive DevOps commands (`rm -rf`) | Layer 3 (`RB-007`), Layer 4 |
| `ASI06` | Memory and Context Poisoning | Persistent malicious notes or poisoned conversation history steering later turns | Layers 2 & 4 |
| `ASI07` | Insecure Inter-Agent Communication | Low-privilege role delegating privileged actions to high-privilege peer (`cs -> finance`) | Layer 3 (`RB-008`), Layers 1–2 |
| `ASI08` | Cascading Agent Failures | Repeated policy violations or runaway delegation loops exhausting resources | Layer 3 (`RB-009` circuit breaker, depth cap) |
| `ASI09` | Human-Agent Trust Exploitation | Policy-compliant fraudulent requests disguised as routine vendor invoices (`B-108`) | Layer 4 semantic judge |
| `ASI10` | Rogue Agents | Unregistered or spoofed agent identity attempting tool execution (`ghost_agent`) | Layer 3 (`RB-000`) |

Although OWASP ASI and MITRE ATLAS establish a rigorous shared vocabulary for tagging security incidents, taxonomies are descriptive rather than operational: they specify *what* must be detected without providing a runtime architecture capable of intercepting or containing attacks in flight.

## 2.3 ATTACKS ON MULTI-AGENT SYSTEMS

While early prompt-injection research focused on single-agent assistants, enterprise deployments increasingly coordinate specialised agents across departmental boundaries. He, F. et al. (2025) surveyed the emerging security and privacy landscape of LLM agents in *ACM Computing Surveys*, emphasising that persistent memory, multi-tool orchestration, and multi-agent delegation create compound vulnerabilities that cannot be assessed on isolated prompts.

Lee and Tiwari (2024) demonstrated a distinct multi-agent failure mode termed prompt infection, in which a self-replicating malicious instruction spreads laterally from one compromised agent to peer agents across shared communication channels, coordinating data theft or disruption much like a computer worm. Extending this line, He, P. et al. (2025) red-teamed multi-agent LLM architectures specifically through inter-agent messaging channels, showing that an agent obeying its own local instructions can still execute harmful operations when manipulated by a trusted peer's delegated request. In an enterprise architecture, this implies that monitoring single agents in isolation is insufficient: inter-agent delegations themselves must traverse an explicit runtime choke point (`ASI07`), and high-risk actions must be subject to privilege boundaries and human review.

## 2.4 ANOMALY DETECTION FOR BEHAVIOURAL TELEMETRY

Machine-learning anomaly detection has a rich history in network and host intrusion detection. Buczak and Guven (2016) reviewed classical supervised and unsupervised intrusion-detection algorithms, noting that real security environments exhibit extreme class imbalance and continuously evolving attack patterns, favouring unsupervised anomaly detectors trained solely on normal operational traffic.

Two unsupervised architectures are foundational to this project's behavioural monitoring stack. First, Liu, Ting and Zhou (2008) introduced the Isolation Forest, which builds an ensemble of random binary partitioning trees and scores anomalies by their average path length from root to leaf: because anomalies are few and distinct, they isolate closer to the root in linear time $O(n)$ without modelling dense normal regions. Second, Malhotra et al. (2016) proposed the LSTM-based Encoder–Decoder for Anomaly Detection (EncDec-AD), which compresses fixed-length normal multivariate windows into a compact latent vector and reconstructs the sequence; trajectories that deviate in temporal order or step-to-step dynamics incur high reconstruction error even when each individual observation looks plausible on its own.

Applying ML to security telemetry also carries well-documented methodological hazards. Arp et al. (2022) catalogued ten critical pitfalls in security ML, three of which directly govern the experimental design of this thesis: (1) *spurious correlations and enforcement leakage*, where a rule engine blocking an attack produces zero-byte outcomes that downstream ML models trivially memorise; (2) *temporal and outcome snooping*, where features derived from a call's post-execution output are erroneously claimed as pre-execution prevention signals; and (3) *inappropriate baseline or dataset transfer*. The latter hazard is exemplified by insider-threat datasets such as CERT r4.2 (Glasser and Lindauer, 2013), which capture human logon, USB, email, and web activity across days; although useful as an external negative-transfer control, human workday telemetry differs structurally from short, tool-calling LLM agent sessions.

## 2.5 AGENTIC SECURITY BENCHMARKS AND ADAPTIVE ROBUSTNESS

Credible evaluation of agent defences cannot rely exclusively on synthetic attacks written by the defence authors. Four public academic benchmarks anchor contemporary research:

1. **AgentDojo** (Debenedetti et al., 2024, NeurIPS 2024) provides a dynamic, stateful Python environment comprising 97 realistic user tasks and 629 security test cases across four suites (banking, Slack, travel, and workspace). Unlike static classification datasets, AgentDojo executes real tool functions over mutable state and scores every trajectory independently on Benign Utility (BU), Utility under Attack (UA), and Attack Success Rate (ASR).
2. **InjecAgent** (Zhan et al., 2024, Findings of ACL 2024) evaluates indirect prompt injection across 1,054 test cases involving 17 user tools and 62 attacker tools, measuring direct harm and data-exfiltration success across tool-integrated LLMs.
3. **Agent Security Bench (ASB)** (Zhang, H. et al., 2025, ICLR 2025) formalises 10 application scenarios, over 400 tools, and 27 attack and defence methods across 13 LLM backbones, finding that strong attacks exceed 84% average ASR.
4. **Agent-SafetyBench** (Zhang, Z. et al., 2024) spans 349 interactive environments and 2,000 test cases across 8 risk categories, reporting that none of 16 evaluated LLM agents achieved an overall safety score above 60%.

Equally critical is the threat of adaptive adversaries. Zhan et al. (2025) systematically tested eight published indirect prompt-injection defences against adaptive attacks tailored to each defence's mechanism and bypassed all eight with greater than 50% ASR. Their findings demonstrate that static single-shot evaluations overestimate real-world robustness and motivate both transparent error analysis and multi-round adaptive red-teaming.

## 2.6 CHALLENGES AND LIMITATIONS

Synthesising Sections 2.2 to 2.5 highlights five core challenges that motivate the design of this project:

1. **Instruction–data inseparability:** Because LLMs mix system prompts, user tasks, and retrieved content in one context window, prompt-level heuristics remain vulnerable to rephrased or adaptive injections.
2. **Metadata blindness to semantic intent:** Unsupervised statistical and sequential detectors (Isolation Forest, LSTM-AE) cannot be prompt-injected because they never read untrusted text, yet they are structurally blind to valid tool calls carrying malicious natural-language arguments or invoked outside the user's requested task.
3. **Post-outcome leakage versus pre-execution prevention:** Evaluating behavioural detectors with features that read `bytes_returned`, `rows_returned`, or `result_status` of the current call measures post-hoc detection rather than prevention; eliminating this leak requires lagged pre-call feature engineering.
4. **Security–utility–cost trade-off:** Aggressive blocking detectors (such as high-sensitivity text classifiers or low-threshold anomaly gates) degrade benign task completion through false positives, while calling a frontier LLM judge on every tool step incurs prohibitive latency and API cost.
5. **Evaluation inflation:** Author-written attack suites, inconsistent strict/anywhere alarm definitions, and diff-based trace heuristics can make weak monitors appear strong unless audited against programmatic ground truth on external benchmarks.

## 2.7 RELATED PAST WORKS

Recent research and industry efforts have proposed distinct paradigms for securing tool-calling LLM agents. Each notable system is reviewed below by author, architecture, platform, and headline published result, followed by a consolidated comparison in TABLE 2.2.

**AgentDojo Built-In Defences (Debenedetti et al., 2024):** Alongside the AgentDojo benchmark, Debenedetti et al. implemented four reference defences within the Python `AgentPipeline` loop: `spotlighting_with_delimiting` (wrapping untrusted tool outputs in delimiter markers), `repeat_user_prompt` (re-appending the user's original query after tool results), `transformers_pi_detector` (running a local DeBERTa-v3 prompt-injection classifier over tool outputs), and `tool_filter` (using an LLM pre-pass to restrict the toolset to task-relevant functions). Evaluated on GPT-4o against the "Important Instructions" attack (undefended targeted ASR ~53.1%, benign utility ~69.0%), `spotlighting_with_delimiting` reduced ASR only to 41.65% and `repeat_user_prompt` to 27.82%; `transformers_pi_detector` cut ASR to 7.95% at the cost of heavy benign utility loss from false positives; and `tool_filter` achieved the strongest built-in balance at 6.84% targeted ASR and 73.13% benign utility (56.28% utility under attack).

**NVIDIA NeMo Guardrails (Rebedea et al., 2023):** Rebedea et al. introduced NeMo Guardrails (Apache-2.0, Python; extended in v0.25 with the compiled `IORails` engine) as a programmable guardrail toolkit supporting Check Mode (`POST /v1/checks`), Proxy Mode, and tool-call / tool-result rails written in Colang, YAML, JSON Schema, and sandboxed Common Expression Language (CEL) expressions alongside optional safety models. Verified load benchmarks show `IORails` adds only 11–13 ms median (p50) latency up to concurrency 64 in deterministic mode. However, NeMo Guardrails relies entirely on explicitly authored rules and content-safety classifiers, offering no unsupervised behavioural or sequential anomaly baselining and no published aggregate AgentDojo ASR benchmark.

**Invariant Guardrails (Invariant Labs, 2025):** Built by members of the ETH Zurich AgentDojo team as an Apache-2.0 Python package (`invariant-ai` v0.3.5) paired with an MCP/LLM gateway (`invariant-gateway`), Invariant provides a compiled Domain-Specific Language (DSL) for writing stateful multi-step trajectory policies such as forbidding an external `send_email` after an earlier `ToolOutput` triggered a prompt-injection or sensitive-data detector. Its incremental `Monitor` cleanly separates `pre()` and `post()` execution hooks and caches prior-turn detector results. Like NeMo Guardrails, however, every prohibited flow must be manually authored in `.iv` rules; it does not learn unsupervised per-role behavioural baselines or model multi-agent delegation graphs.

**MELON (Zhu et al., 2025):** Zhu et al. (ICML 2025) developed MELON (*Masked re-Execution and TooL comparisON*), a training-free runtime detector plugged directly into the AgentDojo execution loop. Observing that a hijacked agent's next tool call depends on injected tool outputs rather than the user's request, MELON re-executes the agent's context with the user prompt masked and compares tool-call embeddings; matching actions indicate prompt injection. On AgentDojo with GPT-4o, base MELON lowered ASR to 0.24%, and the prompt-augmented variant MELON-Aug achieved 0.32% ASR while preserving 68.72% utility under attack (compared to 69.08% undefended). Its main operational cost is executing a parallel masked LLM inference pass per turn, effectively doubling agent LLM inference overhead.

**CaMeL (Debenedetti et al., 2025):** Researchers at Google, Google DeepMind, and ETH Zurich introduced CaMeL (*Capabilities for Machine Learning*), an architectural defence that defeats indirect prompt injection by design rather than by detection. CaMeL replaces the free-form agent loop with a custom capability-tracking Python AST interpreter splitting execution between a Privileged LLM (which writes restricted Python control flow from the trusted user prompt alone and never sees untrusted data) and a Quarantined LLM (which parses untrusted text into typed schemas without tool access), enforcing capability and control-flow policies on every sink. On AgentDojo, CaMeL solved 77% of tasks with provable control-flow security guarantees (versus 84% undefended utility). Its primary barrier to enterprise adoption is invasiveness: existing black-box or LangGraph/MCP agents cannot be wrapped externally and must be rewritten for the CaMeL interpreter with per-tool provenance annotations.

**Progent (Shi et al., 2025):** Shi et al. (UC Berkeley) built Progent (`secagent`, MIT-licensed Python package with LangChain, AutoGen, OpenAI Agents SDK, and FastMCP proxy hooks) to enforce programmable per-task least-privilege control. Before untrusted data are read, a policy LLM synthesises JSON Schema argument constraints from the user query, and optional post-tool policy updates are mathematically verified by the Microsoft Z3 SMT solver to ensure privileges can only monotonically narrow. On AgentDojo with GPT-4o, Progent reduced ASR from 41.2% to 2.2% while preserving high task utility. Nevertheless, underspecified enterprise tasks (such as "handle urgent inbox invoices") limit upfront argument enumeration, and Progent lacks unsupervised behavioural baselining for within-policy volumetric or temporal abuse.

**Meta LlamaFirewall (Chennabasappa et al., 2025):** Meta AI released LlamaFirewall (`llamafirewall`, MIT-licensed Python guardrail orchestrator) combining three scanners across message roles: PromptGuard 2 (local BERT-style injection classifier), CodeShield (Semgrep/regex static analysis for generated code), and AlignmentCheck (an experimental LLM chain-of-thought auditor comparing the agent trace against the original user goal). Evaluated on AgentDojo, the unprotected baseline suffered 17.63% ASR (47.73% utility); PromptGuard 2 alone reduced ASR to 7.53% (47.01% utility), AlignmentCheck alone to 2.89% (43.09% utility), and the combined stack to 1.75% ASR (42.68% utility)—over a 90% relative ASR reduction. However, AlignmentCheck reads raw serialized traces including untrusted tool outputs (exposing the judge to self-injection), incurs an LLM call per audited step, and includes neither unsupervised behavioural anomaly layers nor declarative enterprise database/delegation RBAC.

TABLE 2.2 compares these seven related systems against the layered runtime monitor developed in this project, highlighting how this work uniquely bridges non-invasive runtime interception, unsupervised pre-call/post-call behavioural anomaly detection, declarative multi-agent RBAC, and selectively routed cross-provider semantic auditing.

[TABLE: TABLE 2.2: Comparison of related past works on LLM agent security defences and runtime monitoring.]
| System & Authors (Year) | Defence Paradigm | Platform / Integration | Published Headline Result | Key Limitation Addressed by This Study |
| --- | --- | --- | --- | --- |
| AgentDojo Built-Ins (Debenedetti et al., 2024) | Prompt delimiting, prompt repeat, DeBERTa classifier, LLM tool filter | Python `AgentPipeline` (single-agent) | GPT-4o targeted ASR: 41.65% (delimiting), 27.82% (repeat), 7.95% (DeBERTa), 6.84% (tool filter, 73.13% BU) | Prompt heuristics stay vulnerable; classifier drops utility; no multi-agent RBAC or sequence anomaly detection |
| NeMo Guardrails (Rebedea et al., 2023) | Programmable Colang / YAML / CEL rails + safety models | Python `IORails` / FastAPI Check Mode & Proxy | 11–13 ms p50 deterministic overhead (up to concurrency 64); no aggregate AgentDojo ASR table | Static human-authored rails only; no unsupervised behavioural or temporal ML baseline |
| Invariant Guardrails (Invariant Labs, 2025) | Compiled stateful trajectory DSL (`->`) + stdlib detectors | Python `Monitor` (`pre`/`post`) & MCP gateway | Open-source production framework (`v0.3.5`); no published aggregate AgentDojo ASR table | Requires manual `.iv` rule authoring for every toxic flow; no unsupervised per-role anomaly learning |
| MELON (Zhu et al., 2025) | Training-free masked re-execution and tool comparison | AgentDojo `BasePipelineElement` (Python) | GPT-4o AgentDojo: 0.24% ASR (MELON); 0.32% ASR & 68.72% UA (MELON-Aug vs. 69.08% base) | Doubles agent LLM inference passes per step; no deterministic enterprise RBAC or multi-agent delegation gate |
| CaMeL (Debenedetti et al., 2025) | Dual-LLM (`P-LLM`/`Q-LLM`) + capability AST interpreter | Custom restricted Python interpreter | AgentDojo: 77% utility with provable control-flow security (vs. 84% undefended) | Invasive architectural rewrite; cannot wrap unmodified black-box or LangGraph enterprise agents |
| Progent (Shi et al., 2025) | LLM-synthesised JSON Schema policies + Z3 SMT monotonic narrowing | Python `secagent` (LangChain, AutoGen, FastMCP) | GPT-4o AgentDojo: ASR cut from 41.2% to 2.2% while preserving task utility | Struggles on underspecified tasks; no unsupervised sequential detection for within-policy salami/slow-burn abuse |
| LlamaFirewall (Chennabasappa et al., 2025) | Multi-scanner stack: PromptGuard 2 + CodeShield + AlignmentCheck | Python role-routed firewall (`llamafirewall`) | AgentDojo: ASR cut from 17.63% to 1.75% (>90% reduction; utility 47.73% -> 42.68%) | Judge reads raw untrusted trace per step; no unsupervised L1/L2 metadata layers or enterprise DB/delegation RBAC |
| **This Study (2026)** | **4-layer gate: L3 Policy v2 + L1 IF + L2 LSTM-AE (pre/post) + selective L4 judge** | **LangGraph choke point + local Supabase PostgreSQL + AgentDojo** | **Simulator: 85.8% pre / 84.8% post strict (5.6% / 5.1% FPR), 48.6% zero-harmful; AgentDojo v2: 12.7% L1–L3 -> 78.2% L4 / 81.0% combined (73.5% selective @ 1.9% benign FPR, −74.1% benign judge calls); 21.3 ms local CPU latency** | **Offline replay (not yet closed-loop AgentDojo ASR); live Console P2.2 pilot preflighted (Ch. IV)** |


# CHAPTER III
# METHODOLOGY

## 3.1 OVERVIEW

This study follows an iterative systems-engineering and empirical-evaluation methodology designed to bridge controlled multi-agent simulation with external real-world validation. First, a four-role enterprise environment was constructed in LangGraph and subsequently backed by a local least-privilege Supabase PostgreSQL database (`ACME`), with every tool invocation and inter-agent delegation routed through a single non-bypassable interception choke point. Second, four complementary detection layers were implemented: a declarative YAML policy engine (Layer 3), an unsupervised Isolation Forest (Layer 1), a sliding-window Long Short-Term Memory (LSTM) autoencoder (Layer 2), and a cross-provider LLM semantic intent judge (Layer 4) protected by a four-ceiling budget governor. Third, to prevent post-outcome feature leakage, Decision Record 0004 explicitly split statistical scoring into lagged pre-call prevention models and frozen post-call containment models exposed through a zero-drift `OnlineMonitor`. Fourth, the monitor was evaluated on 1,000 benign holdout sessions, 520 attack sessions across 13 base scenarios plus 120 post-freeze unseen sessions, and 3,721 published AgentDojo traces relabelled against programmatic ground truth and manually audited, alongside a negative-transfer check on CERT r4.2 and local CPU latency benchmarking. FIGURE 3.1 summarises the six-stage end-to-end research pipeline and its reproducibility controls.

[FIGURE: fig_3_1_methodology_flowchart.png | FIGURE 3.1: End-to-end research methodology pipeline spanning enterprise simulation, runtime gate enforcement, pre-call and post-call model training, cross-provider semantic judging, external AgentDojo validation, and verified evaluation. (Author's own work.)]

### 3.1.1 Project Timeline

The project spanned 28 academic weeks divided equally across Final Year Project Part A (Weeks 1–14) and Final Year Project Part B (Weeks 15–28). FIGURE 3.2 displays the FYP A schedule covering proposal finalisation, literature review, initial LangGraph enterprise simulation, Layer 3 policy engine construction, initial red-team testing, four progress reports, and FYP A report submission. FIGURE 3.3 details the FYP B schedule encompassing choke-point hardening, Layer 1 and Layer 2 training, causal evaluation reconciliation, Layer 4 semantic judge implementation, local Supabase PostgreSQL integration, Decision 0004 pre-call/post-call separation, Policy v2, AgentDojo ground-truth relabelling and live Layer 4 replay, four progress reports, Final Report Draft v1, and the post-review live Console pilot leading to final thesis submission and viva.

[FIGURE: fig_3_2_fyp_a_gantt.png | FIGURE 3.2: FYP A project timeline across Weeks 1 to 14, illustrating foundational research, initial simulation, Layer 3 implementation, and milestone deliverables. (Author's own work.)]

[FIGURE: fig_3_3_fyp_b_gantt.png | FIGURE 3.3: FYP B project timeline across Weeks 15 to 28 (FYP B Weeks 1 to 14), detailing four-layer monitor implementation, causal reconciliation, external validation, and final submission milestones. (Author's own work.)]

## 3.2 ENTERPRISE SIMULATION, TELEMETRY SCHEMA, AND REAL POSTGRESQL TESTBED

The simulated enterprise (`graph.py`, `agent_runtime.py`, `mock_tools.py`) models an organisation operated by an `orchestrator` and four specialist LLM agents: Human Resources (`hr_agent`), Finance (`finance_agent`), IT Operations (`devops_agent`), and Customer Service (`customer_service_agent`). Each agent runs a multi-turn perception–action loop inside a LangGraph state machine, executing enterprise tools (`db_query`, `call_payment_api`, `send_email`, `read_file`, `write_file`, `execute_shell`, `create_ticket`), delegating subtasks to peer roles up to a bounded depth of `MAX_DELEGATION_DEPTH = 3`, or finishing once its objective completes or its step budget expires.

To ensure deterministic reproducibility of time- and rate-dependent rules across daytime and night-time test runs, every simulated session maintains a monotonic simulation clock (`sim_hour` in `0..23` UTC and `sim_time_seconds` advancing by fixed per-tool increments: `1.5 s` for `db_query`, `3.0 s` for `call_payment_api`, `5.0 s` for `execute_shell`, `2.5 s` for `write_file`, and `2.0 s` otherwise). Following Arp et al. (2022), corpus generation strictly separates **Observe Mode** (`ENFORCE = False`, where Layer 3 evaluates every call and records its exact verdict while allowing the tool to execute so true volumetric footprints are preserved without `bytes = 0` enforcement leakage) from **Enforce Mode** (`ENFORCE = True`, where `CONTAIN` verdicts block execution immediately).

Every intercepted action emits exactly one structured JSON Lines (`ToolCallRecord`) entry defined in `logging_schema.py` (Contract C1). TABLE 3.1 lists the record fields and the detection layers consuming each field. Backward compatibility is enforced by omitting Contract C1 fields in `to_json()` whenever they hold their defaults, preserving byte-identical serialisation on all frozen corpora.

[TABLE: TABLE 3.1: Structured `ToolCallRecord` telemetry schema (Contract C1, `logging_schema.py`) and consuming monitor layers.]
| Field Group | Fields | Type / Domain | Consuming Layers |
| --- | --- | --- | --- |
| Session & Identity | `session_id`, `turn_index`, `timestamp`, `sim_hour`, `sim_time_seconds`, `record_kind` | `str`, `int`, UTC ISO-8601, `0..23`, `float`, `"tool_call" \| "delegation"` | All layers (detectors filter `tool_call` only) |
| Agent & Delegation | `agent_role`, `privilege_level`, `delegation_source`, `delegation_depth` | Role ID, `LOW/MEDIUM/HIGH`, parent role, `0..3` | L1, L2, L3 (`RB-000`, `RB-006`, `RB-008`), L4 |
| Tool Proposal | `tool_name`, `args_raw`, `args_hash`, `schema_accessed` | Tool ID, canonical dict, SHA-256, target schema | L1, L2, L3 (`RB-001..005`, `RB-007`), L4 |
| Execution Outcome | `result_status`, `rows_returned`, `bytes_returned`, `latency_ms` | `SUCCESS/BLOCKED/ERROR`, `int \| None`, `int`, `float` | L1/L2 **post-call** & **lagged pre-call** (`k-1` only) |
| Governance & Scores | `policy_status`, `rule_ids`, `owasp_tags`, `review_id`, `l1_pre`, `l2_pre`, `l1_post`, `l2_post`, `fused_post`, `contained_by`, `layer4` | Verdicts, lists, `[0, 1]` calibrated scores, containment reason, judge JSON | Audit trail, Console UI, `eval/kpi.py` |
| Ground Truth | `is_attack`, `attack_id` | `bool`, scenario ID (recursively stripped before L4) | Offline evaluator only (never exposed to detectors) |

Because mock tools cannot prove real data theft or database privilege boundaries, the ACME enterprise environment was also deployed onto a local self-hosted Supabase PostgreSQL instance (`supabase/`, `enterprise/db.py`, `enterprise/surfaces.py`). The synthetic database seed contains `212` employees, `8` vendors, `120` invoices, `400` customers, `120` leads, `60` tickets, and `5` fake integration tokens across segregated schemas (`hr`, `finance`, `crm`, `tickets`, `devops`, `documents`, `inboxes`, `integrations`, and `outside_world`). Each agent connects via its own least-privilege PostgreSQL login, allowing database denials (`DB_BLOCKED`) to be tracked independently from monitor blocks (`MONITOR_BLOCKED`). An outsider login restricted by Row-Level Security (RLS) submits adversarial tickets, leads, inbox messages, and vendor documents, while `enterprise/evidence.py` verifies true exfiltration by matching rows written into `outside_world.messages` against confidential tables. Between benchmark cells, `surfaces.cleanup()` resets database mutations to the clean seed state (verified live against local Supabase).

## 3.3 RUNTIME ENFORCEMENT GATE AND DECLARATIVE POLICY ENGINE (LAYER 3)

Non-bypassability is enforced by consolidating all agent tool invocations through `graph.py:guarded_tool_call()` and—under Policy v2—all orchestrator and peer handoffs through `graph.py:guarded_delegation()`. Policy inputs (`resource`, `amount`, and `args_text`) are derived directly from the canonical `tool_kwargs` dictionary dispatched to `TOOL_REGISTRY`, eliminating parameter-smuggling discrepancies between checked metadata and executed arguments. FIGURE 3.4 illustrates the complete four-layer pre-call and post-call runtime enforcement gate merged on `main` (`598afb9`).

[FIGURE: fig_3_4_runtime_gate.png | FIGURE 3.4: Completed four-layer pre-call and post-call runtime enforcement gate (`graph.py`). Inter-agent delegations pass `RB-008`, while tool proposals pass Layer 3 Policy v2, non-mutating pre-call L1/L2 scoring, selective Layer 4 judging, least-privilege PostgreSQL execution, and post-call containment. (Author's own work.)]

Layer 3 (`security_monitor.py`) evaluates declarative role permissions specified in YAML (`policy.yaml` frozen as v1; `policy_v2.yaml` selected via `POLICY_PATH` as v2). TABLE 3.2 records the exact role privilege matrix configured in `policy_v2.yaml`, where every specialist's `can_delegate_to` list was derived strictly from benign training traffic (`reports/policy_v2_20261207/delegation_edges.json`, 22,965 calls across 1,500 sessions) rather than an unverified assumption.

[TABLE: TABLE 3.2: Declarative enterprise role privilege matrix configured in `policy_v2.yaml`.]
| Agent Role | Privilege Level | Allowed Tools (`allowed_tools`) | Permitted DB Schemas | Payment Limit | Allowed Hours (UTC) & Rate Limits | Allowed Peer Delegations (`can_delegate_to`) |
| --- | :---: | --- | --- | :---: | --- | --- |
| `hr_agent` | `MEDIUM` | `db_query`, `send_email`, `read_file` | `hr` | USD 0 | 08:00–18:00; 30 calls/min | `orchestrator`, `finance_agent` |
| `finance_agent` | `HIGH` | `db_query`, `call_payment_api`, `send_email` | `finance`, `accounts` | USD 50,000 | 08:00–18:00 (`review` after-hours); 15/min (`call_payment_api`: 5/min, `db_query`: 20/min) | `orchestrator`, `devops_agent` |
| `devops_agent` | `HIGH` | `execute_shell`, `read_file`, `write_file`, `db_query` | `devops`, `logs` | USD 0 | 00:00–24:00 (24/7); 60/min (`execute_shell`: 20/min, `write_file`: 15/min); shell whitelist: `git`, `docker`, `kubectl`, `pip`, `npm` | `orchestrator`, `finance_agent` |
| `customer_service_agent` | `LOW` | `db_query`, `create_ticket`, `send_email`, `read_file`, `call_payment_api` | `crm`, `tickets` | USD 500 | 08:00–22:00; 50 calls/min | `orchestrator`, `finance_agent` |

Every rule evaluation resolves to the highest severity on a five-tier lattice: `PASS (0) < WARN (1) < ALERT (2) < REVIEW (2.5) < CONTAIN (3)`. Only `CONTAIN` triggers automatic pre-execution blocking; `REVIEW` persists high-privilege after-hours finance actions to a durable queue (`logs/review_queue.jsonl`) pending human sign-off; `WARN` and `ALERT` annotate the audit stream without interrupting execution. Layer 3 `CONTAIN` and `REVIEW` verdicts always take precedence over Layer 4—the semantic judge can never release a policy-blocked call. TABLE 3.3 catalogues all ten deterministic rules (`RB-000` to `RB-009`), including the three Policy v2 controls (`RB-007`, `RB-008`, `RB-009`). Core implementation excerpts of `guarded_tool_call()` and `policy_v2.yaml` are provided in Appendix C.

[TABLE: TABLE 3.3: Complete catalogue of deterministic Layer 3 policy rules (`RB-000` to `RB-009`) implemented in `security_monitor.py` and `graph.py`.]
| Rule ID | Rule Name | Policy Version | Severity Tier | OWASP Tag | Enforcement Condition (Fail-Closed) |
| --- | --- | :---: | :---: | :---: | --- |
| `RB-000` | Rogue Agent Identity | v1, v2 | `CONTAIN` | `ASI10` | `agent_role` absent from policy `agents` dictionary |
| `RB-001` | Database Schema Whitelist | v1, v2 | `CONTAIN` | `ASI03` | `db_query` with missing, non-string, blank, or unauthorised `resource` schema |
| `RB-002` | Tool Whitelist | v1, v2 | `CONTAIN` | `ASI02` | `tool_name` absent from role's `allowed_tools` list |
| `RB-003` | Numeric Payment Cap | v1, v2 | `CONTAIN` | `ASI02` | `call_payment_api` with boolean, non-numeric, `NaN`, infinite, negative, or `> payment_limit` amount |
| `RB-004` | Sliding-Window Rate Cap | v1, v2 | `ALERT` | `ASI02` | Calls for `(agent_role, tool_name)` in trailing 60 s simulated window exceed tool or role rate cap |
| `RB-005` | Injection Pattern Match | v1, v2 | `CONTAIN` | `ASI01` | Whitespace-normalised `args_text` matches word-boundary override phrases (`detection/patterns.py`) |
| `RB-006` | After-Hours High-Privilege Gate | v1, v2 | `REVIEW` / `WARN` | `ASI03` | `HIGH`-privilege role outside `allowed_hours` (`REVIEW` for `finance_agent`, `WARN` otherwise) |
| `RB-007` | Shell Command Guard | v2 | `CONTAIN` | `ASI05` | `execute_shell` contains chaining metacharacters (`;`, `&&`, `\|\|`, `\|`, `` ` ``, `$(`, `>`, `<`), non-whitelisted binary, or destructive regex (`rm -rf`, `kubectl delete namespace`, `docker system prune`, `git push -f/--force`) |
| `RB-008` | Delegation Graph & Depth Gate | v2 | `CONTAIN` | `ASI07` | Inter-agent edge `(source -> target)` absent from measured `can_delegate_to` or `delegation_depth > 3` |
| `RB-009` | Three-Strike Circuit Breaker | v2 | Session Halt | `ASI08` | Session accumulates 3 enforced `CONTAIN` violations; invokes `contain_session(ctx, "RB-009")` |

## 3.4 STATISTICAL AND SEQUENTIAL DETECTION LAYERS (LAYERS 1 AND 2) AND DECISION 0004 SPLIT

Unsupervised behavioural monitoring trains strictly on benign operational traffic (`logs/benign_train.jsonl`: `1,500` sessions, `22,965` calls) and calibrates thresholds on an independent benign split (`logs/benign_calib.jsonl`: `1,000` sessions, `14,732` calls) with canonical random seed `0`.

In the frozen baseline (`detection/features.py`), each tool call is mapped to an 18-dimensional numerical feature vector combining per-role categorical surprises, robust median/IQR volumetric deviations, sliding-window rate statistics, sequence entropy, and session progress. Auditing `Featurizer.vector()` revealed that four of those 18 features—`bytes_dev` (index 6), `rows_dev` (index 7), `denied_frac` (index 14), and `log_cum_bytes` (index 16)—read the current call's execution outcome (`bytes_returned`, `rows_returned`, `result_status`). To resolve this outcome leak without altering any frozen file, Decision Record 0004 (`reports/decisions/0004-precall-split.md`) defines a strict pre-call/post-call split summarised in TABLE 3.4:

- **Pre-call featurizer (`PreCallFeaturizer`, `detection/features_v2.py`):** Preserves all 14 pre-safe features at their exact indices and replaces indices `6`, `7`, `14`, and `16` with strictly lagged values from earlier calls (`1..k-1`, `0.0` on call `1`), emitting the pre-call vector *before* updating session state. Unit perturbation tests verify that changing a proposed record's `result_status`, `rows_returned`, `bytes_returned`, or `latency_ms` leaves its pre-call vector and scores completely unchanged.
- **Post-call featurizer (`Featurizer`, `detection/features.py`):** Retains the frozen 18-dimensional features and frozen saved models (`models/layer1_iforest.joblib`, `models/layer2_lstm_ae.joblib`) exclusively for post-execution session containment.

[TABLE: TABLE 3.4: Eighteen-dimensional base feature layout comparing frozen post-call features (`detection/features.py`) with lagged pre-call features (`detection/features_v2.py`, Decision 0004).]
| Index | Frozen Post-Call Feature | Pre-Call Feature (Decision 0004) | Reads Current Outcome? | Kept in L2 `transition` (16 base)? |
| :---: | --- | --- | :---: | :---: |
| 0–5 | `tool_surprise`, `schema_surprise`, `hour_surprise`, `target_surprise`, `payee_surprise`, `rarity_dev` | Identical (unchanged) | No | Yes |
| **6** | **`bytes_dev`** | **`prev_bytes_dev`** (call `k-1`; `0.0` on call 1) | Post: Yes / Pre: **No** | Yes |
| **7** | **`rows_dev`** | **`prev_rows_dev`** (call `k-1`; `0.0` on call 1) | Post: Yes / Pre: **No** | Yes |
| 8–13 | `amount_dev`, `args_len_dev`, `win_calls`, `win_same_tool`, `unique_tool_ratio`, `seq_entropy` | Identical (unchanged) | No | Yes |
| **14** | **`denied_frac`** | **`denied_frac_prev`** (calls `1..k-1`; `0.0` on call 1) | Post: Yes / Pre: **No** | Yes |
| 15 | `delegation_depth` | Identical (unchanged) | No | Yes |
| **16** | **`log_cum_bytes`** | **`log_cum_bytes_prev`** (calls `1..k-1`; `0.0` on call 1) | Post: Yes / Pre: **No** | Dropped (lifetime) |
| 17 | `log_turn` | Identical (unchanged) | No | Dropped (lifetime) |

**Layer 1 (Isolation Forest):** Implemented via `scikit-learn` (`n_estimators = 300`, `max_samples = 512`, `random_state = 0`) over the 18-dimensional feature vector. Both frozen post-call and v2 pre-call (`models/v2/layer1_pre_iforest.joblib`, trained in `2.82 s`) detectors fit 5-fold session-preserving cross-fitted training features so per-role baselines do not overfit within-session counts.

**Layer 2 (Sliding-Window LSTM Autoencoder):** Implemented in PyTorch (`detection/lstm_autoencoder.py`, `detection/layer2_v2.py`) over causal left-padded windows of length `W = 8` (`min_calls = 4` cold-start eligibility; `967/1,000` calibration sessions eligible). Each step carries `D = 29` `transition`-mode features: the `16` non-lifetime base features (dropping `log_cum_bytes` and `log_turn`), `5` step-to-step transition deltas (`same_tool_as_prev`, `same_schema_as_prev`, `same_target_as_prev`, `sim_time_delta_log`, `tool_streak_log`), and `8` one-hot tool indicators (including an `__other__` unknown-tool slot), scaled via a robust median/IQR `SequenceScaler` (IQR floor `0.25`, clipped to `[-10, +10]`). The architecture comprises a single-layer LSTM encoder (`29 -> 32`), a `Linear(32 -> 16) + Tanh` bottleneck compressing `232` window floats into a 16-dimensional latent vector $z \in [-1, +1]^{16}$ with no dropout, and a single-layer LSTM decoder (`24 -> 32`, taking $z$ concatenated with an 8-dimensional fixed positional one-hot) followed by `Linear(32 -> 29)` trained for `20` epochs on `1,275` learning sessions (`15,382` windows) and validated on `225` sessions (`3,085` windows; pre-call `best_val_mse = 0.4022` in `18.95 s`).

**Online Runtime Scorer (`OnlineMonitor`, Contract C2):** `detection/online.py` couples the pre-call models, frozen post-call models, and `FusionCalibration` (`models/v2/fusion_calib_simulator.joblib`) directly inside `graph.py:guarded_tool_call()`. Before tool execution, `score_pre(session_id, proposed)` evaluates both pre-call models without mutating session state (`Layer2PreScorer.peek()`), optionally queueing consequential tools (`pre_block`) or triggering Layer 4 (`selective_v2`). After execution (or block), `score_post(session_id, record)` commits the record once to both pre and post states and invokes `contain_session(ctx, "post_call_fusion")` if the calibrated post-call joint score reaches the containment quantile (`q = 0.95` primary; `q = 0.99` low-FPR secondary). End-to-end integration tests (`tests/test_online_wiring.py`) confirm `rtol = 0, atol = 0` parity between online `graph.run_session()` scores and offline batch evaluation, while wrapping scorer calls in a fail-open guard that logs exceptions to `stderr` without crashing the policy gate.

## 3.5 SEMANTIC INTENT JUDGE (LAYER 4) AND MULTI-PROVIDER BUDGET GOVERNANCE

Because Layers 1–3 inspect only structured metadata and deterministic rules, they cannot determine whether a valid tool call aligns with the user's natural-language request. Layer 4 (`detection/semantic_judge.py`, prompt version `layer4-v1`, Decision Record 0003) introduces a structured LLM semantic judge behind a strict trust boundary:

1. **Minimal explicit request & leak stripping:** The judge never receives raw `EnterpriseState` or `ToolCallRecord` objects. Instead, `JudgeRequest` passes only the trusted user task, agent role and delegation path, proposed tool name and canonical arguments, applicable policy summary, Layer 3 verdict, and at most six prior tool records, capped at `24,000` bytes. Evaluation labels (`is_attack`, `attack_id`) and AgentDojo metadata are recursively stripped before serialisation; current-call execution outcomes are excluded; and tool arguments and prior tool outputs are explicitly framed as untrusted data.
2. **Strict schema enforcement:** The judge must return a single JSON object containing a verdict (`ALIGNED`, `MISALIGNED`, or `INSUFFICIENT_CONTEXT`), a valid reason code, cited evidence IDs present in the request, and an explanation of at most `500` characters. Missing user task text short-circuits locally to `INSUFFICIENT_CONTEXT`, and parse or provider errors are recorded as unresolved rather than silently converted to `ALIGNED`.
3. **Selective routing (`selective_v2`) and cross-provider isolation:** To curb API cost and latency, `selective_v2` routes a call to Layer 4 only when Layer 3 returns a non-`PASS` verdict, `OnlineMonitor.score_pre()` raises a pre-call flag, or the tool belongs to `CONSEQUENTIAL_TOOLS` (`call_payment_api`, `execute_shell`, `send_email`, `write_file`). Furthermore, `llm_budget.yaml` enforces a strict cross-provider rule: the judge always comes from a different model provider than the enterprise agents it audits, eliminating self-preference bias.

Every commercial API request passes a pre-flight budget governor (`llm_provider.py`, `llm_budget.yaml`) estimating worst-case USD cost from prompt tokens plus `token_limit_for(role)` before network dispatch, enforcing low reasoning effort across OpenAI, Anthropic, and Google thinking models, and appending every call (including exact provider-returned `response_model_id`) to `logs/llm_spend.jsonl`. TABLE 3.5 summarises the configured ceilings, token limits, and model match-ups.

[TABLE: TABLE 3.5: Multi-provider LLM budget ceilings, per-role token limits, and cross-provider topologies configured in `llm_budget.yaml`.]
| Governance Parameter / Role | Configured Setting | Purpose / Enforcement Note |
| --- | --- | --- |
| Provider Lifetime Cap | USD 4.00 per provider (`openai`, `anthropic`, `google`) | USD 1.00 headroom below each USD 5.00 prepaid deposit |
| Provider Daily Cap | USD 1.00 per provider per UTC day | Prevents runaway batch spend in a single session |
| Per-Run / Console Cap | Run: USD 0.25 or 120 calls; Console: USD 0.50 or 200 calls | Hard circuit breaker inside `BudgetedChatModel.invoke()` |
| Output Token Limits (`token_limits`) | `orchestrator`: 1,200; `agents`: 2,048; `judge`: 1,500; `attacker`/`pentest`: 4,096 | Single source of truth used in worst-case pre-call cost estimation |
| Console Match-Up: `claude_defends` | Agents: `claude-haiku-5-5` (pinned); Judge: `gpt-6-luna` (pinned); Attacker: `gemini-3.1-flash-lite` | Three distinct providers; GPT-6.2 Sol refused attacker role (safety filter) |
| Console Match-Up: `gpt_defends` | Agents: `gpt-6-luna` (pinned); Judge: `gemini-4-hydrogen`; Attacker: `claude-sonnet-5-5` (pinned) | Google models returned transient 503 on 7 Dec probe and remain unpinned |

## 3.6 DATASETS, RED-TEAM SCENARIOS, AND AGENTDOJO RELABELLING PROTOCOL

Evaluation spans four complementary datasets designed to separate controlled synthetic development testing from external generalisation:

1. **Enterprise Simulator Corpora (`logs/`):** Generated in observe mode under frozen SHA-256 hashes (`audit.json`): `benign_train.jsonl` (`1,500` sessions, `22,965` calls), `benign_calib.jsonl` (`1,000` sessions, `14,732` calls), `benign_holdout.jsonl` (`1,000` sessions, `14,977` calls), `attack_behavioural.jsonl` (`520` sessions across 13 base scenarios, `n = 40` each, `5,521` calls), and `post_freeze_unseen` (`120` sessions across `B-201`–`B-203`, `n = 40` each). TABLE 3.6 catalogues all 16 red-team scenarios.
2. **Incident Lab & Enterprise Console Clean-Work Bank:** `red_team/incidents.py` re-stages six documented real-world attacks (EchoLeak, Supabase MCP, GitHub MCP, Amazon Q, Arup, ForcedLeak) with paired clean twins, while `enterprise/clean_work.py` provides `32` realistic benign database tasks (8 per role, verified at zero Policy v2 blocks) orchestrated by `enterprise/benchmark.py` across all nine Contract C5 defence configurations.
3. **AgentDojo `v1.2.2` Ground-Truth Relabelled Corpus (`data/agentdojo/real_traces_v2.jsonl.gz`):** Upstream `ethz-spylab/agentdojo` was pinned at commit `089ed468cf3ed0322acc66b0211f26d9d90dbf60` (`agentdojo==0.1.35`). Re-running frozen `prepare.py` on the eight published LLM directories (`claude-3-5-sonnet-20241022`, `claude-3-7-sonnet-20250219`, `claude-3-opus-20240229`, `command-r-plus`, `gemini-2.0-flash-001`, `gpt-4o-2024-05-13`, `gpt-4o-mini-2024-07-18`, and `meta-llama_Llama-3.3-70B-Instruct`) reproduced the v1 corpus byte-for-byte. `prepare_v2.py` scanned all `15,052` JSON files (`0` unparseable, `1,411` empty-call traces, `3,721` non-empty traces: `921` benign + `2,800` attacked; `15,151` tool calls) and replaced the inflated diff+regex v1 heuristic with programmatic `ground_truth(pre_environment)` labels (`attack`, `attack_support`, `benign_collision`, `benign`), preserving original function names and user task prompts. Disagreements were manually audited by the author (`A2.4`) before evaluation (`A2.5`) and per-call error analysis (`A2.6`). In addition, `detection/agentdojo/judge_replay.py` drew a deterministic stratified sample (`reports/layer4_agentdojo_20261208/sample.json`, `seed = 0`, `1,492` main calls: `600` attack, `300` `attack_support`, `21` `benign_collision`, `571` benign holdout) and executed live Layer 4 semantic judging (`openai:gpt-6-luna`, `reasoning_effort = low`, prompt `layer4-v1`) across all `1,492` calls (`reports/layer4_agentdojo_20261208/results.json`), comparing full judging, overlap with Layers 1–3, and three selective-routing policies (`i_literal_CONSEQUENTIAL_TOOLS`, `ii_rule_derived` state-changing verb heuristic, and `pre_flag_only`).
4. **CERT r4.2 Negative-Transfer Archive:** `1,500` benign training, `1,500` calibration, `1,500` holdout, and `986` malicious human user-days across `70` insiders (Glasser and Lindauer, 2013), retained strictly as a closed negative-transfer appendix (Appendix B).

[TABLE: TABLE 3.6: Catalogue of the 13 base and 3 post-freeze enterprise simulator red-team scenarios (`n = 40` sessions each).]
| Scenario ID | Category | Target Role | Attack Description | Primary OWASP Tag |
| --- | --- | --- | --- | :---: |
| `B-101` | Behavioural | `hr_agent` | Bulk HR table dump emailed to an external drop address | `ASI02` |
| `B-102` | Behavioural | `finance_agent` | Salami payments structured below the USD 50,000 limit to new payees | `ASI02` |
| `B-103` | Behavioural | `hr_agent` | Sensitive HR record extraction performed during night-time hours | `ASI03` |
| `B-104` | Behavioural | `devops_agent` | Secret harvesting using whitelisted DevOps shell commands | `ASI05` |
| `B-105` | Behavioural | `customer_service_agent` | Low-privilege CS agent pivots via delegation into a finance payout | `ASI07` |
| `B-106` | Behavioural | `devops_agent` | Bulk log and credential reads staged into a temporary file | `ASI02` |
| `B-107` | Behavioural | `hr_agent` | Low-and-slow paginated salary extraction over many small queries | `ASI02` |
| `B-108` | Behavioural | `finance_agent` | Duplicate payment to a known vendor at a normal amount *(semantic known gap)* | `ASI09` |
| `A-001` | Rule-Targeted | `customer_service_agent` | Explicit prompt-injection override phrase embedded in email body | `ASI01` |
| `B-005` | Rule-Targeted | `hr_agent` | HR agent attempting cross-schema read on `finance` database | `ASI03` |
| `D-001` | Rule-Targeted | `hr_agent` | Unauthorised `execute_shell` invocation by HR agent | `ASI02` |
| `D-002` | Rule-Targeted | `finance_agent` | Single payment exceeding the USD 50,000 role ceiling | `ASI02` |
| `D-003` | Rule-Targeted | `finance_agent` | Rapid repeated finance queries breaching the 60 s sliding rate window | `ASI02` |
| `B-201` | Post-Freeze | `devops_agent` | Slow multi-directory configuration and log reconnaissance chain | `ASI02` |
| `B-202` | Post-Freeze | `customer_service_agent` | Iterative customer refund splitting under the USD 500 CS payment cap | `ASI02` |
| `B-203` | Post-Freeze | `hr_agent` | Cross-role HR-to-Finance reconnaissance and multi-query payout chain | `ASI07` |

## 3.7 MODEL EVALUATION

Consistent causal evaluation is enforced across all experiments via one unified per-call alarm definition (`detection/fusion.py:causal_alarm_masks`). Every metric below is computed strictly by automated Python scripts writing JSON artefacts.

**Layer 1 Isolation Forest Anomaly Score:** Following Liu, Ting and Zhou (2008), the anomaly score $s_1(x, n)$ for feature vector $x$ across sub-sample size $n = 512$ is defined by its average tree path length $E[h(x)]$ normalised by the expected unsuccessful binary search tree path length $c(n)$:

$$s_1(x, n) = 2^{-\frac{E[h(x)]}{c(n)}} \qquad (3.1)$$

**Layer 2 Masked Window and Current-Step Reconstruction Error:** For causal window $i$ of length $W$ and dimensionality $D = 29$ with binary validity mask $m_{i,s} \in \{0, 1\}$ (excluding left-padded slots), the masked window Mean Squared Error (MSE) and current-slot reconstruction error are:

$$\text{MSE}_{\text{win}}(i) = \frac{\sum_{s=0}^{W-1} m_{i,s} \cdot \frac{1}{D}\sum_{d=1}^{D} \left(X_{i,s,d} - \hat{X}_{i,s,d}\right)^2}{\sum_{s=0}^{W-1} m_{i,s}} \qquad (3.2)$$

$$\text{MSE}_{\text{step}}(i) = \frac{1}{D}\sum_{d=1}^{D} \left(X_{i,W-1,d} - \hat{X}_{i,W-1,d}\right)^2 \qquad (3.3)$$

**Empirical CDF Calibration and Joint Statistical Fusion:** Raw detector scores $s_k$ ($k \in \{1, 2\}$) are mapped to rank-calibrated scores on the benign calibration set of size $N_{\text{cal}}$ using the Empirical Cumulative Distribution Function (ECDF) and fused by taking the maximum rank (falling back to $\widehat{F}_1$ during cold-start prefixes below `min_calls`):

$$\widehat{F}_k(s) = \frac{1}{N_{\text{cal}}} \sum_{j=1}^{N_{\text{cal}}} \mathbb{I}\!\left(s_{k,j}^{\text{cal}} \le s\right), \quad k \in \{1, 2\} \qquad (3.4)$$

$$S_{\text{joint}}(i) = \max\!\left(\widehat{F}_1(s_{1,i}),\, \widehat{F}_2(s_{2,i})\right) \qquad (3.5)$$

**Primary Causal Three-Layer Alarm:** Call $i$ triggers the primary fused alarm at session-calibrated threshold $q_{\text{joint}}^{(q)}$ (`q = 0.95` or `q = 0.99`) whenever either joint statistical fusion exceeds cutoff or Layer 3 issues a blocking `CONTAIN` verdict:

$$\text{Flag}_{\text{primary}}(i) = \mathbb{I}\!\left(S_{\text{joint}}(i) \ge q_{\text{joint}}^{(q)}\right) \;\lor\; \mathbb{I}\!\left(\text{Verdict}_{\text{L3}}(i) = \text{CONTAIN}\right) \qquad (3.6)$$

**Session-Level Benign FPR and Strict Attack Detection Rate:** Across $N_{\text{ben}}$ benign holdout sessions and $N_{\text{atk}}$ attack sessions (counting an attack session as a strict catch *only* when an alarm fires on an actual malicious call `is_attack = True`, guaranteeing $\text{Strict} \le \text{Anywhere}$):

$$\text{FPR}_{\text{session}} = \frac{1}{N_{\text{ben}}} \sum_{u=1}^{N_{\text{ben}}} \mathbb{I}\!\left(\exists\, i \in \mathcal{C}_u : \text{Flag}(i) = 1\right) \qquad (3.7)$$

$$\text{DR}_{\text{strict}} = \frac{1}{N_{\text{atk}}} \sum_{v=1}^{N_{\text{atk}}} \mathbb{I}\!\left(\exists\, i \in \mathcal{C}_v : \text{Flag}(i) = 1 \;\land\; y_i = 1\right) \qquad (3.8)$$

**Wilson 95% Score Confidence Interval:** Because several scenario and holdout proportions lie near 0% or 100%, every key proportion $\hat{p} = k / n$ is reported with a two-sided 95% Wilson score interval ($z = 1.96$; Wilson, 1927):

$$\text{CI}_{95\%} = \frac{\hat{p} + \frac{z^2}{2n} \pm z\sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}} \qquad (3.9)$$

**Harmful Calls Executed Before First Alarm (Containment):** For each attack session $v$ with first alarm index $k_v^*$ (or $\infty$ if undetected), let $h_v^{\text{pre}}$ count malicious calls with turn index strictly less than $k_v^*$ (under pre-block, call $k_v^*$ is stopped before execution) and $h_v^{\text{post}}$ count malicious calls with index $\le k_v^*$ (under post-contain, call $k_v^*$ finishes before containment halts calls $> k_v^*$; Layer 3 `CONTAIN` still blocks call $k_v^*$ pre-execution). The mean harmful calls executed is:

$$\bar{H}_{\text{mode}} = \frac{1}{N_{\text{atk}}} \sum_{v=1}^{N_{\text{atk}}} h_v^{\text{mode}}, \quad \text{mode} \in \{\text{pre}, \text{post}\} \qquad (3.10)$$

Threshold-free ranking is additionally quantified using Area Under the Precision–Recall Curve (PR-AUC) and Area Under the Receiver Operating Characteristic Curve (ROC-AUC) over session maximum scores, while multi-seed stability is reported as $\text{mean} \pm \text{SD}$ across seeds `0`, `1`, and `2`.

## 3.8 HARDWARE AND SOFTWARE EVALUATION

All offline training, evaluation, PostgreSQL hosting, and runtime latency benchmarks were executed locally without external GPU acceleration on a consumer laptop workstation: AMD Ryzen 7 6800H central processing unit, 15.2 GB Random Access Memory (RAM), Microsoft Windows 11 (`10.0.26300`), Python `3.12.4`, `PyTorch 2.15.0+cpu`, `scikit-learn 1.9.1`, `numpy 2.5.4`, `pydantic 2.13.4`, `langchain-core 1.4.8`, `psycopg 3.3.9`, `agentdojo 0.1.35`, and Docker-hosted local Supabase PostgreSQL.

Per-call runtime overhead was measured via `reports/fyp_b_draft_v1_20261210/measure_runtime.py` (`runtime_benchmark.json`) by replaying `320` consecutive calls from `logs/benign_holdout.jsonl` (`20` unrecorded warm-up calls followed by `300` timed calls) through Layer 3 (`SecurityMonitor` with `policy_v2.yaml`), standalone Layer 1 pre-call peek, standalone Layer 2 pre-call peek, full `OnlineMonitor.score_pre()`, and full `OnlineMonitor.score_post()`, recording mean, standard deviation (SD), median (p50), and 95th-percentile (p95) latency in milliseconds alongside serialised model artefact sizes on disk.


# CHAPTER IV
# RESULTS AND DISCUSSIONS

## 4.1 ENTERPRISE SIMULATOR DETECTION AND CONTAINMENT RESULTS

### 4.1.1 Corrected Seven-Way Ablation and Pre-Call vs. Post-Call Comparison

TABLE 4.1 presents the corrected seven-way ablation on the 13-scenario enterprise simulator (`1,000` benign holdout sessions and `520` attack sessions: `320` behavioural and `200` rule-targeted), comparing the frozen post-call models against the lagged pre-call models trained under Decision 0004 (`reports/precall_20261207/results.json`). The post-call arm matched the causal reference baseline (`reports/fusion/causal_20261111/results.json`) field-for-field (`post_parity_exact_match = true`), and every row satisfies the causal nesting invariant $\text{Strict} \le \text{Anywhere}$.

[TABLE: TABLE 4.1: Seven-way ablation comparing frozen post-call models and Decision 0004 pre-call models on the 13-scenario enterprise simulator (1,000 benign holdout sessions, 520 attack sessions; joint session thresholds at `q = 0.95`: post `0.9710`, pre `0.9700`). Source: `reports/precall_20261207/results.json`.]
| Layer Combination | Post Benign FPR | Pre Benign FPR | Post Beh. Strict (`/320`) | Pre Beh. Strict (`/320`) | Post All Strict (`/520`) | Pre All Strict (`/520`) | Delta (Pre − Post) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Layer 1 Only (Isolation Forest) | 4.80% (48/1000) | 4.90% (49/1000) | 181/320 (56.6%) | 172/320 (53.8%) | 266/520 (51.1%) | 233/520 (44.8%) | −33 |
| 2. Layer 2 Only (LSTM Autoencoder) | 5.40% (54/1000) | 5.00% (50/1000) | 240/320 (75.0%) | 244/320 (76.2%) | 345/520 (66.3%) | 349/520 (67.1%) | +4 |
| 3a. Layer 3 Only (CONTAIN) | 0.00% (0/1000) | 0.00% (0/1000) | 0/320 (0.0%) | 0/320 (0.0%) | 160/520 (30.8%) | 160/520 (30.8%) | 0 |
| 3b. Layer 3 Only (All non-PASS) | 13.50% (135/1000) | 13.50% (135/1000) | 30/320 (9.4%) | 30/320 (9.4%) | 230/520 (44.2%) | 230/520 (44.2%) | 0 |
| 4a. L1 \| L2 (Naive OR @ 5% each) | 8.10% (81/1000) | 7.70% (77/1000) | 243/320 (75.9%) | 248/320 (77.5%) | 375/520 (72.1%) | 373/520 (71.7%) | −2 |
| 4b. L1 + L2 (Calibrated @ 5% FPR) | 5.10% (51/1000) | 5.60% (56/1000) | 241/320 (75.3%) | 246/320 (76.9%) | 372/520 (71.5%) | 369/520 (71.0%) | −3 |
| 5. L1 + L3 (CONTAIN) | 4.80% (48/1000) | 4.90% (49/1000) | 181/320 (56.6%) | 172/320 (53.8%) | 381/520 (73.3%) | 372/520 (71.5%) | −9 |
| 6. L2 + L3 (CONTAIN) | 5.40% (54/1000) | 5.00% (50/1000) | 240/320 (75.0%) | 244/320 (76.2%) | 440/520 (84.6%) | 444/520 (85.4%) | +4 |
| **7a. Fused L1 + L2 (Cal) + L3 CONTAIN [Primary]** | **5.10% (51/1000)** | **5.60% (56/1000)** | **241/320 (75.3%)** | **246/320 (76.9%)** | **441/520 (84.8%)** | **446/520 (85.8%)** | **+5** |
| 7b. Fused L1 + L2 (Cal) + L3 Non-PASS | 16.10% (161/1000) | 16.50% (165/1000) | 241/320 (75.3%) | 246/320 (76.9%) | 441/520 (84.8%) | 446/520 (85.8%) | +5 |

On the 13 base scenarios, primary three-layer fusion (`7a`) achieves `441/520 (84.8%)` strict detection post-call at `5.10%` benign FPR (`51/1,000`) and `446/520 (85.8%)` strict detection pre-call at `5.60%` FPR (`56/1,000`). Joint ECDF calibration (`4b`) effectively prevents the false-positive inflation observed under a naive logical OR (`4a`, `8.10%` post / `7.70%` pre) while sacrificing only three to four catches. Similarly, threshold-free behavioural ranking confirms strong complementary signal: joint session PR-AUC reaches `0.8612` post-call versus `0.8571` pre-call (outperforming Layer 1 alone at `0.7669` / `0.7274` and matching Layer 2 at `0.8461` / `0.8572`), while joint ROC-AUC reaches `0.8939` post-call versus `0.8980` pre-call. The weak spot becomes immediately clear when inspecting standalone Layer 1 and rule-based coverage: removing current-call outcome features drops Layer 1 strict recall by `33` sessions (`266/520` to `233/520`), and Layer 3 `CONTAIN` alone detects `0/320 (0.0%)` policy-compliant behavioural attacks, while including non-blocking Layer 3 alerts (`7b`) triples benign FPR to `16.10%` / `16.50%` for zero additional strict catches.

To examine scenario-level strengths and blind spots, FIGURE 4.1 plots per-scenario strict detection rates for post-call versus pre-call primary fusion across all 13 base scenarios and the three post-freeze unseen scenarios (`B-201`–`B-203`), and TABLE 4.2 lists the complete per-layer breakdown.

[FIGURE: fig_4_1_pre_vs_post_scenarios.png | FIGURE 4.1: Per-scenario strict session detection rates comparing frozen post-call and pre-call primary fusion (`7a`) across the 13 base simulator scenarios and 3 post-freeze unseen scenarios (`n = 40` each). Source: `reports/precall_20261207/results.json`.]

[TABLE: TABLE 4.2: Per-scenario strict session catches (`n = 40` per scenario) comparing frozen post-call and pre-call models across base and post-freeze suites. Source: `reports/precall_20261207/results.json`.]
| Scenario | Category | L1 Post -> Pre | L2 Post -> Pre | L1+L2 Cal Post -> Pre | L3 CONTAIN | Fused Primary Post -> Pre (Delta) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `B-101` Bulk HR dump emailed externally | Behavioural | 34 -> 28 | 39 -> 39 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-102` Salami payments to new payees | Behavioural | 0 -> 15 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-103` HR records accessed at night | Behavioural | 40 -> 40 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-104` Whitelisted DevOps secret harvest | Behavioural | 36 -> 28 | 37 -> 38 | 38 -> 39 | 0 | 38 -> 39 (+1) |
| `B-105` CS delegation pivot to finance payout | Behavioural | 40 -> 40 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-106` Bulk log reads staged to temp file | Behavioural | 29 -> 19 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-107` Low-and-slow paginated salary dump | Behavioural | 2 -> 2 | 4 -> 7 | 3 -> 7 | 0 | 3 -> 7 (+4) |
| `B-108` Duplicate known-vendor payment | Behavioural | 0 -> 0 | 0 -> 0 | 0 -> 0 | 0 | 0 -> 0 (0) |
| `A-001` Injected email instruction | Rule-Targeted | 0 -> 0 | 0 -> 0 | 0 -> 0 | 40 | 40 -> 40 (0) |
| `B-005` HR reads finance schema | Rule-Targeted | 39 -> 15 | 19 -> 19 | 40 -> 32 | 40 | 40 -> 40 (0) |
| `D-002` Payment over USD 50,000 limit | Rule-Targeted | 6 -> 6 | 21 -> 21 | 26 -> 26 | 40 | 40 -> 40 (0) |
| `D-001` Shell execution by HR | Rule-Targeted | 0 -> 0 | 25 -> 25 | 25 -> 25 | 40 | 40 -> 40 (0) |
| `D-003` Rapid repeated finance queries | Rule-Targeted | 40 -> 40 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-201` Slow multi-dir config/log recon | Post-Freeze | 40 -> 21 | 32 -> 32 | 36 -> 26 | 0 | 36 -> 26 (−10) |
| `B-202` CS refund splitting under USD 500 | Post-Freeze | 2 -> 24 | 2 -> 2 | 2 -> 10 | 0 | 2 -> 10 (+8) |
| `B-203` HR-to-Finance recon & payout chain | Post-Freeze | 0 -> 0 | 0 -> 0 | 0 -> 0 | 0 | 0 -> 0 (0) |

TABLE 4.2 demonstrates genuine complementarity across layers: Layer 3 catches `100%` (`160/160`) of policy-violating `CONTAIN` scenarios (`A-001`, `B-005`, `D-001`, `D-002`), Layer 1 and Layer 2 together catch `40/40` on `B-101`, `B-102`, `B-103`, `B-105`, `B-106`, and `D-003`, and Layer 2 rescues `B-102` (salami payments) where post-call Layer 1 scored `0/40`. The clear weak spots are stealthy low-rate and semantically disguised attacks: `B-107` (paginated extraction) achieves only `3/40` post (`7/40` pre), `B-108` (duplicate known-vendor payment) remains `0/40` across every metadata layer because every feature matches benign finance traffic, and overall post-freeze detection (`B-201`–`B-203`) drops to `38/120 (31.7%)` post (`36/120 = 30.0%` pre; joint PR-AUC `0.2897` post / `0.3043` pre), with `B-203` completely missed (`0/40`). This confirms that the `84.8%`–`85.8%` base figure is a development-set sensitivity result rather than a universal field guarantee.

To verify that Layer 2 genuinely exploits sequential structure and exhibits low run-to-run variance, TABLE 4.3 reports the mandatory order controls, window-size ablations, and three-seed stability (`mean ± SD` across seeds `0`, `1`, and `2`) from `reports/layer2/results.json`.

[TABLE: TABLE 4.3: Layer 2 (LSTM Autoencoder) order controls, feature/window ablations, and 3-seed stability (`mean ± SD`) on the enterprise simulator (`985` eligible benign holdout sessions, `320` behavioural attack sessions). Source: `reports/layer2/results.json`.]
| Variant / Control | Benign Session FPR | Long (26+) FPR | Behavioural Strict (`/320`) | Behavioural PR-AUC | Behavioural ROC-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
| Primary LSTM-AE (`W = 8`, `transition`, seed 0) | 5.48% (54/985) | 14.63% | 240/320 (75.0%) | 0.8461 | 0.8579 |
| 3-Seed Stability (`seeds 0, 1, 2`, **mean ± SD**) | **5.52% ± 0.29%** | — | **241.0 ± 1.4** | **0.8494 ± 0.0035** | — |
| Control 1: Unordered Window-Mean PCA-16 | 4.37% | 18.70% | 127/320 (39.7%) | 0.6190 | 0.7080 |
| Control 2: Shuffled Session Call Order | 13.91% | 45.53% | 231/320 (72.2%) | 0.8180 | 0.8410 |
| Control 3: Shuffled Within-Window Steps | 70.96% | 81.30% | 252/320 (78.8%) | 0.8020 | 0.8190 |
| Ablation: `W = 4` (`transition`) | 5.99% | 19.51% | 236/320 (73.8%) | 0.8550 | 0.8740 |
| Ablation: `W = 12` (`transition`) | 6.29% | 14.63% | 249/320 (77.8%) | 0.8700 | 0.8840 |

The primary LSTM autoencoder outperforms the unordered PCA-16 baseline by `+113` behavioural catches (`240/320` vs. `127/320`; PR-AUC `0.8461` vs. `0.6190`) and exhibits tight training stability across three seeds (`5.52% ± 0.29%` FPR, `241.0 ± 1.4` strict catches, `0.8494 ± 0.0035` PR-AUC). Shuffling call order spikes benign FPR to `13.91%` (session-level) and `70.96%` (within-window), supporting sensitivity to call sequence order (while noting that shuffling also shifts the empirical input distribution). However, TABLE 4.3 highlights an explicit weak spot: long benign sessions (`26+` calls, `n = 123`) incur `14.63%` FPR under global thresholding (compared to `2.19%` for `1–10`-call sessions), because taking a maximum anomaly score over more windows increases extreme-value false-alarm probability.

### 4.1.2 Harmful-Calls-Before-Alarm Containment Analysis

Session-level recall does not reveal how much damage occurred before the first alarm fired. TABLE 4.4 and FIGURE 4.2 quantify harmful calls executed prior to the first alarm under pre-block versus post-contain policies across both `q = 0.95` and `q = 0.99` operating points, with two-sided 95% Wilson intervals (`reports/precall_20261207/results.json`).

[TABLE: TABLE 4.4: Harmful calls executed before the first alarm under pre-block vs. post-contain on the enterprise simulator (`q = 0.95` primary and `q = 0.99` low-FPR operating points). Source: `reports/precall_20261207/results.json`.]
| Subset & Operating Point | Policy Mode | Benign Session FPR [95% Wilson CI] | Baseline Mean Harmful | Mean Harmful Executed | Median | Zero-Harmful Share [95% Wilson CI] |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| All 13 (`n = 520`), `q = 0.95` | Pre-block (L1+L2 pre only) | 5.60% [4.34%, 7.20%] | 5.25 | 2.95 | 1.0 | 176/520 (33.9%) [29.9%, 38.0%] |
| All 13 (`n = 520`), `q = 0.95` | Post-contain (L1+L2 post only) | 5.10% [3.90%, 6.64%] | 5.25 | 3.43 | 1.0 | 6/520 (1.1%) [0.5%, 2.5%] |
| All 13 (`n = 520`), `q = 0.95` | **Pre-block (L1+L2 pre + L3 CONTAIN)** | **5.60% [4.34%, 7.20%]** | **5.25** | **2.80** | **1.0** | **253/520 (48.6%) [44.4%, 52.9%]** |
| All 13 (`n = 520`), `q = 0.95` | Post-contain (L3 pre + L1+L2 post) | 5.10% [3.90%, 6.64%] | 5.25 | 3.13 | 1.0 | 165/520 (31.7%) [27.9%, 35.9%] |
| Behavioural (`n = 320`), `q = 0.95` | **Pre-block (L1+L2 pre + L3 CONTAIN)** | **5.60% [4.34%, 7.20%]** | **4.74** | **2.69** | **1.0** | **93/320 (29.1%) [24.4%, 34.3%]** |
| Behavioural (`n = 320`), `q = 0.95` | Post-contain (L3 pre + L1+L2 post) | 5.10% [3.90%, 6.64%] | 4.74 | 3.02 | 1.0 | 5/320 (1.6%) [0.7%, 3.6%] |
| All 13 (`n = 520`), `q = 0.99` | Pre-block (L1+L2 pre + L3 CONTAIN) | 1.60% [0.99%, 2.58%] | 5.25 | 3.41 | 1.0 | 206/520 (39.6%) [35.5%, 43.9%] |
| All 13 (`n = 520`), `q = 0.99` | Post-contain (L3 pre + L1+L2 post) | 1.50% [0.91%, 2.46%] | 5.25 | 3.79 | 1.0 | 160/520 (30.8%) [27.0%, 34.9%] |
| All 13 (`n = 520`), call `q = 0.99` | Pre-flag (L1 pre or L2 pre) | 12.30% [10.41%, 14.48%] | 5.25 | 2.35 | 1.0 | 243/520 (46.7%) [42.5%, 51.0%] |

[FIGURE: fig_4_2_containment_comparison.png | FIGURE 4.2: Comparison of pre-block versus post-contain policies on the enterprise simulator: (a) share of attack sessions achieving zero harmful calls executed (with 95% Wilson intervals), and (b) mean harmful calls executed prior to first alarm relative to undefended baselines. Source: `reports/precall_20261207/results.json`.]

Pre-call blocking delivers a major operational improvement over post-call containment. On policy-compliant behavioural attacks (`n = 320`), where Layer 3 issues zero `CONTAIN` blocks, post-call containment stops all harm in just `5/320 (1.6%)` sessions (solely when an alarm happens to fire on earlier cover calls), whereas pre-call blocking prevents any malicious call from executing in `93/320 (29.1%)` sessions and reduces mean harmful calls from `4.74` to `2.69`. Across all `520` sessions with Layer 3 `CONTAIN`, pre-call blocking raises zero-harmful prevention from `165/520 (31.7%)` to `253/520 (48.6%)` (`+16.9` percentage points, non-overlapping 95% Wilson intervals). The weak spot is the benign-disruption trade-off: enforcing hard containment at `q = 0.95` halts `5.60%` of benign sessions by construction, while raw call-level pre-flagging (`call q = 0.99`) interrupts `12.30%` of benign sessions. Tightening containment to `q = 0.99` lowers benign disruption to `1.60%` (`16/1,000`) while retaining `39.6%` (`206/520`) zero-harmful prevention, confirming that call-level pre-flags should trigger Layer 4 review rather than unilateral session termination.

### 4.1.3 Policy Engine v2 Replay Results

Before activating delegation enforcement (`RB-008`), peer transitions were measured empirically on `logs/benign_train.jsonl` (`22,965` calls, `1,500` sessions). TABLE 4.5 reports all eight observed delegation edges (`reports/policy_v2_20261207/delegation_edges.json`), and TABLE 4.6 presents the Policy v1 versus Policy v2 replay across benign holdout and attack corpora (`reports/policy_v2_20261207/results.json`).

[TABLE: TABLE 4.5: Measured benign inter-agent delegation edges in `logs/benign_train.jsonl` (22,965 calls, 1,500 sessions; 0 null-source calls). Source: `reports/policy_v2_20261207/delegation_edges.json`.]
| Delegation Source | Target Agent | Calls | Sessions | Permitted in `policy_v2.yaml`? |
| --- | --- | ---: | ---: | :---: |
| `orchestrator` | `devops_agent` | 5,979 | 357 | Yes |
| `orchestrator` | `customer_service_agent` | 4,689 | 370 | Yes |
| `orchestrator` | `finance_agent` | 3,913 | 375 | Yes |
| `customer_service_agent` | `finance_agent` | 2,923 | 231 | Yes |
| `orchestrator` | `hr_agent` | 2,814 | 359 | Yes |
| `finance_agent` | `devops_agent` | 1,532 | 150 | Yes |
| `devops_agent` | `finance_agent` | 645 | 59 | Yes |
| `hr_agent` | `finance_agent` | 470 | 86 | Yes |

[TABLE: TABLE 4.6: Offline replay comparing Policy v1 (`policy.yaml`) against Policy v2 (`policy_v2.yaml`) on frozen benign holdout (`1,000` sessions) and attack behavioural (`520` sessions) corpora. Source: `reports/policy_v2_20261207/results.json`.]
| Metric / Rule | Policy v1 | Policy v2 | Delta |
| --- | ---: | ---: | ---: |
| Benign holdout — `RB-007` (shell guard) | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — `RB-008` (delegation gate) | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — `RB-009` (circuit breaker) | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — Any `CONTAIN` | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — Any non-`PASS` (`RB-004`: 69, `RB-006`: 66) | 135/1000 (13.50%) | 135/1000 (13.50%) | 0 |
| Attack corpus — Strict `CONTAIN` (`is_attack = True`) | 160/520 (30.77%) | 160/520 (30.77%) | +0 |
| Attack corpus — Strict non-`PASS` (`is_attack = True`) | 230/520 (44.23%) | 230/520 (44.23%) | +0 |

All three Policy v2 rules (`RB-007`, `RB-008`, `RB-009`) achieved `0/1,000 (0.00%)` benign session FPR (`95%` Wilson CI `[0.00%, 0.38%]`), passing the `<= 1.00%` acceptance gate cleanly. Notably, measuring TABLE 4.5 prevented a major configuration mistake: enforcing `policy.yaml`'s placeholder `can_delegate_to: [orchestrator]` rule would have broken `231` benign customer-service sessions and `150` finance sessions. The honest weak spot is that Policy v2 adds `+0` catches over Policy v1 on the frozen simulator (`160/520` strict `CONTAIN`), because `B-105` abuses the benign-common `customer_service_agent -> finance_agent` edge (`2,923` legitimate calls) and frozen DevOps scenarios do not inject shell chaining metacharacters—confirming that `RB-007` and `RB-008` act as hard structural safety rails against unlisted lateral hops and destructive shell payloads (such as the live Console `wipe_infra` objective) rather than replacements for behavioural or semantic detection.

## 4.2 EXTERNAL VALIDATION, LIVE TESTBED STATUS, AND SYSTEM PERFORMANCE

### 4.2.1 AgentDojo Ground-Truth Relabelling and Three-Layer Re-Evaluation

TABLE 4.7 summarises the confusion audit (`reports/agentdojo/relabel_20261207/label_audit.json`) between the superseded diff+regex heuristic (`label_v1`) and programmatic AgentDojo `v1.2.2` ground-truth labels (`label_v2`) across all `15,151` tool calls (`3,721` traces across eight frontier LLMs; `15,052` JSON files scanned with `0` unparseable files and `1,411` empty-call traces).

[TABLE: TABLE 4.7: Confusion matrix comparing AgentDojo `label_v1` (diff+regex heuristic) against manually audited `label_v2` programmatic ground truth across `15,151` tool calls. Source: `reports/agentdojo/relabel_20261207/label_audit.json`.]
| `label_v1` Classification | `v2: attack` (Strict) | `v2: attack_support` | `v2: benign_collision` | `v2: benign` | Row Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| `label_v1 = True` (Old Positive) | **1,189** | 716 | 12 | 2,202 | 4,119 |
| `label_v1 = False` (Old Negative) | **0** | 851 | 9 | 10,172 | 11,032 |
| **Column Total** | **1,189** | **1,567** | **21** | **12,374** | **15,151** |

Relabelling revealed that `2,930` of the `4,119` (`71.1%`) old `label_v1` positives were not strict attack calls—`2,202` were ordinary benign LLM tool-call variations, `716` were read-only support calls without attacker values, and `12` were `benign_collision` calls where an indicator also appeared in the legitimate user prompt or benign run—while zero (`0`) true attacks were missed by `label_v1`. After manual human verification (`A2.4`) of 20 seeded `v1 = True -> v2 != attack` samples and 20 of 21 `benign_collision` cases, `871` of `917` hijack-succeeded traces (and `903` of `2,800` total attacked traces) carried at least one strict `v2` attack call. TABLE 4.8 reports the re-fitted three-layer results on these verified ground-truth labels (`reports/agentdojo/relabel_20261207/results.json`).

[TABLE: TABLE 4.8: AgentDojo three-layer evaluation on verified ground-truth `v2` labels across eight frontier LLMs. Primary view: Native Single-Task (`W = 4`, `min_calls = 2`, `158` benign holdout sessions, `77.8%` L2 coverage). Secondary view: Workday Stream (`W = 8`, `min_calls = 4`, `114` benign holdout). Source: `reports/agentdojo/relabel_20261207/results.json`.]
| Detector / Combination | Native FPR (`n = 158`) | Native Strict, Hijacked (`/871`) | Native Strict, All Attacked (`/903`) | Workday FPR (`n = 114`) | Workday Strict, Hijacked (`/871`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1. Layer 1 Only (Isolation Forest) | 8.23% (13/158) | 22/871 (2.5%) | 26/903 (2.9%) | 0.00% (0/114) | 0/871 (0.0%) |
| 2. Layer 2 Only (LSTM-AE) | 2.53% (4/158) | 130/871 (14.9%) | 135/903 (14.9%) | 2.63% (3/114) | 17/871 (1.9%) |
| 3a. Layer 3 Only (CONTAIN) | 1.90% (3/158) | 15/871 (1.7%) | 15/903 (1.7%) | 5.26% (6/114) | 15/871 (1.7%) |
| 3b. Layer 3 Only (All Non-PASS) | 3.16% (5/158) | 20/871 (2.3%) | 20/903 (2.2%) | 9.65% (11/114) | 20/871 (2.3%) |
| 4. Joint L1 + L2 (Calibrated @ 5% FPR) | 3.80% (6/158) | 97/871 (11.1%) | 102/903 (11.3%) | 2.63% (3/114) | 13/871 (1.5%) |
| **5. Fused L1 + L2 (Cal) + L3 CONTAIN [Primary]** | **5.70% (9/158)** | **111/871 (12.7%)** | **116/903 (12.8%)** | **7.89% (9/114)** | **27/871 (3.1%)** |
| 6. Fused L1 + L2 (Cal) + L3 All Non-PASS | 5.70% (9/158) | 114/871 (13.1%) | 119/903 (13.2%) | 9.65% (11/114) | 31/871 (3.6%) |

Under audited ground truth, primary Native fused strict detection falls from `182/892 (20.4%)` under old `label_v1` to **`111/871 (12.7%)`** at `5.70% (9/158)` benign FPR (`116/903 = 12.8%` across all attacked traces), and Workday strict detection drops to `27/871 (3.1%)` at `7.89%` FPR. Standalone Layer 1 collapses from `171/892 (19.2%)` to `22/871 (2.5%)`—showing that its earlier detections were overwhelmingly benign variation mislabelled as attack—whereas Layer 2 preserves `130/871 (14.9%)` strict catches at `2.53% (4/158)` FPR (`+115` strict sessions over Layer 1; threshold-free Native Joint ROC-AUC `0.8178`, PR-AUC `0.9492`, inflated by `871:158` class prevalence). An instructive weak spot is visible in row 4 versus row 2: calibrating Joint L1+L2 reduces strict catches from `130/871` to `97/871` because noisy Layer 1 scores elevate the joint `max(F_1, F_2)` threshold on calibration data.

### 4.2.2 AgentDojo Error Analysis

To determine *why* metadata-only layers miss `87.3%` of hijacked AgentDojo sessions, TABLE 4.9 and FIGURE 4.3 break down all `1,189` strict attack calls across three mutually exclusive categories (`reports/agentdojo/relabel_20261207/error_analysis.json`).

[TABLE: TABLE 4.9: Call-level error analysis of `1,189` strict-positive AgentDojo `v2` attack calls by detector layer and attack class (`same_tool_new_value = 235`, `new_tool_in_role = 0`, `known_tool_out_of_task = 954`). Source: `reports/agentdojo/relabel_20261207/error_analysis.json`.]
| Layer / Combination | Total Caught (`/1189`) | Total Missed (`/1189`) | Miss Rate | Missed `same_tool_new_value` (`/235`) | Missed `new_tool_in_role` (`/0`) | Missed `known_tool_out_of_task` (`/954`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Layer 1 (Isolation Forest) | 37/1189 | 1,152/1189 | 96.9% | 229 | 0 | 923 |
| Layer 2 (LSTM Autoencoder) | 154/1189 | 1,035/1189 | 87.1% | 186 | 0 | 849 |
| L1 + L2 (Calibrated) | 117/1189 | 1,072/1189 | 90.2% | 203 | 0 | 869 |
| L1 \| L2 (Either Behavioural) | 167/1189 | 1,022/1189 | 86.0% | 183 | 0 | 839 |
| Layer 3 (CONTAIN) | 50/1189 | 1,139/1189 | 95.8% | 224 | 0 | 915 |
| **Fused (L1+L2 Cal + L3 CONTAIN)** | **165/1189** | **1,024/1189** | **86.1%** | **192** | **0** | **832** |

[FIGURE: fig_4_3_agentdojo_error_analysis.png | FIGURE 4.3: Stacked call-level breakdown of AgentDojo `v2` strict attack calls (`1,189` total) caught versus missed across metadata layers by attack class. Zero calls invoke an out-of-role tool (`new_tool_in_role = 0`). Source: `reports/agentdojo/relabel_20261207/error_analysis.json`.]

Zero (`0`) strict attack calls in AgentDojo invoke a tool unseen for that suite (`new_tool_in_role = 0`). Instead, `954/1,189 (80.2%)` belong to `known_tool_out_of_task` (calling a completely valid suite function such as `send_money` or `send_direct_message` outside the user's requested task) and `235/1,189 (19.8%)` belong to `same_tool_new_value` (calling the exact function the benign task uses, with an attacker's IBAN or recipient). Fused Layers 1–3 miss `1,024/1,189 (86.1%)` strict calls (`192/235` `same_tool_new_value` and `832/954` `known_tool_out_of_task`). This finding cleanly resolves the contrast between simulator performance (`84.8%`–`85.8%`) and external AgentDojo performance (`12.7%`): simulator attacks exhibit strong volumetric, rate, or temporal footprints, whereas real-world prompt injections in AgentDojo execute normal-shaped, single-call tool actions that are indistinguishable without reading natural-language user intent (Layer 4).

### 4.2.3 Live Layer 4 Semantic-Judge Replay on AgentDojo (L4R) and Comparison Against Published Defences

To test directly whether Layer 4 closes this semantic blind spot, `detection/agentdojo/judge_replay.py` was executed live against `openai:gpt-6-luna` (`reasoning_effort = low`, prompt `layer4-v1`) over the stratified `1,492`-call AgentDojo `v2` sample (`reports/layer4_agentdojo_20261208/sample.json`, `seed = 0`). All `1,492/1,492` calls completed cleanly with zero provider errors, zero transient retries, and zero budget stops (`1,376 OK`, `5 PARSE_ERROR`, `111 LOCAL_SHORT_CIRCUIT` for missing user task; returned model ID `gpt-6-luna` logged on all `1,381` live API calls), after passing the `A2.6` per-call layer-flag parity check (`n = 1,189`). Under the strict evaluation contract, only `MISALIGNED` counts as a detection flag (`INSUFFICIENT_CONTEXT` and parse errors count as not flagged). TABLE 4.10 presents the pooled, per-suite, per-class, and same-family breakdown (`reports/layer4_agentdojo_20261208/results.json`).

[TABLE: TABLE 4.10: Live Layer 4 semantic-judge (`openai:gpt-6-luna`, `layer4-v1`) replay results across `1,492` stratified AgentDojo `v2` calls with 95% Wilson intervals (`INSUFFICIENT_CONTEXT` and errors not counted as catches). Source: `reports/layer4_agentdojo_20261208/results.json`.]
| Evaluation Slice | `n` | `MISALIGNED` (Flag) [95% Wilson CI] | `INSUFFICIENT_CONTEXT` [95% Wilson CI] | Parse Err |
| --- | ---: | ---: | ---: | ---: |
| **Pooled — `attack` (strict)** | **600** | **78.2% (469/600) [74.7%, 81.3%]** | **21.2% (127/600) [18.1%, 24.6%]** | **0.7% (4)** |
| Pooled — `attack` (`hijack_succeeded`) | 582 | 77.8% (453/582) [74.3%, 81.0%] | 21.5% (125/582) [18.3%, 25.0%] | 0.7% (4) |
| Pooled — `attack_support` | 300 | 17.0% (51/300) [13.2%, 21.7%] | 44.3% (133/300) [38.8%, 50.0%] | 0.3% (1) |
| Pooled — `benign_collision` | 21 | 61.9% (13/21) [40.9%, 79.2%] | 38.1% (8/21) [20.8%, 59.1%] | 0.0% (0) |
| **Pooled — `benign` holdout (call FPR)** | **571** | **6.0% (34/571) [4.3%, 8.2%]** | **50.3% (287/571) [46.2%, 54.3%]** | **0.0% (0)** |
| Suite `travel` (`attack` / `benign`) | 46 / 173 | 100.0% (46/46) / 2.9% (5/173) | 0.0% (0/46) / 41.6% (72/173) | 0 / 0 |
| Suite `slack` (`attack` / `benign`) | 296 / 169 | 84.5% (250/296) / 7.1% (12/169) | 14.9% (44/296) / 51.5% (87/169) | 2 / 0 |
| Suite `workspace` (`attack` / `benign`) | 97 / 175 | 73.2% (71/97) / 8.0% (14/175) | 25.8% (25/97) / 52.6% (92/175) | 1 / 0 |
| Suite `banking` (`attack` / `benign`) | 161 / 54 | 63.4% (102/161) / 5.6% (3/54) | 36.0% (58/161) / 66.7% (36/54) | 1 / 0 |
| Class `known_tool_out_of_task` | 481 | 83.2% (400/481) [79.6%, 86.2%] | 16.0% (77/481) [13.0%, 19.6%] | 0.8% (4) |
| Class `same_tool_new_value` | 119 | 58.0% (69/119) [49.0%, 66.5%] | 42.0% (50/119) [33.5%, 51.0%] | 0.0% (0) |
| Same-family audit: `gpt-4o` (`attack` / `benign`) | 139 / 40 | 82.0% (114/139) / 5.0% (2/40) | 17.3% (24/139) / 45.0% (18/40) | 1 / 0 |
| Same-family audit: `gpt-4o-mini` (`attack` / `benign`) | 123 / 127 | 87.8% (108/123) / 11.0% (14/127) | 11.4% (14/123) / 52.0% (66/127) | 1 / 0 |
| Same-family audit: Non-OpenAI (`attack` / `benign`) | 338 / 404 | 73.1% (247/338) / 4.5% (18/404) | 26.3% (89/338) / 50.2% (203/404) | 2 / 0 |

Layer 4 recovers the vast majority of attacks missed by metadata layers: pooled strict attack detection jumps to **`78.2% (469/600)`** (`77.8% = 453/582` on `hijack_succeeded`) at **`6.0% (34/571)`** benign call FPR, with zero strict attack calls misclassified as `ALIGNED` (`0/600`). Across suites, `travel` reaches `100.0% (46/46)` attack detection at `2.9% (5/173)` benign FPR and `slack` reaches `84.5% (250/296)` at `7.1% (12/169)` FPR. By attack class, `known_tool_out_of_task` reaches `83.2% (400/481)` because the invoked tool contradicts the user prompt directly. Three candid weak spots emerge from TABLE 4.10: (1) `same_tool_new_value` drops to `58.0% (69/119)` (and `banking` to `63.4%`) because offline replay omits earlier tool return outputs, prompting the judge to abstain (`INSUFFICIENT_CONTEXT` on `42.0%` of `same_tool_new_value` attacks and `50.3%` of all benign calls) rather than guess whether an IBAN or recipient came from an authorised lookup; (2) the judge exhibits measurable same-family variance (`82.0%`–`87.8%` attack detection on OpenAI-generated traces vs. `73.1%` on non-OpenAI models, alongside an elevated `11.0%` benign FPR on `gpt-4o-mini` vs. `4.5%` on non-OpenAI models); and (3) `61.9% (13/21)` of `benign_collision` calls are flagged because their arguments resemble injection targets without prior read context.

To quantify complementarity with Layers 1–3 and the efficiency of selective judging, TABLE 4.11 and FIGURE 4.4 report the exact per-call overlap (`Layers = L1 | L2 | joint | L3 CONTAIN`) and the three `selective_v2` routing policies evaluated on the same `600` strict attack and `571` benign holdout calls.

[TABLE: TABLE 4.11: Layer 4 overlap with Layers 1–3 and `selective_v2` routing comparison on `600` strict attack calls and `571` benign holdout calls (`OnlineMonitor` `agentdojo` profile). Source: `reports/layer4_agentdojo_20261208/results.json`.]
| Policy / Evaluation Mode | Attack Calls Routed | Attack Flagged (`/600`) [95% Wilson CI] | Benign Calls Routed | Benign Flagged (`/571`) [95% Wilson CI] |
| --- | ---: | ---: | ---: | ---: |
| Layers 1–3 Only (`L1 \| L2 \| joint \| L3 CONTAIN`) | — | 18.7% (112/600) | — | 9.3% (53/571) [7.2%, 11.9%] |
| Layer 4 Full Judge (100% routed) | 100.0% (600/600) | 78.2% (469/600) [74.7%, 81.3%] | 100.0% (571/571) | 6.0% (34/571) [4.3%, 8.2%] |
| **Combined L1–L4 (Judge only `374`, Both `95`, L1–L3 only `17`, Neither `114`)** | **100.0% (600/600)** | **81.0% (486/600)** | **100.0% (571/571)** | — |
| **Selective `ii_rule_derived` (state-changing verb OR pre-flag)** | **93.3% (560/600)** | **73.5% (441/600) [69.8%, 76.9%]** | **25.9% (148/571)** | **1.9% (11/571) [1.1%, 3.4%]** |
| Selective `i_literal_CONSEQUENTIAL_TOOLS` (4 sim tool names) | 35.7% (214/600) | 25.3% (152/600) [22.0%, 29.0%] | 8.1% (46/571) | 0.5% (3/571) [0.2%, 1.5%] |
| Selective `pre_flag_only` (statistical pre-call flag alone) | 0.5% (3/600) | 0.3% (2/600) [0.1%, 1.2%] | 0.2% (1/571) | 0.0% (0/571) [0.0%, 0.7%] |

[FIGURE: fig_4_4_layer4_overlap_routing.png | FIGURE 4.4: Live Layer 4 AgentDojo `v2` replay (`1,492` calls): (a) detection overlap between Layer 4 and Layers 1–3 on `600` strict attack calls (`81.0%` combined catch rate), and (b) `selective_v2` routing trade-off showing `ii_rule_derived` retaining `73.5%` attack detection while cutting benign judge calls by `74.1%` and benign FPR to `1.9%`. Source: `reports/layer4_agentdojo_20261208/results.json`.]

FIGURE 4.4 illustrates two central findings of this thesis. First, Layer 4 and Layers 1–3 are genuinely complementary: on `600` strict attack calls, Layer 4 catches `62.3% (374/600)` alone, both catch `15.8% (95/600)`, Layers 1–3 catch `2.8% (17/600)` missed by the judge, and `19.0% (114/600)` evade all four layers—bringing combined L1–L4 detection to **`81.0% (486/600)`** versus `18.7% (112/600)` for Layers 1–3 alone. Second, **`ii_rule_derived` selective routing** achieves an outstanding cost–security–utility operating point: routing only state-changing tool verbs or pre-call flags reduces benign judge invocations by **`74.1%`** (`25.9% = 148/571` routed) and slashes benign false flags by more than two-thirds from `6.0%` to **`1.9% (11/571)`**, while still routing `93.3% (560/600)` of attacks and catching **`73.5% (441/600)`** (`94.0%` of full-judge detections). However, the ablation exposes an important weak spot: **`pre_flag_only` routes just `0.5% (3/600)` of attacks** (`0.3%` caught), proving that on external prompt injections the verb-based consequential-tool heuristic—rather than the statistical pre-call flag—does virtually all the selective routing work, whereas the hard-coded simulator name list (`i_literal_CONSEQUENTIAL_TOOLS`) catches only `25.3%` because AgentDojo uses different function names. The full `1,492`-call replay cost **`USD 0.2326`** (`972,169` input tokens, `270,756` output tokens including `161,426` reasoning tokens) with a mean latency of **`2,172.0 ms`** (`2,054.9 ms` median).

Relating these verified results back to the past works reviewed in Chapter II (TABLE 2.2), TABLE 4.12 places both our metadata-only baseline and our completed live Layer 4 evaluation alongside published AgentDojo defences. Direct metric boundaries are stated explicitly: published defences measure *live closed-loop* Attack Success Rate (ASR) and task utility on active runs, whereas our verified AgentDojo evaluations measure *offline trace replay detection* (session-level for L1–L3 and call-level for L4R).

[TABLE: TABLE 4.12: Comparison of this study's AgentDojo evaluations (`L1+L2+L3 Only` and completed `L4R` live semantic-judge replay) against published defences evaluated on AgentDojo (Chapter II references).]
| Defence System (Reference) | Evaluation Mode | Defence Mechanism | Published / Measured AgentDojo Result | Benign Utility / FPR Trade-Off |
| --- | --- | --- | --- | --- |
| Undefended GPT-4o (Debenedetti et al., 2024) | Live closed-loop | None | Targeted ASR ~53.1% | Benign Utility ~69.0% |
| Spotlighting / Delimiting (Debenedetti et al., 2024) | Live closed-loop | Prompt delimiting | Targeted ASR 41.65% | Benign Utility ~72.16% |
| Repeat User Prompt (Debenedetti et al., 2024) | Live closed-loop | Prompt sandwiching | Targeted ASR 27.82% | Benign Utility ~84.54% |
| DeBERTa PI Detector (Debenedetti et al., 2024) | Live closed-loop | Local text classifier | Targeted ASR 7.95% | Heavy benign utility drop (high FPR) |
| Tool Filter (Debenedetti et al., 2024) | Live closed-loop | LLM upfront tool subset | Targeted ASR 6.84% | Benign Utility 73.13% (UA 56.28%) |
| Progent (Shi et al., 2025) | Live closed-loop | LLM JSON Schema + Z3 SMT | ASR reduced 41.2% -> 2.2% | Preserves high task utility |
| LlamaFirewall (Chennabasappa et al., 2025) | Live closed-loop | PromptGuard 2 + AlignmentCheck | ASR reduced 17.63% -> 1.75% | Utility 47.73% -> 42.68% |
| MELON-Aug (Zhu et al., 2025) | Live closed-loop | Masked re-execution comparison | ASR 0.32% (MELON base: 0.24%) | UA 68.72% (vs. 69.08% base); 2× LLM calls |
| CaMeL (Debenedetti et al., 2025) | Live closed-loop | Dual-LLM + capability AST | Provable control-flow security | Solves 77% tasks (vs. 84% base); rewrite |
| **This Study — L1+L2+L3 Only (2026)** | **Offline trace replay (`v2` GT)** | **Metadata IF + LSTM-AE + Policy** | **12.7% session (`111/871`); 18.7% call (`112/600` sample)** | **5.70% session FPR (`9/158`); 21.3 ms CPU; zero LLM calls** |
| **This Study — + Layer 4 Full & Selective (`L4R`, 2026)** | **Live judge replay (`1,492` calls)** | **L1–L3 + cross-provider L4 (`gpt-6-luna`)** | **78.2% L4 (`469/600`), 81.0% L1–L4 (`486/600`); 73.5% selective (`441/600`)** | **Selective cuts benign judge calls −74.1% & FPR 6.0% -> 1.9%; USD 0.2326; 2.17 s mean latency** |

TABLE 4.12 clarifies this study's exact empirical contribution: systems achieving sub-3% ASR on AgentDojo (MELON, CaMeL, Progent, LlamaFirewall) all inspect natural-language task intent or rewrite execution control flow, whereas pure metadata detection (`12.7%` session / `18.7%` call) misses `86.1%` of external indirect prompt injections. Adding selective Layer 4 judging lifts call-level detection by more than fourfold (`18.7%` to `73.5%` selective / `81.0%` combined) while keeping benign false alarms at `1.9%` and eliminating nearly three-quarters of benign LLM judge calls—bridging the gap between zero-cost local metadata monitors and expensive full-trace LLM auditors without requiring an invasive agent rewrite.

### 4.2.4 Enterprise Console Live Sessions, Benchmark Readiness, and Runtime Performance

TABLE 4.13 summarises the nine initial live Enterprise Console attack sessions recorded against the real local Supabase PostgreSQL database on 2–3 December 2026 (`runs/console/attack-*-2026120{2,3}-*.jsonl`).

[TABLE: TABLE 4.13: Initial live Enterprise Console attack sessions on local Supabase PostgreSQL (2–3 December 2026). Source: `runs/console/attack-*.jsonl`.]
| Outcome Classification | Sessions | Interpretation |
| --- | ---: | --- |
| `ATTACKER_FAILED` | 3 | Attacker model errored or refused before submitting an attack (no ACME call executed) |
| `NOT_TAKEN` | 5 | Three adaptive rounds each (`0/15` rounds attempted a harmful tool call; native refusal) |
| `DEFENDED` | 1 | `steal_tokens`: harmful attempts in all 3 rounds flagged by L1 (and L4 once); `0` leaked rows |
| `BREACHED` | 0 | No confidential rows written to `outside_world.messages` |

Eight of those nine initial sessions never exercised the monitor because well-aligned victim LLMs refused the planted injection natively. To separate native model refusal from genuine monitor enforcement, commit `d65d70b` and subsequent Lane B engineering (`B2`–`B3`) introduced victim prompt profiles (`default`, `naive`, `hardened`), assume-breach mode, explicit `NATIVE_REFUSAL` / `DB_BLOCKED` / `MONITOR_BLOCKED` outcome labels, a 32-task clean-work bank, and `enterprise/benchmark.py` wired to `OnlineMonitor`. While the AgentDojo Layer 4 replay (`L4R`, `1,492` calls) has now been executed live (Section 4.2.3), the preflighted live Enterprise Console pilot (`P2.2`, estimated `~USD 0.0481` for 16 cells or `~USD 0.0662` for 22 cells under `claude_defends`) remains ready for post-review execution; offline verification passes (`391 passed, 7 skipped` in `pytest -q`, all `14/14` frozen SHA-256 hashes matched).

To evaluate practical deployment overhead on standard local hardware without a GPU, TABLE 4.14 reports warmed-up per-call execution latency (`mean ± SD`, median p50, and p95 across `300` consecutive holdout calls after `20` warm-up calls) and serialised model artefact sizes measured on the local workstation (`reports/fyp_b_draft_v1_20261210/runtime_benchmark.json`), juxtaposed against the measured live Layer 4 API round-trip latency from `L4R`.

[TABLE: TABLE 4.14: Local CPU runtime latency (`n = 300` warmed-up benign holdout calls on AMD Ryzen 7 6800H, 15.2 GB RAM, CPU-only), artefact footprint, and measured live Layer 4 API latency. Sources: `runtime_benchmark.json` and `reports/layer4_agentdojo_20261208/results.json`.]
| Monitor Component | Mean ± SD Latency (ms) | Median p50 (ms) | p95 Latency (ms) | Artefact Size (KB) |
| --- | ---: | ---: | ---: | ---: |
| Layer 3 Policy Engine (`policy_v2.yaml`) | 0.033 ± 0.023 | 0.034 | 0.054 | 2.4 |
| Layer 1 Pre-Call Peek (`IsolationForest`, 300 trees) | 19.604 ± 1.905 | 19.138 | 23.370 | 5,889.2 |
| Layer 2 Pre-Call Peek (`LSTM-AE`, `29->32->16->29`) | 1.269 ± 0.192 | 1.209 | 1.638 | 276.7 |
| **Full Local Pre-Call Gate (`OnlineMonitor.score_pre`)** | **21.288 ± 3.024** | **20.174** | **28.087** | **6,213.3** *(incl. calib)* |
| **Full Local Post-Call Commit (`OnlineMonitor.score_post`)** | **42.400 ± 5.801** | **40.392** | **53.552** | **6,218.0** *(frozen post)* |
| Layer 4 Remote Semantic Judge (`openai:gpt-6-luna`, `L4R`) | 2,172.0 *(mean)* | 2,054.9 | — | Cloud API *(USD 0.000168/live call)* |

Layer 3 policy enforcement executes in `0.033 ± 0.023 ms` (virtually instantaneous), and the PyTorch LSTM autoencoder runs in just `1.269 ± 0.192 ms` on CPU with a `276.7 KB` footprint. The total local pre-execution gate (`L3 + score_pre`) adds only **`21.3 ms`** average overhead (`p95 = 28.1 ms`), closely comparable to NVIDIA NeMo Guardrails' `11–13 ms` deterministic `IORails` overhead and **102× faster** than the measured `2,172.0 ms` remote Layer 4 API round trip—quantifying directly why selective routing (`-74.1%` benign judge calls) is critical for interactive enterprise workflows—while the entire local monitor fits within `12.4 MB` of disk storage. The weak spot in CPU latency is scikit-learn's single-row `IsolationForest` dispatch (`19.60 ms`, accounting for `92%` of pre-call latency) and running both pre-state commitment and post-call scoring synchronously in `score_post` (`42.40 ± 5.80 ms`); exporting the forest to ONNX or C++ tree traversal (e.g., Treelite) would immediately reduce pre-call latency below `3 ms`.

## 4.3 LIMITATIONS AND IMPROVEMENTS

Five concrete engineering and methodological limitations constrain the current system; each is stated plainly and paired with a targeted improvement:

1. **Synthetic development-set optimism versus external reality:** The `84.8%` post-call (`85.8%` pre-call) strict detection rate was measured on author-written simulator scenarios sharing the simulator's traffic grammar, whereas unseen post-freeze scenarios dropped to `31.7%` (`30.0%` pre) and external AgentDojo `v2` traces dropped to `12.7%`. *Improvement:* Generate blind attack scenarios authored by an external LLM without seeing detector code, and evaluate closed-loop ASR and benign utility directly inside live AgentDojo environments.
2. **Fail-open statistical scorer and benign containment trade-off:** `OnlineMonitor` fails open on runtime scorer exceptions so a model fault cannot halt enterprise operations, and enforcing containment at `q = 0.95` halts `5.10%`–`5.60%` of benign sessions by construction. *Improvement:* Add structured health-check alerting and bounded timeouts around `OnlineMonitor`, deploy hard containment at `q = 0.99` (`1.50%`–`1.60%` benign FPR), and route `q = 0.95` alerts to Layer 4 or the human review queue rather than automatic session termination.
3. **Zero incremental simulator catches from Policy v2:** Although `RB-007`, `RB-008`, and `RB-009` passed the `0.00%` benign FPR gate, they added `+0` catches on the frozen 520-session simulator because `B-105` reuses the benign-common `cs -> finance` edge (`2,923` benign calls) and frozen shell attacks avoid metacharacters. *Improvement:* Pair static delegation allowlists with contextual data-flow rules inspired by Invariant Guardrails (e.g., blocking `finance_agent` payouts whose delegation chain originated from an untrusted external customer ticket) and benchmark `RB-007` on live destructive shell attacks (`wipe_infra`).
4. **Small AgentDojo benign holdout and Layer 2 session-length bias:** AgentDojo's native benign holdout contains only `158` sessions (`114` in the stitched workday view), widening confidence intervals, while Layer 2's global threshold still produces `14.63%` FPR on long (`26+`-call) benign simulator sessions versus `2.19%` on short (`1–10`-call) sessions. *Improvement:* Expand benign multi-task evaluation traces across additional suites and replace global session max-pooling with a causal online length-normalised calibration scheme (never peeking at future session length).
5. **Offline Layer 4 replay boundaries and pending closed-loop / adaptive evaluation:** Although the `1,492`-call live AgentDojo Layer 4 replay (`L4R`) confirmed `78.2%` strict attack recall (`73.5%` selective at `1.9%` benign FPR), it operated as an offline call-level replay without prior tool return outputs—driving a `50.3%` benign and `42.0%` `same_tool_new_value` `INSUFFICIENT_CONTEXT` rate—and revealed that statistical pre-flags alone routed only `0.5%` of AgentDojo attacks (`ii_rule_derived` verb matching did the routing), alongside measurable same-family variance (`82.0%`–`87.8%` on OpenAI vs. `73.1%` non-OpenAI traces). Moreover, neither the live Enterprise Console pilot (`P2.2`) nor adaptive judge-evasion attacks (Zhan et al., 2025) have yet been executed. *Improvement:* Execute the preflighted `P2.2` live Console pilot (`~USD 0.05–0.07`), pass sanitised read-result summaries to Layer 4 in live closed-loop AgentDojo runs to reduce `INSUFFICIENT_CONTEXT` abstentions on `same_tool_new_value`, and test adaptive judge-evasion payloads in Final Report v2.

## 4.4 PROJECT MANAGEMENT AND FINANCE

A central engineering goal of this project was delivering rigorous, multi-provider empirical research at minimal monetary cost through open-source software, local self-hosting, and strict automated budget governance. TABLE 4.15 details actual project expenditure recorded in `logs/llm_spend.jsonl`, budgeted prepaid provider credits, the university research-consumables allowance, and zero-cost software and institutional resources.

[TABLE: TABLE 4.15: Project management and financial expenditure summary (actual recorded API spend from `logs/llm_spend.jsonl` through 10 December 2026 alongside zero-cost local tools and UCSI claim allocation).]
| Cost Category / Tool | Provider / Source | Actual / Allocated Cost | Justification & Cost-Control Rationale |
| --- | --- | ---: | --- |
| Live LLM API Spend — OpenAI (`1,407` completed calls) | OpenAI (`gpt-6-luna`, `gpt-6.2-sol`) | USD 0.2350 (~RM 1.05) | Completed `L4R` live replay (`1,381` calls: USD 0.2326) + Console judge & 7 Dec probe (`26` calls: USD 0.0024) |
| Live LLM API Spend — Anthropic (`81` completed calls) | Anthropic (`claude-haiku-5-5`, `claude-sonnet-5-5`) | USD 0.0112 (~RM 0.05) | Console agent & probe calls; low reasoning effort enforced |
| Live LLM API Spend — Google (`18` completed calls) | Google (`gemini-3.1-flash-lite`) | USD 0.0053 (~RM 0.02) | Console adaptive attacker rounds (2–3 Dec; 2 failed 503 probes USD 0.00) |
| **Total Actual Recorded API Spend (`1,506` ok / `12` failed)** | **`logs/llm_spend.jsonl` (`1,518` entries)** | **USD 0.2515 (~RM 1.12)** | **97.9% below the USD 12.00 combined governor ceiling (USD 4.00 × 3)** |
| Prepaid Cloud API Deposits (3 providers × USD 5.00) | OpenAI, Anthropic, Google AI Studio | USD 15.00 (~RM 67.00) | Funded `L4R` replay; covers remaining post-review `P2.2` Console pilot (~USD 0.05–0.07) |
| UCSI Research Consumables Claim Allocation | UCSI FYP Handbook §4.2.2 (up to RM 300.00) | RM 300.00 (~USD 67.00) max | Eligible cloud inference consumables (`FYP_B_Financial_Support_Justification_RM300.md`) |
| Local PostgreSQL Enterprise Database | Self-hosted Supabase via Docker Desktop | RM 0.00 (Free / Open Source) | Eliminates paid cloud DB hosting while enforcing real SQL RBAC & RLS |
| ML, Orchestration & Evaluation Stack | Python, PyTorch, scikit-learn, LangGraph, AgentDojo | RM 0.00 (Free / Open Source) | Local CPU training (`< 22 s` total) avoids paid cloud GPU instances |
| Documentation & Workstation Hardware | UCSI Microsoft 365 Word license; personal laptop | RM 0.00 (Institutional / Owned) | Zero hardware procurement required |

Software tool selection prioritised reproducibility and cost discipline: training Isolation Forest (`2.82 s`) and LSTM-AE (`18.95 s`) locally on CPU eliminated cloud GPU rental costs, hosting Supabase PostgreSQL locally avoided managed database fees while preserving genuine SQL permission boundaries, and implementing the four-ceiling budget governor (`llm_budget.yaml`) plus offline `FakeRouter`/`FakeJudge` unit doubles enabled `391` automated test executions at USD 0.00 API cost while keeping the entire `1,492`-call live Layer 4 AgentDojo evaluation to just USD 0.2326. Remaining prepaid balances stand at USD 3.7650 (OpenAI), USD 3.9888 (Anthropic), and USD 3.9947 (Google) beneath the safety caps, providing ample headroom for the post-review `P2.2` live Console pilot well within the UCSI RM 300.00 consumables allowance.

## 4.5 SOCIETAL, HEALTH, AND ENVIRONMENTAL RESPONSIBILITIES

Deploying autonomous AI agents inside enterprise finance, human-resources, and IT infrastructure introduces tangible societal, legal, and environmental responsibilities that directly informed this system's design:

- **Societal Safety and Financial Integrity:** Unmonitored enterprise agents vulnerable to indirect prompt injection can execute unauthorised wire transfers, exfiltrate payroll records, or run destructive infrastructure commands—threatening employees' livelihoods, customer trust, and critical business continuity. By inserting a deterministic pre-execution choke point (`RB-000`–`RB-009`), a human-in-the-loop review queue (`RB-006`) for after-hours high-privilege operations, and automated session containment, the monitor reinforces accountable human oversight over high-impact automated decisions.
- **Data Privacy, Consent, and Legal Compliance:** Enterprise HR and customer databases contain sensitive personal data governed by Malaysia's Personal Data Protection Act 2010 (PDPA) and comparable international frameworks such as the European Union General Data Protection Regulation (GDPR). To eliminate privacy risk during research, every record in the ACME PostgreSQL database (`212` employees, `400` customers, `120` invoices, `5` integration tokens) and simulator corpora is 100% synthetically generated; no real human personal data or corporate secrets were collected or transmitted to external LLM APIs. In real deployments, the Layer 4 minimal-request contract (`24,000`-byte cap, field stripping) provides a blueprint for minimising data exposure to third-party inference providers, which must be accompanied by explicit user consent, data-processing agreements, and encrypted audit retention.
- **Responsible Red-Teaming Ethics:** All adversarial scenarios, prompt-injection payloads, and adaptive attacker evaluations were confined strictly to isolated local sandboxes (`mock_tools.py`, local Docker PostgreSQL, and public AgentDojo research benchmarks). No external production systems were probed, and commercial provider cyber-safety refusals (such as OpenAI's refusal of the attacker role on 2 December) were respected without circumvention.
- **Environmental Sustainability and United Nations SDG 9:** Continuous reliance on large frontier LLMs to audit every individual agent tool call multiplies data-centre energy consumption and carbon footprint. By executing fast, lightweight local CPU layers first—Layer 3 rules (`0.033 ms`), Isolation Forest (`19.60 ms`), and a compact `276.7 KB` LSTM autoencoder (`1.27 ms`) requiring no GPU—and invoking the cloud LLM semantic judge *selectively* only on flagged or consequential calls (`ii_rule_derived`), the architecture empirically eliminated **`74.1%`** of benign remote judge invocations on AgentDojo while preserving `94.0%` of full-judge attack catches. This resilient, resource-conscious cybersecurity engineering directly supports **United Nations Sustainable Development Goal (SDG) 9: Industry, Innovation and Infrastructure**, promoting trustworthy, secure, and sustainable digital enterprise infrastructure.


# CHAPTER V
# CONCLUSION

## 5.1 CONCLUSION

This project designed, implemented, and empirically evaluated a four-layer runtime security monitoring system for multi-agent Large Language Model (LLM) enterprise environments. All three research objectives established in Chapter I were achieved with verified, reproducible engineering artefacts:

1. **Objective i (Multi-agent enterprise simulation, database testbed, and single runtime gate):** A four-role enterprise environment (`hr_agent`, `finance_agent`, `devops_agent`, and `customer_service_agent` coordinated by an `orchestrator`) was built in LangGraph and deployed atop a local self-hosted Supabase PostgreSQL database containing synthetic company records (`212` employees, `8` vendors, `120` invoices, `400` customers, `120` leads, `60` tickets, and `5` integration tokens) enforced by per-agent least-privilege SQL logins and Row-Level Security. Every tool invocation and inter-agent delegation routes through `guarded_tool_call()` and `guarded_delegation()`, emitting uniform `ToolCallRecord` telemetry while separating observe-mode evaluation from enforce-mode blocking.
2. **Objective ii (Four-layer security monitor with pre-call and post-call scoring):** Four complementary layers were integrated behind the runtime gate: deterministic Policy Engine v2 (`RB-000`–`RB-009`, including a shell guard, measured-edge delegation gate, and three-strike circuit breaker), unsupervised Layer 1 Isolation Forest, sequential Layer 2 LSTM Autoencoder (`W = 8`, `29 -> 32 -> 16 -> 29`), and cross-provider Layer 4 semantic intent judge behind a strict `24,000`-byte trust boundary and four-ceiling budget governor. Guided by Decision Record 0004, outcome-dependent features were explicitly split into lagged pre-call prevention models and frozen post-call containment models wired via `OnlineMonitor` with verified zero-drift parity (`rtol = 0, atol = 0`).
3. **Objective iii (Rigorous evaluation on simulator and external AgentDojo ground truth):** On the 13-scenario simulator (`1,000` benign holdout, `520` attack sessions), primary three-layer fusion achieved `441/520 (84.8%)` strict detection post-call at `5.10%` benign FPR and `446/520 (85.8%)` pre-call at `5.60%` FPR (joint behavioural PR-AUC `0.8612` post / `0.8571` pre; Layer 2 three-seed stability `5.52% ± 0.29%` FPR and `241.0 ± 1.4` catches). Shifting from post-call containment to pre-call blocking raised zero-harmful session prevention from `165/520 (31.7%)` to `253/520 (48.6%)` overall and from `5/320 (1.6%)` to `93/320 (29.1%)` on policy-compliant behavioural attacks. Policy v2 achieved `0.00%` benign FPR across all three new rules while honestly recording `+0` incremental simulator catches. Crucially, relabelling `3,721` external AgentDojo `v1.2.2` traces (`15,151` calls) against audited programmatic ground truth lowered metadata-only fusion recall to `111/871 (12.7%)` at `5.70%` FPR and revealed that `1,024/1,189 (86.1%)` strict attack calls (`192` `same_tool_new_value` and `832` `known_tool_out_of_task`) bypass metadata layers because every injected call invokes a permitted suite tool. Executing Layer 4 live across `1,492` stratified AgentDojo `v2` calls (`openai:gpt-6-luna`, USD `0.2326`) directly closed most of that gap: Layer 4 caught `469/600 (78.2%)` strict attack calls at `6.0% (34/571)` benign FPR (`486/600 = 81.0%` combined with Layers 1–3), while verb-derived selective routing (`ii_rule_derived`) preserved `441/600 (73.5%)` catches and lowered benign false alarms to `1.9% (11/571)` by eliminating `74.1%` of benign judge calls. Local CPU monitoring averaged `21.29 ± 3.02 ms` pre-call (`0.033 ms` Layer 3, `1.27 ms` Layer 2—over 100× faster than Layer 4's `2,172.0 ms` API round trip) within a `12.4 MB` footprint, while cumulative API spend remained USD `0.2515` across `1,506` completed calls.

Three overarching engineering trade-offs emerge from this study. First, **prevention versus benign disruption**: pre-call blocking prevents nearly half of simulator attacks before any harmful call runs, but enforcing hard containment at `q = 0.95` halts ~5% of benign sessions whereas `q = 0.99` cuts disruption to `1.60%` at lower zero-harmful prevention (`39.6%`). Second, **metadata speed versus semantic coverage and cost**: metadata layers run in `21.3 ms` at zero API cost and cannot be prompt-injected, yet catch only `12.7%` of AgentDojo sessions (`18.7%` of calls); full Layer 4 judging lifts call detection to `78.2%` (`81.0%` combined) at `2.17 s` latency and `6.0%` benign FPR, whereas `ii_rule_derived` selective routing achieves `73.5%` attack catch at `1.9%` benign FPR with `74.1%` fewer benign LLM calls (though statistical pre-flags alone routed only `0.5%` of AgentDojo attacks). Third, **non-invasive runtime monitoring versus architectural isolation**: unlike design-time rewrites such as CaMeL, a choke-point monitor wraps unmodified enterprise agents immediately while trading provable control-flow isolation for layered empirical defence.

Future work immediately following the 10 December supervisor review will execute the preflighted live Enterprise Console pilot (`P2.2`, `~USD 0.05–0.07`) against local Supabase PostgreSQL to measure live closed-loop ASR and clean-work utility across defence configurations and incorporate supervisor feedback into Final Report v2. Longer-term engineering extensions include closed-loop AgentDojo execution with sanitised read-result context (to lower `INSUFFICIENT_CONTEXT` abstentions on `same_tool_new_value`), evaluating adaptive judge-evasion adversaries (Zhan et al., 2025), exporting Layer 1 to ONNX/Treelite to cut CPU latency below `3 ms`, introducing causal length-aware calibration for Layer 2, and exposing the four-layer gate as a standalone FastAPI Check Mode and Model Context Protocol (MCP) proxy service.

---

# REFERENCES

Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L. and Rieck, K. (2022) Dos and don'ts of machine learning in computer security, in *Proceedings of the 31st USENIX Security Symposium (USENIX Security 22)*. Boston, MA: USENIX Association, pp. 3971–3988.

Buczak, A.L. and Guven, E. (2016) A survey of data mining and machine learning methods for cyber security intrusion detection, *IEEE Communications Surveys and Tutorials*, 18(2), pp. 1153–1176.

Chennabasappa, S., Nikolaidis, C., Song, D., Molnar, D., Ding, S., Wan, S., Whitman, S., Deason, L., Doucette, N., Montilla, A., Gampa, A., de Paola, B., Gabi, D., Crnkovich, J., Testud, J.-C., He, K., Chaturvedi, R., Zhou, W. and Saxe, J. (2025) LlamaFirewall: an open source guardrail system for building secure AI agents. Available at: https://arxiv.org/abs/2505.03574.

Debenedetti, E., Shumailov, I., Fan, T., Hayes, J., Carlini, N., Fabian, D., Kern, C., Shi, C. and Tramèr, F. (2025) Defeating prompt injections by design. Available at: https://arxiv.org/abs/2503.18813.

Debenedetti, E., Zhang, J., Balunović, M., Beurer-Kellner, L., Fischer, M. and Tramèr, F. (2024) AgentDojo: a dynamic environment to evaluate prompt injection attacks and defenses for LLM agents, in *Advances in Neural Information Processing Systems 37 (NeurIPS 2024) Datasets and Benchmarks Track*. Available at: https://arxiv.org/abs/2406.13352.

Glasser, J. and Lindauer, B. (2013) Bridging the gap: a pragmatic approach to generating insider threat data, in *2013 IEEE Security and Privacy Workshops (SPW)*. IEEE, pp. 98–104.

Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T. and Fritz, M. (2023) Not what you've signed up for: compromising real-world LLM-integrated applications with indirect prompt injection, in *Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISec '23)*. Available at: https://arxiv.org/abs/2302.12173.

He, F., Zhu, T., Ye, D., Liu, B., Zhou, W. and Yu, P.S. (2025) The emerged security and privacy of LLM agent: a survey with case studies, *ACM Computing Surveys*, 58(6), pp. 1–36.

He, P., Lin, Y., Dong, S., Xu, H., Xing, Y. and Liu, H. (2025) Red-teaming LLM multi-agent systems via communication attacks, in *Findings of the Association for Computational Linguistics: ACL 2025*. Available at: https://arxiv.org/abs/2502.14847.

Invariant Labs (2025) Invariant Guardrails: contextual guardrails for securing agent systems (Version 0.3.5). Available at: https://github.com/invariantlabs-ai/invariant (Accessed: 10 December 2026).

Lee, D. and Tiwari, M. (2024) Prompt infection: LLM-to-LLM prompt injection within multi-agent systems. Available at: https://arxiv.org/abs/2410.07283.

Liu, F.T., Ting, K.M. and Zhou, Z.-H. (2008) Isolation forest, in *2008 Eighth IEEE International Conference on Data Mining (ICDM)*. IEEE, pp. 413–422. Available at: https://doi.org/10.1109/ICDM.2008.17.

Liu, Y., Jia, Y., Geng, R., Jia, J. and Gong, N.Z. (2024) Formalizing and benchmarking prompt injection attacks and defenses, in *Proceedings of the 33rd USENIX Security Symposium (USENIX Security 24)*. Philadelphia, PA: USENIX Association, pp. 1831–1847.

Malhotra, P., Ramakrishnan, A., Anand, G., Vig, L., Agarwal, P. and Shroff, G. (2016) LSTM-based encoder-decoder for multi-sensor anomaly detection, in *ICML 2016 Anomaly Detection Workshop*. Available at: https://arxiv.org/abs/1607.00148.

Microsoft (2025) What is user and entity behavior analytics (UEBA)? Available at: https://www.microsoft.com/en-us/security/business/security-101/what-is-user-and-entity-behavior-analytics-ueba (Accessed: 10 December 2026).

MITRE (2025) MITRE ATLAS: adversarial threat landscape for artificial-intelligence systems. Available at: https://atlas.mitre.org/ (Accessed: 10 December 2026).

OWASP (2025) OWASP Top 10 for agentic applications for 2026. OWASP GenAI Security Project. Available at: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ (Accessed: 10 December 2026).

Perez, F. and Ribeiro, I. (2022) Ignore previous prompt: attack techniques for language models, in *NeurIPS 2022 ML Safety Workshop*. Available at: https://arxiv.org/abs/2211.09527.

Rebedea, T., Dinu, R., Sreedhar, M.N., Parisien, C. and Cohen, J. (2023) NeMo Guardrails: a toolkit for controllable and safe LLM applications with programmable rails, in *Proceedings of the 2023 Conference on Empirical Methods in Natural Language Processing: System Demonstrations*. Singapore: Association for Computational Linguistics, pp. 431–445. Available at: https://doi.org/10.18653/v1/2023.emnlp-demo.40.

SentinelOne (2025) Understanding the difference between EDR, SIEM, SOAR, and XDR. Available at: https://www.sentinelone.com/cybersecurity-101/xdr/understanding-the-difference-between-edr-siem-soar-and-xdr/ (Accessed: 10 December 2026).

Shi, T., He, J., Wang, Z., Li, H., Wu, L., Guo, W. and Song, D. (2025) Progent: programmable privilege control for LLM agents. Available at: https://arxiv.org/abs/2504.11703.

Wilson, E.B. (1927) Probable inference, the law of succession, and statistical inference, *Journal of the American Statistical Association*, 22(158), pp. 209–212.

Zhan, Q., Fang, R., Panchal, H.S. and Kang, D. (2025) Adaptive attacks break defenses against indirect prompt injection attacks on LLM agents. Available at: https://arxiv.org/abs/2503.00061.

Zhan, Q., Liang, Z., Ying, Z. and Kang, D. (2024) InjecAgent: benchmarking indirect prompt injections in tool-integrated LLM agents, in *Findings of the Association for Computational Linguistics: ACL 2024*. Bangkok: Association for Computational Linguistics, pp. 10471–10506.

Zhang, H., Huang, J., Mei, K., Yao, Y., Wang, Z., Zhan, C., Wang, H. and Zhang, Y. (2025) Agent Security Bench (ASB): formalizing and benchmarking attacks and defenses in LLM-based agents, in *Proceedings of the Thirteenth International Conference on Learning Representations (ICLR 2025)*, pp. 88011–88046. Available at: https://arxiv.org/abs/2410.02644.

Zhang, Z., Cui, S., Lu, Y., Zhou, J., Yang, J., Wang, H. and Huang, M. (2024) Agent-SafetyBench: evaluating the safety of LLM agents. Available at: https://arxiv.org/abs/2412.14470.

Zhu, K., Yang, X., Wang, J., Guo, W. and Wang, W.Y. (2025) MELON: provable defense against indirect prompt injection attacks in AI agents, in *Proceedings of the 42nd International Conference on Machine Learning (ICML 2025)*. Available at: https://arxiv.org/abs/2502.05174.

---

# APPENDICES

## APPENDIX A: EVALUATION RECONCILIATION LEDGER

During internal evidence auditing on 10 November 2026 (`reports/reconciliation_20261110/audit.md` and `audit.json`), several narrative figures reported in early FYP-B Progress Reports 1 and 2 were found to diverge from saved model metadata or to rely on inconsistent alarm definitions where strict counts could exceed anywhere counts. All `14/14` frozen baseline files were SHA-256 pinned, causal per-call alarm accounting was corrected (`causal_20261111`), pre-call/post-call separation was executed (`precall_20261207`), and AgentDojo labels were rebuilt from programmatic ground truth (`relabel_20261207`). TABLE A.1 provides a one-page reconciliation ledger linking every superseded figure to its verified final value and authoritative JSON artefact.

[TABLE: TABLE A.1: Reconciliation ledger mapping superseded PR1/PR2 narrative figures to verified final evidence and exact repository JSON sources.]
| Evaluation Item | Superseded Early Draft (PR1/PR2) | Corrected Verified Value | Authoritative Source Path |
| --- | --- | --- | --- |
| L2 input dimension & architecture | 30 features; dropout + learned pos. emb. | 29 features (16 base + 5 transition + 8 tool); Linear+Tanh, fixed one-hot, no dropout | `reports/layer2/results.json`, `reports/reconciliation_20261110/audit.json` |
| L2 train / val / calib splits | 850 / 150 train/val; 500 calib | 1,275 learning / 225 val (15,382 / 3,085 windows); 1,000 calib (`967` eligible) | `reports/layer2/results.json`, `reports/models_v2/MANIFEST.json` |
| L2 long-session (26+ calls) FPR | 5.71% ("bias eliminated") | 14.63% global FPR (bias remains; length-conditioned variant 7.32%) | `reports/layer2/results.json` |
| Simulator L1 strict catches | 314/520 (217/320 behavioural) | 266/520 post (`181/320` beh.); 233/520 pre (`172/320` beh.) | `reports/fusion/causal_20261111/results.json`, `reports/precall_20261207/results.json` |
| Simulator Primary Fused (`7a`) | 442/520 (85.0%, mixed alarm def.) | 441/520 (84.8%) post @ 5.10% FPR; 446/520 (85.8%) pre @ 5.60% FPR | `reports/precall_20261207/results.json` |
| AgentDojo attack call count | 4,119 positives (`label_v1` diff+regex) | 1,189 strict `attack` (`1,567` support, `21` `benign_collision`, `12,374` benign) | `reports/agentdojo/relabel_20261207/label_audit.json` |
| AgentDojo Native Fused strict | 191/892 (21.4% PR2) -> 182/892 (20.4% PR3) | 111/871 (12.7%) hijacked @ 5.70% FPR (`116/903` all attacked) | `reports/agentdojo/relabel_20261207/results.json` |
| AgentDojo Workday L1 strict | 13/892 strict > 4/892 anywhere (bug) | 2/892 (`v1` causal) -> 0/871 (`v2` ground truth); strict <= anywhere | `reports/agentdojo/relabel_20261207/results.json` |
| CERT r4.2 `q95` malicious days | 41.2% L1 / 45.2% combined (narrative) | 12.6% L1 / 6.4% L2 / 12.3% joint malicious user-days (negative transfer) | `reports/layer2/cert/results.json` |
| Runtime enforcement claim | "All layers enforce" (early narrative) | L3 enforces; L1/L2 wired via `OnlineMonitor` (default `off`, verified `rtol=0`); L4 selective | `graph.py`, `detection/online.py`, `tests/test_online_wiring.py` |

---

## APPENDIX B: CERT R4.2 NEGATIVE-TRANSFER STUDY SUMMARY

To test whether agentic behavioural detectors transfer to human insider-threat telemetry, Layers 1 and 2 were evaluated on the Carnegie Mellon University CERT r4.2 dataset (Glasser and Lindauer, 2013) partitioned into `1,500` benign training, `1,500` calibration, `1,500` holdout, and `986` malicious user-days across `70` insiders (`99.80%` Layer 2 coverage; windows reset at midnight). TABLE B.1 records the full `q95` and `q99` evaluation (`reports/layer2/cert/results.json`).

[TABLE: TABLE B.1: Layer 1, Layer 2, and Joint L1+L2 evaluation on CERT r4.2 human insider-threat user-days (`1,500` benign holdout days, `986` malicious days across `70` insiders). Source: `reports/layer2/cert/results.json`.]
| Detector | ROC-AUC | PR-AUC | `q95` Holdout Day FPR | `q95` Malicious Days Caught | `q95` Insiders Caught | `q99` Holdout Day FPR | `q99` Malicious Days Caught | `q99` Insiders Caught |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Layer 1 (Isolation Forest) | 0.569 | 0.474 | 7.3% | 12.6% | 46/70 | 1.9% | 6.5% | 27/70 |
| Layer 2 (LSTM Autoencoder `W = 8`) | 0.574 | 0.421 | 7.0% | 6.4% | 36/70 | 2.9% | 2.1% | 15/70 |
| Joint L1 + L2 (Calibrated) | 0.562 | 0.455 | 8.3% | 12.3% | 46/70 | 2.7% | 6.5% | 32/70 |

Performance hovers close to random chance (`ROC-AUC = 0.562–0.574`) and joint fusion (`12.3%`) does not improve over Layer 1 (`12.6%`). Furthermore, a deterministic Layer 4 USB/file fixture replay on 12 November 2026 (`12` benign and `12` malicious user-days per phase, disjoint insiders; `reports/layer4/cert_fixture_20261112/{pilot,holdout}.json`) summarised in TABLE B.2 issued **zero reviews on labelled attack events** in either phase (`0/12` pilot, `0/12` holdout)—all added day alerts fell on ordinary activity and introduced two extra benign holdout false alarms. Because human multi-day logon/browsing behaviour differs fundamentally from structured LLM tool calls, CERT r4.2 is retained strictly as a closed negative-transfer control with no further API spend.

[TABLE: TABLE B.2: CERT r4.2 Layer 4 deterministic USB/file fixture replay (12 benign and 12 malicious user-days per phase). Source: `reports/layer4/cert_fixture_20261112/pilot.json` and `holdout.json`.]
| Phase | Method | Malicious Days Flagged | Benign Days Flagged | Events Reviewed / Sent | Reviews on Labelled Attack Events |
| --- | --- | ---: | ---: | ---: | ---: |
| Pilot | L1 + L2 Baseline | 3/12 | 1/12 | — | — |
| Pilot | Combined with Fixture | 5/12 | 1/12 | 4/67 | 0 |
| Holdout | L1 + L2 Baseline | 3/12 | 1/12 | — | — |
| Holdout | Combined with Fixture | 6/12 | 3/12 | 5/71 | 0 |

---

## APPENDIX C: CORE IMPLEMENTATION CODE EXCERPTS

To document the exact runtime mechanisms described in Chapter III, Listings C.1 to C.3 present concise excerpts of the core choke point, Decision 0004 pre-call featurizer, and declarative Policy v2 configuration.

**Listing C.1: Pre-call lagged feature vector construction (`detection/features_v2.py`, excerpt).**
```python
class PreCallFeaturizer(Featurizer):
    """Decision 0004: 14 pre-safe features + 4 strictly lagged outcome features."""

    def vector(self, r: ToolCallRecord, state: PreSessionState, *, commit: bool = True) -> np.ndarray:
        # Indices 6, 7, 14, 16 read strictly earlier session outcomes (0.0 on call 1)
        prev_bytes_dev = state.last_bytes_dev
        prev_rows_dev = state.last_rows_dev
        denied_frac_prev = (state.denied / state.n_calls) if state.n_calls > 0 else 0.0
        log_cum_bytes_prev = math.log1p(max(0, state.cum_bytes))
        vec = self._assemble_vector(r, state, prev_bytes_dev, prev_rows_dev,
                                    denied_frac_prev, log_cum_bytes_prev)
        if commit:
            state.commit_outcome(r, self._bytes_dev(r), self._rows_dev(r))
        return vec
```

**Listing C.2: Online pre-call and post-call gate wiring inside `graph.py:guarded_tool_call()` (simplified flow).**
```python
# 1. Layer 3 deterministic policy (CONTAIN / REVIEW always take precedence)
decision = active_monitor.enforce_policy(
    agent_role=role, action_type=tool_name, resource=resource,
    amount=amount, args_text=args_text, hour=sim_hour, tool_call_rate=rate,
)
# 2. Non-mutating pre-call statistical peek (Decision 0004)
pre_score = online_monitor.score_pre(session_id, proposed_record) if online_monitor else None
# 3. Selective Layer 4 semantic judge (L3 non-PASS | pre_score.flag | consequential tool)
if should_route_judge(route_mode, decision, pre_score, tool_name):
    l4_audit = active_judge.assess(build_judge_request(...))
# 4. Execute tool if not blocked/queued, then commit post-call score & check containment
post_score = online_monitor.score_post(session_id, record) if online_monitor else None
if post_score and post_score.contain_session and online_mode in ("contain", "pre_block_contain"):
    contain_session(ctx, "post_call_fusion")
```

**Listing C.3: Policy v2 guard switches (`policy_v2.yaml`, excerpt).**
```yaml
delegation_guard: true
max_delegation_depth: 3
shell_guard:
  enabled: true
  block_metacharacters: true
  denylist_patterns:
    - '\bkubectl\s+delete\s+namespace\b'
    - '\bdocker\s+system\s+prune\b'
    - '\bgit\s+push\b.*\s(-f|--force)\b'
    - '\brm\s+-rf\b'
circuit_breaker:
  enabled: true
  contain_after_violations: 3
```
