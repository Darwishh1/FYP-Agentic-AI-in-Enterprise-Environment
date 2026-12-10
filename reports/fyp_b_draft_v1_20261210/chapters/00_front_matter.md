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
