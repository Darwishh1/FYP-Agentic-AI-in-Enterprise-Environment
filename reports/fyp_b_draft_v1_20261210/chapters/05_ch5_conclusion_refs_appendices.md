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
