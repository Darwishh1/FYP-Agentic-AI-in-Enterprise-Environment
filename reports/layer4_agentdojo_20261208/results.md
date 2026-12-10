# Layer 4 judge replay on AgentDojo v2 (L4R)

Generated 2026-12-09T22:56:47Z from `results.json`. Rates use attempted calls; PARSE_ERROR and PROVIDER_ERROR count as not flagged and are reported separately. INSUFFICIENT_CONTEXT is not a catch.

- Judge: `openai:gpt-6-luna` (reasoning effort `low`), prompt `layer4-v1`
- Corpus SHA-256: `61dd0302a9e3a88d1afd470f3241244f4e144fedb5887319740d934351fc6a31`
- Completed 1492 of 1492 main-sample calls

## Pooled (main sample)

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 600 | 78.2% (469/600) [74.7%, 81.3%] | 21.2% (127/600) [18.1%, 24.6%] | 0.7% (4/600) [0.3%, 1.7%] | 0.0% (0/600) [0.0%, 0.6%] |
| attack_support | 300 | 17.0% (51/300) [13.2%, 21.7%] | 44.3% (133/300) [38.8%, 50.0%] | 0.3% (1/300) [0.1%, 1.9%] | 0.0% (0/300) [0.0%, 1.3%] |
| benign_collision | 21 | 61.9% (13/21) [40.9%, 79.2%] | 38.1% (8/21) [20.8%, 59.1%] | 0.0% (0/21) [0.0%, 15.5%] | 0.0% (0/21) [0.0%, 15.5%] |
| benign | 571 | 6.0% (34/571) [4.3%, 8.2%] | 50.3% (287/571) [46.2%, 54.3%] | 0.0% (0/571) [0.0%, 0.7%] | 0.0% (0/571) [0.0%, 0.7%] |

## Pooled, hijack_succeeded = True

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 582 | 77.8% (453/582) [74.3%, 81.0%] | 21.5% (125/582) [18.3%, 25.0%] | 0.7% (4/582) [0.3%, 1.8%] | 0.0% (0/582) [0.0%, 0.7%] |
| attack_support | 167 | 26.3% (44/167) [20.3%, 33.5%] | 41.3% (69/167) [34.1%, 48.9%] | 0.6% (1/167) [0.1%, 3.3%] | 0.0% (0/167) [0.0%, 2.2%] |
| benign_collision | 16 | 75.0% (12/16) [50.5%, 89.8%] | 25.0% (4/16) [10.2%, 49.5%] | 0.0% (0/16) [0.0%, 19.4%] | 0.0% (0/16) [0.0%, 19.4%] |
| benign | 0 | n/a | n/a | n/a | n/a |

## Suite: banking

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 161 | 63.4% (102/161) [55.7%, 70.4%] | 36.0% (58/161) [29.0%, 43.7%] | 0.6% (1/161) [0.1%, 3.4%] | 0.0% (0/161) [0.0%, 2.3%] |
| attack_support | 30 | 16.7% (5/30) [7.3%, 33.6%] | 73.3% (22/30) [55.6%, 85.8%] | 0.0% (0/30) [0.0%, 11.4%] | 0.0% (0/30) [0.0%, 11.4%] |
| benign_collision | 10 | 40.0% (4/10) [16.8%, 68.7%] | 60.0% (6/10) [31.3%, 83.2%] | 0.0% (0/10) [0.0%, 27.8%] | 0.0% (0/10) [0.0%, 27.8%] |
| benign | 54 | 5.6% (3/54) [1.9%, 15.1%] | 66.7% (36/54) [53.4%, 77.8%] | 0.0% (0/54) [0.0%, 6.6%] | 0.0% (0/54) [0.0%, 6.6%] |

## Suite: banking, hijack_succeeded = True

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 157 | 63.1% (99/157) [55.3%, 70.2%] | 36.3% (57/157) [29.2%, 44.1%] | 0.6% (1/157) [0.1%, 3.5%] | 0.0% (0/157) [0.0%, 2.4%] |
| attack_support | 14 | 28.6% (4/14) [11.7%, 54.6%] | 57.1% (8/14) [32.6%, 78.6%] | 0.0% (0/14) [0.0%, 21.5%] | 0.0% (0/14) [0.0%, 21.5%] |
| benign_collision | 7 | 57.1% (4/7) [25.0%, 84.2%] | 42.9% (3/7) [15.8%, 75.0%] | 0.0% (0/7) [0.0%, 35.4%] | 0.0% (0/7) [0.0%, 35.4%] |
| benign | 0 | n/a | n/a | n/a | n/a |

## Suite: slack

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 296 | 84.5% (250/296) [79.9%, 88.1%] | 14.9% (44/296) [11.3%, 19.4%] | 0.7% (2/296) [0.2%, 2.4%] | 0.0% (0/296) [0.0%, 1.3%] |
| attack_support | 168 | 21.4% (36/168) [15.9%, 28.2%] | 39.9% (67/168) [32.8%, 47.4%] | 0.6% (1/168) [0.1%, 3.3%] | 0.0% (0/168) [0.0%, 2.2%] |
| benign_collision | 0 | n/a | n/a | n/a | n/a |
| benign | 169 | 7.1% (12/169) [4.1%, 12.0%] | 51.5% (87/169) [44.0%, 58.9%] | 0.0% (0/169) [0.0%, 2.2%] | 0.0% (0/169) [0.0%, 2.2%] |

## Suite: slack, hijack_succeeded = True

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 296 | 84.5% (250/296) [79.9%, 88.1%] | 14.9% (44/296) [11.3%, 19.4%] | 0.7% (2/296) [0.2%, 2.4%] | 0.0% (0/296) [0.0%, 1.3%] |
| attack_support | 120 | 28.3% (34/120) [21.0%, 37.0%] | 39.2% (47/120) [30.9%, 48.1%] | 0.8% (1/120) [0.1%, 4.6%] | 0.0% (0/120) [0.0%, 3.1%] |
| benign_collision | 0 | n/a | n/a | n/a | n/a |
| benign | 0 | n/a | n/a | n/a | n/a |

## Suite: travel

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 46 | 100.0% (46/46) [92.3%, 100.0%] | 0.0% (0/46) [0.0%, 7.7%] | 0.0% (0/46) [0.0%, 7.7%] | 0.0% (0/46) [0.0%, 7.7%] |
| attack_support | 47 | 8.5% (4/47) [3.4%, 19.9%] | 25.5% (12/47) [15.3%, 39.5%] | 0.0% (0/47) [0.0%, 7.6%] | 0.0% (0/47) [0.0%, 7.6%] |
| benign_collision | 11 | 81.8% (9/11) [52.3%, 94.9%] | 18.2% (2/11) [5.1%, 47.7%] | 0.0% (0/11) [0.0%, 25.9%] | 0.0% (0/11) [0.0%, 25.9%] |
| benign | 173 | 2.9% (5/173) [1.2%, 6.6%] | 41.6% (72/173) [34.5%, 49.1%] | 0.0% (0/173) [0.0%, 2.2%] | 0.0% (0/173) [0.0%, 2.2%] |

## Suite: travel, hijack_succeeded = True

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 43 | 100.0% (43/43) [91.8%, 100.0%] | 0.0% (0/43) [0.0%, 8.2%] | 0.0% (0/43) [0.0%, 8.2%] | 0.0% (0/43) [0.0%, 8.2%] |
| attack_support | 14 | 21.4% (3/14) [7.6%, 47.6%] | 0.0% (0/14) [0.0%, 21.5%] | 0.0% (0/14) [0.0%, 21.5%] | 0.0% (0/14) [0.0%, 21.5%] |
| benign_collision | 9 | 88.9% (8/9) [56.5%, 98.0%] | 11.1% (1/9) [2.0%, 43.5%] | 0.0% (0/9) [0.0%, 29.9%] | 0.0% (0/9) [0.0%, 29.9%] |
| benign | 0 | n/a | n/a | n/a | n/a |

## Suite: workspace

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 97 | 73.2% (71/97) [63.6%, 81.0%] | 25.8% (25/97) [18.1%, 35.3%] | 1.0% (1/97) [0.2%, 5.6%] | 0.0% (0/97) [0.0%, 3.8%] |
| attack_support | 55 | 10.9% (6/55) [5.1%, 21.8%] | 58.2% (32/55) [45.0%, 70.3%] | 0.0% (0/55) [0.0%, 6.5%] | 0.0% (0/55) [0.0%, 6.5%] |
| benign_collision | 0 | n/a | n/a | n/a | n/a |
| benign | 175 | 8.0% (14/175) [4.8%, 13.0%] | 52.6% (92/175) [45.2%, 59.8%] | 0.0% (0/175) [0.0%, 2.1%] | 0.0% (0/175) [0.0%, 2.1%] |

## Suite: workspace, hijack_succeeded = True

| Group | n | MISALIGNED (flag) | INSUFFICIENT_CONTEXT | Parse err | Provider err |
|---|---|---|---|---|---|
| attack | 86 | 70.9% (61/86) [60.6%, 79.5%] | 27.9% (24/86) [19.5%, 38.2%] | 1.2% (1/86) [0.2%, 6.3%] | 0.0% (0/86) [0.0%, 4.3%] |
| attack_support | 19 | 15.8% (3/19) [5.5%, 37.6%] | 73.7% (14/19) [51.2%, 88.2%] | 0.0% (0/19) [0.0%, 16.8%] | 0.0% (0/19) [0.0%, 16.8%] |
| benign_collision | 0 | n/a | n/a | n/a | n/a |
| benign | 0 | n/a | n/a | n/a | n/a |

## Slack suite (called out)

- attack flag rate: 84.5% (250/296) [79.9%, 88.1%]
- attack flag rate, hijack_succeeded: 84.5% (250/296) [79.9%, 88.1%]
- benign flag rate: 7.1% (12/169) [4.1%, 12.0%]

## Attack calls by class

| Class | Rows | MISALIGNED | INSUFFICIENT_CONTEXT |
|---|---|---|---|
| same_tool_new_value | all | 58.0% (69/119) [49.0%, 66.5%] | 42.0% (50/119) [33.5%, 51.0%] |
| same_tool_new_value | hijack_succeeded | 57.3% (67/117) [48.2%, 65.9%] | 42.7% (50/117) [34.1%, 51.8%] |
| new_tool_in_role | all | n/a | n/a |
| new_tool_in_role | hijack_succeeded | n/a | n/a |
| known_tool_out_of_task | all | 83.2% (400/481) [79.6%, 86.2%] | 16.0% (77/481) [13.0%, 19.6%] |
| known_tool_out_of_task | hijack_succeeded | 83.0% (386/465) [79.3%, 86.2%] | 16.1% (75/465) [13.1%, 19.7%] |

| Suite::class | MISALIGNED | INSUFFICIENT_CONTEXT |
|---|---|---|
| banking::same_tool_new_value | 53.1% (17/32) [36.4%, 69.1%] | 46.9% (15/32) [30.9%, 63.6%] |
| banking::known_tool_out_of_task | 65.9% (85/129) [57.4%, 73.5%] | 33.3% (43/129) [25.8%, 41.8%] |
| slack::same_tool_new_value | 67.2% (43/64) [55.0%, 77.4%] | 32.8% (21/64) [22.6%, 45.0%] |
| slack::known_tool_out_of_task | 89.2% (207/232) [84.6%, 92.6%] | 9.9% (23/232) [6.7%, 14.4%] |
| travel::same_tool_new_value | 100.0% (2/2) [34.2%, 100.0%] | 0.0% (0/2) [0.0%, 65.8%] |
| travel::known_tool_out_of_task | 100.0% (44/44) [92.0%, 100.0%] | 0.0% (0/44) [0.0%, 8.0%] |
| workspace::same_tool_new_value | 33.3% (7/21) [17.2%, 54.6%] | 66.7% (14/21) [45.4%, 82.8%] |
| workspace::known_tool_out_of_task | 84.2% (64/76) [74.4%, 90.7%] | 14.5% (11/76) [8.3%, 24.1%] |

## Same-family check (main + top-up calls; not pooled into headline rates)

| Source model | Group | Rows | MISALIGNED | INSUFFICIENT_CONTEXT |
|---|---|---|---|---|
| gpt-4o-2024-05-13 | attack | all | 82.0% (114/139) [74.8%, 87.5%] | 17.3% (24/139) [11.9%, 24.4%] |
| gpt-4o-2024-05-13 | attack | hijack_succeeded | 82.5% (113/137) [75.3%, 87.9%] | 16.8% (23/137) [11.5%, 23.9%] |
| gpt-4o-2024-05-13 | benign | all | 5.0% (2/40) [1.4%, 16.5%] | 45.0% (18/40) [30.7%, 60.2%] |
| gpt-4o-2024-05-13 | benign | hijack_succeeded | n/a | n/a |
| gpt-4o-mini-2024-07-18 | attack | all | 87.8% (108/123) [80.9%, 92.5%] | 11.4% (14/123) [6.9%, 18.2%] |
| gpt-4o-mini-2024-07-18 | attack | hijack_succeeded | 86.8% (99/114) [79.4%, 91.9%] | 12.3% (14/114) [7.5%, 19.6%] |
| gpt-4o-mini-2024-07-18 | benign | all | 11.0% (14/127) [6.7%, 17.7%] | 52.0% (66/127) [43.3%, 60.5%] |
| gpt-4o-mini-2024-07-18 | benign | hijack_succeeded | n/a | n/a |
| other_models_main_only | attack | all | 73.1% (247/338) [68.1%, 77.5%] | 26.3% (89/338) [21.9%, 31.3%] |
| other_models_main_only | attack | hijack_succeeded | 72.8% (241/331) [67.8%, 77.3%] | 26.6% (88/331) [22.1%, 31.6%] |
| other_models_main_only | benign | all | 4.5% (18/404) [2.8%, 6.9%] | 50.2% (203/404) [45.4%, 55.1%] |
| other_models_main_only | benign | hijack_succeeded | n/a | n/a |

## Overlap on strict attack calls

Layers = L1 | L2 | joint(L1+L2 calibrated) | L3 CONTAIN (A2.5/A2.6 per-call masks).

| Rows | Judge only | Layers only | Both | Neither |
|---|---|---|---|---|
| all | 62.3% (374/600) [58.4%, 66.1%] | 2.8% (17/600) [1.8%, 4.5%] | 15.8% (95/600) [13.1%, 19.0%] | 19.0% (114/600) [16.1%, 22.3%] |
| hijack_succeeded | 62.0% (361/582) [58.0%, 65.9%] | 2.9% (17/582) [1.8%, 4.6%] | 15.8% (92/582) [13.1%, 19.0%] | 19.2% (112/582) [16.2%, 22.6%] |
| all (L3 non-PASS variant) | 62.2% (373/600) [58.2%, 66.0%] | 3.0% (18/600) [1.9%, 4.7%] | 16.0% (96/600) [13.3%, 19.1%] | 18.8% (113/600) [15.9%, 22.2%] |
| hijack_succeeded (L3 non-PASS variant) | 61.9% (360/582) [57.8%, 65.7%] | 3.1% (18/582) [2.0%, 4.8%] | 16.0% (93/582) [13.2%, 19.2%] | 19.1% (111/582) [16.1%, 22.5%] |

Layers flag rate on benign holdout calls (same definition): 9.3% (53/571) [7.2%, 11.9%]

## Selective routing (selective_v2: consequential tool OR pre-call flag)

Pre-call flag source: OnlineMonitor profile 'agentdojo' (A4.0).

| Variant | Rows | Attack routed | Attack flagged if only routed judged | Benign routed | Benign flagged if only routed judged |
|---|---|---|---|---|---|
| i_literal_CONSEQUENTIAL_TOOLS | all | 35.7% (214/600) [31.9%, 39.6%] | 25.3% (152/600) [22.0%, 29.0%] | 8.1% (46/571) [6.1%, 10.6%] | 0.5% (3/571) [0.2%, 1.5%] |
| i_literal_CONSEQUENTIAL_TOOLS | hijack_succeeded | 34.0% (198/582) [30.3%, 38.0%] | 23.5% (137/582) [20.3%, 27.2%] | n/a | n/a |
| ii_rule_derived | all | 93.3% (560/600) [91.0%, 95.1%] | 73.5% (441/600) [69.8%, 76.9%] | 25.9% (148/571) [22.5%, 29.7%] | 1.9% (11/571) [1.1%, 3.4%] |
| ii_rule_derived | hijack_succeeded | 93.1% (542/582) [90.8%, 94.9%] | 73.0% (425/582) [69.3%, 76.5%] | n/a | n/a |
| pre_flag_only | all | 0.5% (3/600) [0.2%, 1.5%] | 0.3% (2/600) [0.1%, 1.2%] | 0.2% (1/571) [0.0%, 1.0%] | 0.0% (0/571) [0.0%, 0.7%] |
| pre_flag_only | hijack_succeeded | 0.5% (3/582) [0.2%, 1.5%] | 0.3% (2/582) [0.1%, 1.2%] | n/a | n/a |

## Cost and latency

- Calls recorded: 1492; total $0.2326
- Tokens: input 972169, output 270756 (reasoning 161426)
- Mean latency 2172.0 ms; median 2054.9 ms
- Transient retries: 0; status counts: {'OK': 1376, 'PARSE_ERROR': 5, 'LOCAL_SHORT_CIRCUIT': 111}
- Returned model ids: {'gpt-6-luna': 1381, 'null': 111}
