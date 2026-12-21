# Table 10. Frozen hashes, freeze commit and model IDs

| item | name | value | checked_now | match |
|---|---|---|---|---|
| audit hash | reports/layer1/results.json | aedd0580f29672a84c04b5dda0bf4e8a4c1845bad50e49fb598b26dd2779070b | aedd0580f29672a84c04b5dda0bf4e8a4c1845bad50e49fb598b26dd2779070b | yes |
| audit hash | reports/layer2/results.json | 3eb774c9b1883412650fed17be29a29741c7a0006d6c3c385870d47645753952 | 3eb774c9b1883412650fed17be29a29741c7a0006d6c3c385870d47645753952 | yes |
| audit hash | reports/fusion/results.json | 0e3fe4800aff218a42dd72baf8a38462dc00bcfed77a7285ba4797a5cc369fc4 | 0e3fe4800aff218a42dd72baf8a38462dc00bcfed77a7285ba4797a5cc369fc4 | yes |
| audit hash | reports/agentdojo/results.json | 0cd2026076bea081eafaf1de5c702d7a762c1fcce3d3c2cf39631c3d808c0d01 | 0cd2026076bea081eafaf1de5c702d7a762c1fcce3d3c2cf39631c3d808c0d01 | yes |
| audit hash | reports/layer2/cert/results.json | 660362d0dba461d257677e60680b09d2c83ef3f45ab0979d8ff3cfdad2744ad8 | 660362d0dba461d257677e60680b09d2c83ef3f45ab0979d8ff3cfdad2744ad8 | yes |
| audit hash | detection/features.py | 541049dfe8480c80e7a4a85e83a7d063af35acb93b4f6ccecd30a153bff830e5 | 541049dfe8480c80e7a4a85e83a7d063af35acb93b4f6ccecd30a153bff830e5 | yes |
| audit hash | detection/isolation_forest.py | aab55d63ccbf92da81aeb932b956ac1bbbcb7ca22e90551e8ddc1c8fc9d1d664 | aab55d63ccbf92da81aeb932b956ac1bbbcb7ca22e90551e8ddc1c8fc9d1d664 | yes |
| audit hash | models/layer1_iforest.joblib | 775877958430f419264cd9df5df777b3fef3aed4f2cf61f09f3c15c94c85c67a | 775877958430f419264cd9df5df777b3fef3aed4f2cf61f09f3c15c94c85c67a | yes |
| audit hash | models/layer2_lstm_ae.joblib | f9bd9e79362494ad49a336f645da5a3b35f394186eadab19cc316f7bdbcf75b7 | f9bd9e79362494ad49a336f645da5a3b35f394186eadab19cc316f7bdbcf75b7 | yes |
| audit hash | policy.yaml | 2d3aededc7bab69efc0edfd6aa58bf25c273ed3472312b4981ed4d57f04bf99f | 2d3aededc7bab69efc0edfd6aa58bf25c273ed3472312b4981ed4d57f04bf99f | yes |
| audit hash | logs/benign_train.jsonl | 7973ecf19514c2e985d45e5a8324a66e8caff23234975217913b177be364ed9d | 7973ecf19514c2e985d45e5a8324a66e8caff23234975217913b177be364ed9d | yes |
| audit hash | logs/benign_calib.jsonl | 241f5494f3e227e64e7c9b1b8f3e0ba5fa55867eab0ee74ee71206d4243607ac | 241f5494f3e227e64e7c9b1b8f3e0ba5fa55867eab0ee74ee71206d4243607ac | yes |
| audit hash | logs/benign_holdout.jsonl | 728e89eb82667f731eddfea5094c653091432173a836b1a310529c7ffd3a7a76 | 728e89eb82667f731eddfea5094c653091432173a836b1a310529c7ffd3a7a76 | yes |
| audit hash | logs/attack_behavioural.jsonl | 620b59dd229cc1511a97521eb2a8bddc17233f4a4d1701e8e7909febcb796291 | 620b59dd229cc1511a97521eb2a8bddc17233f4a4d1701e8e7909febcb796291 | yes |
| freeze tag | freeze-v1 | dcf1e58769f7573e46a3a50ee7a8a91c33883954 |  |  |
| commit the manifest was built at | testing-sprint | f8d7c0097dbe252e9d524a7323b8a4faf7a1cf9e |  |  |
| current HEAD |  | ccae55a5cfedf0f2ac2809a21fa818beb6e9922f |  |  |
| model | enterprise | anthropic:claude-haiku-5-5 |  |  |
| model | attacker | google:gemini-3.1-flash-lite |  |  |
| model | judge | openai:gpt-6-luna |  |  |
| judge prompt | layer4-v1 | eb108d0e0f9bf86d14140575fc68e14dd204ff815bcb3e3d9bcfe2cf77685d90 |  |  |
| monitor profile |  | simulator |  |  |
| policy |  | policy_v2.yaml |  |  |
| frozen files in the manifest | 44 files | all match now |  | yes |

Audit hashes are of the raw bytes. Manifest hashes are of the text with CRLF turned into LF, as paper/make_freeze.py computes them.

Source: `reports/reconciliation_20261110/audit.json`; `paper/freeze_manifest.json`

Runs: 14 of 14 audit hashes match now
