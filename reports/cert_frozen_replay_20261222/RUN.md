# Run record: CERT r4.2 through the frozen simulator L1/L2 (22 December 2026)

Command (offline, $0, no model calls; about 3 minutes including loading):

    .\fyp_env\Scripts\python.exe -u -m detection.cert.replay_frozen --events data/cert/r42_events.csv.gz --benign-days 1000 --out reports/cert_frozen_replay_20261222

- Models: freeze-v1 simulator profile (`models/v2/layer1_pre_iforest`, `layer2_pre_lstm_ae`,
  `fusion_calib_simulator`, post-call `models/layer1_iforest`, `layer2_lstm_ae`). Nothing fitted.
- Translation table fixed and hash-pinned in `tests/test_cert_replay_frozen.py` before scoring.
- Batch scoring is checked equal to `OnlineMonitor` call by call in the same test file.
- 189,017 translated calls per variant: 986 malicious days (all), 1,000 benign holdout days.

## Reading

The frozen thresholds do not hold out of domain. CERT days are about 105-115 calls long;
simulator sessions are short and the models never saw web-read, removable-media or
external-mail calls for most roles. Almost every day, benign or malicious, alarms, and
day-level AUC is 0.50. "Catches 100% of insider days" is therefore not a detection
result: it comes with a 99.9% false-alarm rate. The finding is that the frozen L1/L2 need
in-domain baselines; detection quality on CERT is the refit result in
`reports/layer1/cert` and `reports/layer2/cert` (AUC 0.57, 46/70 insiders at 7% FPR).
No threshold or table was changed after seeing these numbers.
