# CERT r4.2 run record — 26 October 2026

## Data and preparation

Official dataset: https://doi.org/10.1184/R1/12841247.v1

Archive verification before preparation:

| File | Bytes | Published MD5, matched locally |
|---|---:|---|
| r4.2.tar.bz2 | 4,824,287,500 | cf64caa378acb77cd0c608a5576d998c |
| answers.tar.bz2 | 1,254,678 | c0c96eaa06915e417504f932756f58d8 |

Preparation reads the archive without extracting it. It processed 32,770,222
event rows across all five event files and retained 2,822,850 rows. Every one of
the 7,323 malicious event IDs matched the answer key. The output contains 986
malicious actor-days, 70 insiders, and 16,743 LDAP snapshots for 1,000 users.
The preparation completion manifest is `data/cert/r42_events.csv.gz.meta.json`.

```powershell
.\fyp_env\Scripts\python.exe -u -m detection.cert.prepare --data cert_work/r4.2.tar.bz2 --answers cert_work/answers.tar.bz2 --out data/cert/r42_events.csv.gz
.\fyp_env\Scripts\python.exe -u -m detection.cert.evaluate --events data/cert/r42_events.csv.gz --seeds 3 --max-train-sessions 20000
```

## Protocol

Training, calibration and holdout users are disjoint. Identities with malicious
events, including the two compromised accounts, are excluded from benign splits.
Insider attribution comes from the answer key rather than the logged-in identity.

After freeing system RAM (~6.7 GB available), the full uncapped prepared splits
were evaluated across both variants and all three forest seeds:
16,119 training, 4,939 calibration, 5,100 benign holdout, and all 986 malicious days
(2,688,198 events per variant). An earlier low-RAM capped run (2,000 / 2,000 / 4,000
benign user-days) was also recorded in `DEVELOPMENT.md` for auditability.
PC context uses only earlier retained logons; roles use the latest LDAP snapshot
effective on or before each event day.

Each model is trained afresh on CERT benign training data using the unchanged
18-feature Layer 1 implementation. Calibration alone determines the 5% and 1%
user-day operating points. No holdout-based tuning is permitted.

Forest seeds are 0, 1 and 2. Their spread measures forest randomness on one fixed
sample, not uncertainty across independent dataset samples. Per-seed Wilson
intervals are retained in `results.json`. PR-AUC is average precision on the
sampled evaluation set, at 986 / 6,086 = approximately 16.20% prevalence.

CERT contains synthetic human activity. This experiment measures transfer of the
behavioural method, rather than detection rates for real enterprise AI agents.

## Runtime and source identity

Python 3.12.4; NumPy 2.5.4; scikit-learn 1.9.1.
Git base: `8ddeed1`, with the CERT fixes in the working tree during this run.

SHA-256 of the sources used:

| Source | SHA-256 |
|---|---|
| detection/features.py | 541049dfe8480c80e7a4a85e83a7d063af35acb93b4f6ccecd30a153bff830e5 |
| detection/isolation_forest.py | aab55d63ccbf92da81aeb932b956ac1bbbcb7ca22e90551e8ddc1c8fc9d1d664 |
| detection/cert/prepare.py | 5c803f471b679d50ee78da3b081a7e762b4d60a77d2f5a7982a124fd402c27ad |
| detection/cert/evaluate.py | cde98a347f8c00c4e3cb04d2dd3039940102cb08c1f815c4954b129bff59de17 |

## Output artefacts

Evaluation completed without error and wrote:

- `reports/layer1/cert/results.md` — human-readable summary tables (`role` and `role_blind`).
- `reports/layer1/cert/results.json` — full per-seed metrics, Wilson 95% confidence intervals, and top shifted features per scenario.

