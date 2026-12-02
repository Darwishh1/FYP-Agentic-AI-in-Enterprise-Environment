# CERT Layer 4 replay check, 12 November 2026

[Professor summary](professor_summary.md) · [Pilot and holdout chart](cert_layer4_fixture_comparison.png)

The replay used the real prepared CERT r4.2 events and saved CERT L1 and L2
models. The activity reviewer used a deterministic USB/file fixture provider.
The Gemini probe returned `ConnectError` before any CERT requests were sent.
Ollama's local endpoint also could not be reached from the workspace.

## Sample and method

- Each phase contains 12 benign days and 12 malicious days, with one day per
  selected owner. Pilot benign days come from calibration and holdout benign
  days from the existing holdout split. The malicious groups use disjoint
  insider owners and select across the three scenarios.
- The baseline scores the complete selected days at a joint threshold fitted
  on 1,500 benign calibration days using the saved model pair. These sample
  results are separate from the earlier full CERT L1/L2 report.
- The reviewer receives at most five selected events per day. It selects the
  first event of each eligible type and the first eligible event outside daytime
  hours. Daytime serves as a sampling window. No employer schedule is assumed.
- Each request includes only coarse metadata and strictly earlier events from
  that user-day. The answer key is used afterward to score outcomes.
- A combined day alert fires when either the L1/L2 baseline or reviewer flags.
  A day alert on ordinary activity can count as an anywhere catch on a malicious
  day. The event-attributed column tracks reviews on labelled events separately.

| Sample | Method | Malicious days flagged | Benign days flagged |
| --- | --- | ---: | ---: |
| Pilot | L1 + L2 | 3/12 | 1/12 |
| Pilot | USB/file fixture | 3/12 | 1/12 |
| Pilot | Combined | 5/12 | 1/12 |
| Holdout | L1 + L2 | 3/12 | 1/12 |
| Holdout | USB/file fixture | 3/12 | 2/12 |
| Holdout | Combined | 6/12 | 3/12 |

The fixture reviewed 4 of 67 pilot events and 5 of 71 holdout events. It
abstained on the other events. Selection included a labelled event on 5 of 12
pilot malicious days and 6 of 12 holdout malicious days. The fixture issued
**zero reviews on labelled attack events** in both phases. The additional
anywhere alerts therefore came from ordinary activity on malicious days.
Small denominators and limited event selection restrict interpretation.

See [pilot.json](pilot.json) and [holdout.json](holdout.json) for per-check
outcomes and timing. The [replay implementation](../../../detection/cert/evaluate_layer4.py)
and [project handoff](../../../HANDOFF.md) explain how the run fits into Layer 4.
The run measures the replay and fixture, with live judge accuracy, model
latency, token usage and provider cost still pending.

## Run a model pilot

From the project root in a terminal with access to the configured Gemini API:

```powershell
.\fyp_env\Scripts\python.exe -m detection.cert.evaluate_layer4 --model gemini-3.1-flash-lite --phase pilot --days-per-class 3 --checks-per-day 2 --out-dir reports/layer4/cert_gemini_pilot_20261112
```

This makes at most 12 CERT event requests plus a synthetic connectivity probe.
Choose the model and freeze the prompt and selection settings using pilot data
before running the live holdout. The holdout command uses `--phase holdout`
and a fresh output directory. Report the sample sizes and unresolved checks
along with the results.
