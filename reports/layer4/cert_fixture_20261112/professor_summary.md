# Layer 4 progress summary for the project supervisor

**Agentic AI Security Monitor · 12 November 2026**

Layer 4 is implemented in shadow mode. In the simulator it evaluates whether a
proposed tool call fits the original user request. It logs its assessment
before execution, while Layer 3 handles blocks and review holds. The corrected
simulator baseline for Layers 1–3 flagged 441 of 520 attack sessions on a
labelled attack call (84.8%) and 51 of 1,000 benign sessions (5.1%).

CERT r4.2 records employee activity and provides no original user request.
The CERT adapter therefore evaluates whether the activity warrants review.
It receives the current event and strictly earlier events from the same
user-day. The answer key is applied after assessment. The comparison uses the
saved CERT Layer 1 and Layer 2 models and separate pilot and holdout groups.

![Pilot and holdout comparison of flagged CERT user-days](cert_layer4_fixture_comparison.png)

| Sample | Method | Malicious days flagged | Benign days flagged |
| --- | --- | ---: | ---: |
| Pilot | Layers 1 + 2 | 3/12 | 1/12 |
| Pilot | Layers 1 + 2 + USB/file rule | 5/12 | 1/12 |
| Holdout | Layers 1 + 2 | 3/12 | 1/12 |
| Holdout | Layers 1 + 2 + USB/file rule | 6/12 | 3/12 |

On holdout, adding the offline USB/file rule produced three additional alerts
on malicious days and two additional false alarms on benign days. The rule
flagged **zero labelled attack events**. Its added alerts fell on ordinary
events within malicious days. The event selector reached a labelled event on
only six of the twelve malicious holdout days. The small sample and limited
event coverage constrain what can be inferred from the comparison.

The offline run verifies that the replay, comparisons, and reports work.
The model benchmark is pending. The configured Gemini endpoint could not
be reached from the workspace, and the local Ollama service was inaccessible.
The next milestone is a bounded model pilot, followed by a held-out run with
a fixed prompt and event selection. Report labelled-event catches, benign
false alarms, coverage, abstentions, and latency.

Sources: [CERT replay and commands](README.md), [pilot data](pilot.json),
[holdout data](holdout.json), and
[corrected simulator fusion results](../../fusion/causal_20261111/results.md).
