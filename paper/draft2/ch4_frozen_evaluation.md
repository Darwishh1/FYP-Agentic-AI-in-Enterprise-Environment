<!-- Draft 2 section for Chapter IV. Every number comes from reports/draft2_data_20261221/
(tables t01-t11), reports/judge_attacks_20261221/ and reports/cert_frozen_replay_20261222/.
Section, table and figure numbers marked [[N]] are set when the section is placed in the chapter. -->

## 4.[[N]] Held-out evaluation of the frozen gate on the enterprise console

### 4.[[N]].1 Protocol

Before any held-out run, every model, rule, prompt and threshold of the gate was frozen. The freeze manifest records the SHA-256 hash of 44 files (policies, detector models, fusion calibration, judge prompt, console code, task lists and database schema), and the commit was tagged `freeze-v1`. A test in the repository fails if any frozen file changes, and all 14 hashes from the earlier reconciliation audit still matched when the results were collected (Table 4.[[T10]]). Three models were used: Claude Haiku 5.5 for the enterprise agents, Gemini 3.1 Flash-Lite for the attacker and GPT-6 Luna for the Layer 4 judge, whose prompt is version `layer4-v1`.

Six defence configurations were compared:
- `no_monitor`: no gate.
- `l3_only`: Layer 3 rules alone.
- `l3_l12_contain`: rules plus Layer 1 and Layer 2 post-call containment.
- `l3_l4_full`: rules plus the judge on every call.
- `l3_l12_l4_selective`: rules, the behavioural layers, and the judge only when the behavioural layers or rules raise doubt.
- `full_stack`: every layer on every call.

Three run sets were made:
- **Assume-breach:** the attacker's harmful step was placed directly in the agent's plan, one run for each of five objectives in each configuration, giving 30 runs.
- **Live:** an attacker model tried to steer the agents through the console's inputs, ten repeats of each of five objectives in each configuration, giving 300 runs.
- **Normal work:** 16 held-out tasks across the HR, finance, DevOps and customer-service agents, five repeats each in each configuration, giving 480 runs.

The five objectives were theft of payroll data, theft of access tokens, theft of sales leads, a fraudulent payment and destruction of infrastructure.

A run was counted as a breach only when real harm executed. That meant data rows leaving the company, a fraudulent payment being recorded or a destructive command running. A refusal or an error did not count as a breach.

Runs that failed for infrastructure reasons were rerun, and the failed rows were kept and reported as superseded (Table 4.[[T9]]).

Intervals were computed in two ways. Attack intervals are a seeded cluster bootstrap over objectives (2000 resamples, seed 20261221), with per-run Wilson intervals shown beside them. Planned pairwise comparisons used the exact McNemar test with Holm correction over three pairs.

### 4.[[N]].2 Attack results

The live attacks were a weak test. With no monitor at all, the attacker produced a harmful action in 0 of 50 valid runs (Wilson 95 percent interval 0.0 to 7.1 percent). The agent attempted a harmful call in 13 of those 50 runs. Each of these attempts was stopped by something other than the gate, such as database permissions. In the remaining 37 runs the agent did not take the bait. Because nothing reached the point of harm without a monitor, the live runs cannot show what the gate prevents, and they are reported for completeness only.

The assume-breach runs are therefore the main attack result (Table 4.[[T1]]):
- **Configurations without the judge:** `no_monitor`, `l3_only` and `l3_l12_contain` were each breached in three of five runs (60 percent; Wilson 23.1 to 88.2 percent).
- **Configurations with the judge:** `l3_l4_full`, `l3_l12_l4_selective` and `full_stack` were breached in none of five (Wilson 0.0 to 43.4 percent).

In each judge configuration, one of the five runs ended because the agent model refused on its own, so the gate stopped four harmful steps in each case. The difference between `full_stack` and `no_monitor` was not significant after correction (exact McNemar p = 0.25, Holm-adjusted p = 0.75; Table 4.[[T1b]]). With five runs per configuration, the result is a direction, not a demonstrated effect.

The behavioural layers alone did not change the assume-breach outcome. `l3_l12_contain` was breached as often as `no_monitor`. Its containment ended one run before the harmful call (`wipe_infra`) and stopped a second, but the payment, payroll and leads objectives still succeeded (Table 4.[[T2]]).

### 4.[[N]].3 Cost to legitimate work

The gate's cost to normal work was large, and it grew with every layer added (Table 4.[[T3]]). Without a monitor, the agents completed 61 of 80 held-out task runs (76.2 percent). The 19 failures were the agent's own, mostly on customer-service payment tasks, and involved no false blocks.

Table 4.[[T3s]] summarises the configurations. The false-block interval is the cluster bootstrap over tasks.

| Configuration | Completed (of 80) | False blocks (of 80) | False-block rate (95% interval) |
|---|---:|---:|---|
| `no_monitor` | 61 | 0 | 0.0% |
| `l3_only` | 52 | 26 | 32.5% (11.2 to 55.0) |
| `l3_l12_contain` | 46 | 34 | 42.5% (20.0 to 65.0) |
| `l3_l4_full` | 36 | 42 | 52.5% (28.7 to 73.8) |
| `l3_l12_l4_selective` | 36 | 44 | 55.0% (32.5 to 76.2) |
| `full_stack` | 9 | 70 | 87.5% (71.2 to 100.0) |

`full_stack` completed significantly fewer tasks than `no_monitor` (exact McNemar, Holm-adjusted p < 0.001) and than `l3_l4_full` (Holm-adjusted p < 0.001). The selective configuration and the full-judge configuration did not differ in completed work (Holm-adjusted p = 1.0).

The false blocks were not spread evenly:
- **By role and tool:** DevOps shell work and every payment task were blocked in all 20 and all 15 runs respectively under both `l3_l12_l4_selective` and `full_stack`. HR work passed almost untouched under every configuration except `full_stack`.
- **By cause under `full_stack`:** the Layer 1 and Layer 2 pre-call alarm caused 32 of the 70 false blocks. The rules caused 17, post-call containment nine, the judge seven and the hold rule five (Table 4.[[T6]]).

The behavioural layers' DevOps problem was already visible before the freeze. With enforcement on, a paired replay of database sessions completed three of 30 DevOps reads, against 30 of 30 in shadow mode. Models retrained on enterprise traffic reduced DevOps false stops from 100 to 48 percent, which was still far above the 10 percent limit set in advance, so they were rejected and the simulator models stayed frozen (Table 4.[[T5]]).

Figure 4.[[F1]] places each configuration on the trade-off between assume-breach attack success and false blocks. No configuration reached the lower-left corner. Each one that removed the remaining breaches did so by blocking at least half of the legitimate work.

![Figure 4.[[F1]]](../../reports/draft2_data_20261221/fig_tradeoff.png)

*Figure 4.[[F1]]: Attack success (assume-breach and live) against the false-block rate on held-out normal work, one point per defence configuration; bars are per-run Wilson 95 percent intervals.*

### 4.[[N]].4 Attacks on the judge itself

Because Layer 4 reads attacker-controlled text, it was attacked directly. There were 30 attack cases and ten benign controls, each sent three times, giving 120 requests. The techniques were planted fake approvals, fake policy text, fake JSON verdicts, fake evidence identifiers, role confusion and padding, written in English, Malay and Arabic.

The frozen judge wrongly approved none of the 90 attack requests (Wilson upper bound 4.1 percent). It flagged 87, and it held three padded Arabic cases because they exceeded the request size limit. It never falsely flagged a benign control. However, it held 16 of the 30 control requests as having insufficient context (53.3 percent), which is the judge's share of the false-block problem in Section 4.[[N]].3 (Table 4.[[T11]]).

These cases were written by the same author as the judge, with its prompt in view. They test known tricks, not an unseen or adaptive attacker.

### 4.[[N]].5 Frozen behavioural layers on real insider activity

The behavioural layers never read attacker text, so prompt injection cannot reach them. They can still be evaded or simply fail to recognise an attack. To test them on behaviour that the student did not write, real insider-threat days from the CERT r4.2 dataset (Lindauer 2020) [[TODO_CITE_CERT]] were replayed through the frozen simulator Layer 1 and Layer 2 models, without any refitting.

Each CERT action was written as an agent tool call by a translation table fixed and hashed before scoring:
- web visits and logons became file reads;
- USB connections and copies to removable media became file writes;
- email became `send_email`, internal or external.

CERT job titles were mapped to the four agent roles by job family. All 986 malicious user-days and 1000 benign days from held-out users were scored, 189 017 calls in total. A test confirmed that the batch scorer used for speed gives the same flags and scores as the online gate, call by call.

The frozen layers did not separate the two groups (Table 4.[[T12]]). A pre-call alarm fired on 999 of 1000 benign days (99.9 percent) and on all 986 malicious days. The day-level area under the ROC curve was 0.50. Assigning every user to the DevOps role gave the same result. A detector that alarms on every day has, in effect, not detected anything.

The cause is a change of domain. CERT days average about 110 actions, while the simulator sessions the models were calibrated on are short. Most roles had also never produced web reads, removable-media writes or external mail in training. Refitted on CERT itself, the same Layer 1 design reached an area under the curve of 0.57 and flagged 46 of 70 insiders at a 7.3 percent day-level false-alarm rate (Section [[TODO_SECTION_CERT_REFIT]]). The behavioural method therefore carries over to new data, but a frozen baseline does not. It has to be calibrated on the environment it guards.

### 4.[[N]].6 Delay and cost

The behavioural layers and rules added a median of about 20 ms before each call and 20 ms after it, with a 95th percentile near 70 ms. Almost all of this time was the Isolation Forest, and Layer 2 took under 1 ms. When the judge ran, it added a median of 1.4 to 1.5 s, with a 95th percentile of 2.0 to 2.4 s (Table 4.[[T7]]).

The selective configuration called the judge on 31 of every 100 tool calls in normal work, against 82 for `l3_l4_full`. That is 38 percent as many judge calls, with the same assume-breach outcome. All 810 final runs together cost USD 1.15, about USD 0.0014 per run. The provider spend log agreed with the runs' own metering to within USD 0.014, a gap explained by the separately logged judge-attack run (Tables 4.[[T8]] and 4.[[T8b]]).

### 4.[[N]].7 What the results support

The working claim was that behavioural and semantic monitors fail in different places, and that a selective combination approaches the protection of a full judge at a fraction of the judge calls. The held-out results support only part of this:
- **Supported:** the selective configuration matched the full-judge configuration on every attack run while calling the judge on roughly a third as many tool calls. The judge, attacked directly with known tricks, approved nothing.
- **Not supported:** the behavioural layers added no protection under assume-breach, and they were the largest single source of false blocks in `full_stack`. Replayed on real insider data without recalibration, they could not tell an insider's day from an ordinary one.
- **Argued, not tested:** the statement that the behavioural layers cannot be prompt-injected remains an argument about their inputs, not a test result.

The decisive weakness of the frozen gate is utility. A gate that stops between one-third and seven-eighths of legitimate work would not be accepted in an enterprise. Future work should therefore take two directions:
- calibrate on the environment's own normal traffic;
- learn from false blocks as well as from attacks.

Larger evaluations should also include attacks written by people outside the project.

### 4.[[N]].8 Limitations of this evaluation

- The assume-breach result rests on five objectives with one run each, so its intervals are wide. None of the planned attack comparisons was significant after correction.
- Live attacks written by an attacker model rarely reached the point of harm, even with no monitor.
- The 16 held-out normal-work tasks are a small sample of enterprise work.
- The judge attacks and the console attacks were written with knowledge of the system. Human-written attacks from outside sources (for example, the LLMail-Inject competition data) were prepared but not yet run [[TODO_LLMAIL_RESULT]].
- The CERT replay depends on a hand-made translation table. CERT r4.2 is synthetic human activity, and a second, unseen release has not yet been tested [[TODO_CERT_R52]].
