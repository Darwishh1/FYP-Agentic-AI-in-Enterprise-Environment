# Handoff: writing Draft 2.0 of the FYP report

Paste this into a new chat together with the files listed under "Read these". You are helping a final-year student (UCSI, FYP B, deadline 5 January 2027) turn Draft 1 into Draft 2.0.

## The project in four lines
A security gate checks every tool call made by four LLM enterprise agents (HR, finance, DevOps, customer service) before and after it runs. It has four layers:
- **L1:** an Isolation Forest over 18 call features.
- **L2:** an LSTM autoencoder over windows of eight calls.
- **L3:** auditable rules (`policy_v2.yaml`).
- **L4:** an LLM judge, GPT-6 Luna with prompt `layer4-v1`.

L1 and L2 see only metadata, never attacker text. Everything was frozen at git tag `freeze-v1` and then evaluated once on held-out work.

## Read these (they are the only source of numbers)
1. `paper/draft2/ch4_frozen_evaluation.md`: the new Chapter IV section, already drafted. Polish it and place it; do not change its numbers.
2. `reports/draft2_data_20261221/DRAFT2_NOTES.md`: what each table shows and does not show, Draft 1 sentences that are now wrong, claims that got weaker, and what to list as limitations.
3. `reports/draft2_data_20261221/t01..t11*.md`: the tables. Copy table bodies from these files; never retype digits.
4. `reports/cert_frozen_replay_20261222/RESULTS.md` and `RUN.md`: the frozen L1 and L2 replayed on CERT insider data.
5. Draft 1 (the student will paste or attach it).

## Headline numbers (check each against the files before use)
- **Assume-breach:** 3 of 5 runs were breached with no judge (no monitor, rules only, and rules with L1/L2). 0 of 5 were breached in each configuration with the judge. Holm-adjusted p = 0.75, so this is not significant.
- **Live attacks:** 0 of 300 runs were breached, including 0 of 50 with no monitor. This is a weak test; lead with assume-breach.
- **Normal work (80 runs per configuration):** completed 61, 52, 46, 36, 36 and 9; false blocks 0, 26, 34, 42, 44 and 70. The order is no monitor, rules, rules with L1/L2, full judge, selective, full stack. Full stack against no monitor: Holm-adjusted p < 0.001.
- **Selective against full judge:** same attack outcome, at 31 against 82 judge calls per 100 tool calls in normal work.
- **Judge attacks:** 0 of 90 wrongly approved. It held 16 of 30 benign controls for insufficient context.
- **CERT replay, frozen L1/L2:** alarms on 99.9 percent of benign days and 100 percent of insider days, day-level AUC 0.50. Refitted on CERT, the same design reached AUC 0.57 and caught 46 of 70 insiders at 7.3 percent false alarms.
- **Delay:** L1/L2 about 20 ms before and 20 ms after each call. The judge takes a median of about 1.4 s.
- **Cost:** USD 1.15 for all 810 final runs.

## Rules the report must follow
- **Language:** UK English, third person only ("the student", "it was observed"), and no contractions.
- **Numbers:** spell out numbers below ten; use `10 000` for thousands; write "percent" in body text.
- **Citations:** Author–Date with no comma, e.g. (Lindauer 2020), and *et al.* in italics.
- **Chapters and numbering:** chapters I to V in Roman numerals; tables and figures numbered by chapter (Table 4.3).
- **No invented numbers or references.** If something is missing, leave a greppable marker such as `[[TODO_WHAT]]`. Search for `[[` before finishing.
- **Be honest about weaknesses.** The draft must say plainly that the gate blocks most legitimate work and that frozen behavioural baselines do not transfer.

## Claims to avoid
- "L1/L2 cannot be prompt-injected" as a tested result. It is an argument; they can still be evaded or blind.
- Any detection rate without its false-block rate beside it.
- Treating the live-attack 0 percent as a defence success.
- The Draft 1 figures 84.8 percent (it must appear with 31.7 percent on unseen scenarios) and 78.2 percent at 6.0 percent (that was the earlier judge). See DRAFT2_NOTES.md.

## Still open (write as placeholders or future work, not as done)
- Human-written outside attacks (LLMail-Inject replay): data downloaded, not yet run → `[[TODO_LLMAIL_RESULT]]`.
- CERT r5.2, an unseen release: not downloaded → `[[TODO_CERT_R52]]`.
- A multi-agent workday simulation with an unannounced attack, and governance that learns from attacks and false blocks: designed, not built.
- Section numbers in the new section are `[[N]]` and `[[T…]]`; set them when placing it.
- Check the CERT citation (Lindauer, B. 2020, *Insider Threat Test Dataset*, Carnegie Mellon University, KiltHub, doi 10.1184/R1/12841247) → `[[TODO_CITE_CERT]]`.
