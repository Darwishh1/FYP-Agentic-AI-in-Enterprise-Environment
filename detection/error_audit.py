"""Diagnose frozen-model errors and replay current rules without changing corpora.

python -m detection.error_audit --output reports/layer1/error_audit_20261028.json
This reuses an inspected development holdout; it is not new external validation.
"""
import argparse
from collections import Counter, defaultdict, deque
from dataclasses import replace
import hashlib
import json
from pathlib import Path

import numpy as np

from agent_runtime import FREE_TEXT_FIELD
from detection.evaluate import evaluate, write_markdown
from detection.features import FEATURE_NAMES
from detection.isolation_forest import Layer1Detector
from event_logger import CORPUS, EventLogger
from red_team.behavioural import TRACES
from security_monitor import SecurityMonitor


def replay_rules(records):
    monitor = SecurityMonitor()
    history = defaultdict(deque)
    output = []
    for r in sorted(records, key=lambda r: (r.session_id, r.turn_index)):
        times = history[(r.session_id, r.agent_role, r.tool_name)]
        now = r.sim_time_seconds
        if now is None:
            raise ValueError('Rule replay requires recorded simulated time')
        times.append(now)
        while times and times[0] <= now - monitor.policy['global_rules']['window_seconds']:
            times.popleft()
        check = monitor.enforce_policy(r.agent_role, r.tool_name,
            r.args_raw.get('schema') if r.tool_name == 'db_query' else None,
            amount=r.args_raw.get('amount'), hour=r.sim_hour, tool_call_rate=len(times),
            args_text=r.args_raw.get(FREE_TEXT_FIELD.get(r.tool_name)))
        output.append(replace(r, policy_status=check['status'],
                              rule_ids=[check['rule_id']] if check['rule_id'] else [],
                              owasp_tags=[check['owasp_tag']] if check['owasp_tag'] else []))
    return output


def diagnose(detector, records):
    raw, _ = detector.score_records(records)
    flags = detector.flag_calls(raw)
    vectors = detector.featurizer.transform(records)
    by_role = {}
    for role in sorted({r.agent_role for r in records}):
        ix = [i for i, r in enumerate(records) if r.agent_role == role]
        by_role[role] = {'calls': len(ix), 'l1_flagged_calls': int(flags[ix].sum()),
                         'l1_call_fpr': float(flags[ix].mean())}
    sessions = defaultdict(list)
    for r, score in zip(records, raw):
        sessions[r.session_id].append(float(score))
    lengths = {}
    for lo, hi in [(1, 10), (11, 25), (26, 1000000)]:
        group = [v for v in sessions.values() if lo <= len(v) <= hi]
        lengths[f'{lo}-{hi}'] = {'sessions': len(group), 'l1_flagged_sessions':
            sum(max(v) > detector.session_threshold_raw for v in group)}
    return {
        'l3_by_status_rule_role': dict(Counter('|'.join([r.policy_status, ','.join(r.rule_ids), r.agent_role])
                                             for r in records if r.policy_status != 'PASS')),
        'l3_afterhours_delegation_sources': dict(Counter(str(r.delegation_source)
                                           for r in records if 'RB-006' in r.rule_ids)),
        'l1_by_role': by_role, 'l1_by_session_length': lengths,
        'l1_feature_medians_flagged_vs_unflagged_descriptive_not_attribution': {
            name: {'flagged': float(np.median(vectors[flags, i])),
                   'unflagged': float(np.median(vectors[~flags, i]))}
            for i, name in enumerate(FEATURE_NAMES)},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    model = 'models/layer1_iforest.joblib'
    detector = Layer1Detector.load(model)
    benign = EventLogger.load_all(CORPUS['benign_holdout'])
    attacks = EventLogger.load_all(CORPUS['attack_behavioural'])
    meta = {t.scenario_id: {'name': t.name, 'category': t.category, 'known_gap': t.known_gap} for t in TRACES}
    baseline = evaluate(detector, benign, attacks, meta)
    current = evaluate(detector, replay_rules(benign), replay_rules(attacks), meta)
    result = {'protocol': 'Development error audit; same saved observe-mode calls, frozen L1 model; no retraining or threshold selection.',
              'hashes': {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in
                         [model, CORPUS['benign_holdout'], CORPUS['attack_behavioural'], 'policy.yaml']},
              'diagnosis': diagnose(detector, benign), 'saved_baseline': baseline,
              'current_rule_replay': current}
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2), encoding='utf-8')
    write_markdown(current, str(path.with_suffix('.md')), None)
    print(json.dumps({'diagnosis': result['diagnosis'], 'baseline': baseline['benign'],
                      'current': current['benign'], 'attribution': [{k: s[k] for k in
                      ['id','l1','l3','l1_attack_attributed_sessions','l3_attack_attributed_sessions',
                       'l1_cover_only_sessions','l3_cover_only_sessions','l3_attack_contain_sessions']}
                       for s in current['scenarios']]}, indent=2))


if __name__ == '__main__':
    main()
