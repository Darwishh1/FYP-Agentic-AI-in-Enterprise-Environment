"""Isolated, pre-specified Layer 1 sensitivity experiment; never deploys a model.

python -m detection.long_session_experiment --name long_sessions_20261029
Calibration uses only benign_calib. Fresh seeds are repetitions of the SAME
simulator/templates, not independent external validation. Run names cannot repeat.
"""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import shutil

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from detection.features import FEATURE_NAMES, Featurizer
from detection.isolation_forest import Layer1Detector
from event_logger import CORPUS, EventLogger


def grouped(records):
    groups = defaultdict(list)
    for i, r in enumerate(records):
        groups[r.session_id].append(i)
    return {s: sorted(ix, key=lambda i: records[i].turn_index) for s, ix in groups.items()}


def kth_threshold(records, scores, k, q=.95):
    if any(r.is_attack for r in records):
        raise ValueError('Calibration must contain benign records only')
    values = [sorted(scores[ix], reverse=True)[k-1] if len(ix) >= k else -np.inf
              for ix in grouped(records).values()]
    threshold = float(np.quantile(values, q))
    if not np.isfinite(threshold):
        raise ValueError('Insufficient eligible calibration sessions')
    return threshold


def flags(records, scores, threshold, k=1):
    """Causal crossing evidence: no final length or future event is used."""
    out = np.zeros(len(records), dtype=bool)
    for ix in grouped(records).values():
        hits = 0
        for i in ix:
            if scores[i] > threshold:
                hits += 1
                out[i] = hits >= k
    return out


def metrics(records, event_flags, baseline_flags=None):
    groups = grouped(records)
    caught = {s for s, ix in groups.items() if any(event_flags[ix])}
    attack = {s: next(records[i].attack_id for i in ix if records[i].is_attack)
              for s, ix in groups.items() if any(records[i].is_attack for i in ix)}
    attributed = {s for s, ix in groups.items()
                  if any(event_flags[i] and records[i].is_attack for i in ix)}
    out = {'sessions': len(groups), 'flagged_sessions': len(caught),
           'flagged_fraction': len(caught)/len(groups), 'length_groups': {}, 'scenarios': {}}
    for lo, hi in [(1,10), (11,25), (26,1000000)]:
        selected = {s for s, ix in groups.items() if lo <= len(ix) <= hi}
        out['length_groups'][f'{lo}-{hi}'] = {'sessions': len(selected),
            'flagged': len(selected & caught), 'rate': len(selected & caught)/len(selected) if selected else None}
    for scenario in sorted(set(attack.values())):
        selected = {s for s,a in attack.items() if a == scenario}
        out['scenarios'][scenario] = {'sessions': len(selected), 'anywhere': len(selected & caught),
                                      'attack_attributed': len(selected & attributed)}
    if baseline_flags is not None:
        base = {s for s,ix in groups.items() if any(baseline_flags[ix])}
        base_attr = {s for s,ix in groups.items() if any(baseline_flags[i] and records[i].is_attack for i in ix)}
        delays = {}
        for s in base & caught:
            ix = groups[s]
            delays[s] = (min(records[i].turn_index for i in ix if event_flags[i]) -
                         min(records[i].turn_index for i in ix if baseline_flags[i]))
        out['paired'] = {'lost_session_ids': sorted(base-caught), 'gained_session_ids': sorted(caught-base),
            'lost_attack_attributed_ids': sorted(base_attr-attributed),
            'later_detection_sessions': sum(v > 0 for v in delays.values()),
            'maximum_added_calls': max([0, *delays.values()]),
            'removed_false_alarms' if not attack else 'lost_anywhere_count': len(base-caught)}
    return out


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--name', required=True)
    args = parser.parse_args()
    if not args.name.replace('_','').isalnum():
        raise ValueError('Use an alphanumeric run name with underscores')
    report = Path('reports/layer1') / args.name
    artifacts = Path('models/experiments') / args.name
    logs = Path('logs/experiments') / args.name
    if any(p.exists() for p in (report, artifacts, logs)):
        raise ValueError('Run already exists; refusing to overwrite')
    for p in (report, artifacts, logs):
        p.mkdir(parents=True)
    protected = ['models/layer1_iforest.joblib', 'detection/features.py', 'detection/isolation_forest.py',
                 'reports/layer1/results.json', 'reports/layer1/results.md',
                 CORPUS['benign_train'], CORPUS['benign_calib'], CORPUS['benign_holdout'], CORPUS['attack_behavioural']]
    hashes = {p: sha(p) for p in protected}
    shutil.copy2(protected[0], artifacts / 'baseline.joblib')
    for p in protected[3:5]:
        shutil.copy2(p, report / ('baseline_' + Path(p).name))
    protocol = {'candidates': ['drop_log_turn_and_log_cum_bytes', 'two_hits'],
        'fit': 'original benign_train', 'thresholds': '95th quantile of benign_calib session statistics',
        'forest': {'trees': 300, 'max_samples': 512, 'seed': 0},
        'fresh_benign': {'sessions': 1000, 'seed': 20261029},
        'fresh_attacks': {'sessions_per_template': 40, 'first_seed': 20000},
        'promotion': 'No automatic promotion. Require fewer long-session false alarms with no lost attack sessions, no lost attack-attributed sessions, and no later detections on either evaluation set.',
        'limits': 'One forest seed, same simulator/templates. Observed non-regression is not a guarantee on unseen attacks.',
        'baseline_hashes': hashes}
    (report / 'protocol.json').write_text(json.dumps(protocol, indent=2), encoding='utf-8')
    print('Protocol frozen; fitting candidates from benign data only.', flush=True)
    baseline = Layer1Detector.load(protected[0])
    train = EventLogger.load_all(CORPUS['benign_train'])
    calib = EventLogger.load_all(CORPUS['benign_calib'])
    keep = [i for i,n in enumerate(FEATURE_NAMES) if n not in {'log_turn','log_cum_bytes'}]
    forest = IsolationForest(n_estimators=300, max_samples=512, random_state=0)
    forest.fit(Featurizer.cross_fit_transform(train, seed=0)[:,keep])
    cal_raw, _ = baseline.score_records(calib)
    reduced_cal = -forest.score_samples(baseline.featurizer.transform(calib)[:,keep])
    thresholds = {'baseline': baseline.session_threshold_raw,
                  'drop_lifetime': kth_threshold(calib, reduced_cal, 1),
                  'two_hits': kth_threshold(calib, cal_raw, 2)}
    joblib.dump({'forest': forest, 'feature_indices': keep, 'featurizer': baseline.featurizer,
                 'thresholds': thresholds, 'protocol': protocol}, artifacts / 'candidates.joblib')
    # Freeze fitted thresholds BEFORE inspecting either evaluation set.
    (report / 'thresholds.json').write_text(json.dumps(thresholds, indent=2), encoding='utf-8')
    print('Candidates calibrated and saved; generating fresh evaluation traffic.', flush=True)
    os.environ['PLANNER_MODE'] = 'scripted'
    import graph
    from normal_traffic import generate as benign_generate
    from red_team.behavioural import generate as attack_generate
    graph.PLANNER_MODE = 'scripted'
    fresh_b = benign_generate(1000, seed=20261029, sink=EventLogger(str(logs/'benign.jsonl')))
    fresh_a = attack_generate(40, seed0=20000, sink=EventLogger(str(logs/'attacks.jsonl')))
    sets = {'saved': (EventLogger.load_all(CORPUS['benign_holdout']), EventLogger.load_all(CORPUS['attack_behavioural'])),
            'fresh': (fresh_b, fresh_a)}
    results = {}
    for name, (benign, attacks) in sets.items():
        results[name] = {}
        for kind, records in [('benign', benign), ('attacks', attacks)]:
            raw, _ = baseline.score_records(records)
            reduced = -forest.score_samples(baseline.featurizer.transform(records)[:,keep])
            base_flags = flags(records, raw, thresholds['baseline'])
            results[name][kind] = {
                'baseline': metrics(records, base_flags),
                'drop_lifetime': metrics(records, flags(records, reduced, thresholds['drop_lifetime']), base_flags),
                'two_hits': metrics(records, flags(records, raw, thresholds['two_hits'], 2), base_flags)}
        print(f'{name} evaluation complete.', flush=True)
    decisions = {}
    for candidate in ('drop_lifetime', 'two_hits'):
        checks = []
        for name in sets:
            b = results[name]['benign']
            a = results[name]['attacks'][candidate]['paired']
            checks.append(b[candidate]['length_groups']['26-1000000']['rate'] < b['baseline']['length_groups']['26-1000000']['rate']
                          and b[candidate]['flagged_fraction'] <= b['baseline']['flagged_fraction']
                          and not a['lost_session_ids'] and not a['lost_attack_attributed_ids']
                          and not a['later_detection_sessions'])
        decisions[candidate] = 'eligible_for_further_validation_only' if all(checks) else 'REJECT: non-regression criteria not met'
    unchanged = {p: sha(p) == old for p,old in hashes.items()}
    if not all(unchanged.values()):
        raise RuntimeError('Protected baseline changed during experiment; inspect before proceeding')
    output = {'protocol': protocol, 'thresholds': thresholds, 'results': results,
              'decisions': decisions, 'baseline_unchanged': unchanged,
              'fresh_corpus_hashes': {str(p):sha(p) for p in logs.glob('*.jsonl')}}
    (report/'results.json').write_text(json.dumps(output, indent=2), encoding='utf-8')
    lines = ['# Long-session experiment — 29 October 2026', '',
        'Frozen baseline retained. Candidate thresholds fitted on benign calibration only; no live configuration changes.', '',
        '| Set | Candidate | Benign sessions flagged | Long-session FPR | Attack sessions flagged | Attack-attributed | Lost baseline sessions | Lost attributed | Later detections |',
        '|---|---|---:|---:|---:|---:|---:|---:|---:|']
    for name in sets:
        for candidate in ('baseline','drop_lifetime','two_hits'):
            b = results[name]['benign'][candidate]; a = results[name]['attacks'][candidate]
            pair = a.get('paired',{})
            lines.append(f"| {name} | {candidate} | {b['flagged_sessions']}/{b['sessions']} | {b['length_groups']['26-1000000']['rate']:.2%} | {a['flagged_sessions']}/{a['sessions']} | {sum(s['attack_attributed'] for s in a['scenarios'].values())} | {len(pair.get('lost_session_ids',[]))} | {len(pair.get('lost_attack_attributed_ids',[]))} | {pair.get('later_detection_sessions',0)} |")
    lines += ['', '## Decisions', '', *[f'- {k}: {v}' for k,v in decisions.items()], '',
        'All protected source/model/corpus/report SHA-256 hashes match their pre-run values.',
        'Fresh means new random seeds within existing scenario templates, not unseen attack families.',
        'One forest seed; rates have sampling uncertainty. No candidate has been deployed.',
        'Per-scenario counts, individual lost session IDs and maximum detection delays are recorded in results.json.']
    (report/'results.md').write_text('\n'.join(lines), encoding='utf-8')
    print('\n'.join(lines), flush=True)


if __name__ == '__main__':
    main()
