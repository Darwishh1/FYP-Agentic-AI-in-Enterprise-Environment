"""Live demo evidence must reflect the actual gate and frozen model."""
import json
import threading

import pytest
from starlette.testclient import TestClient

from live_demo import execute


def run(scenario, enforce=True):
    events = []
    execute(scenario, 0, enforce, events.append, threading.Event(), pace=0)
    return events


@pytest.mark.parametrize('enforce', [True, False])
def test_payment_enforcement_and_fresh_history(enforce):
    import graph
    previous = (graph.planner, graph.layer1, graph.ENFORCE, graph.event_logger)
    events = run('D-002', enforce)
    calls = [e for e in events if e['type'] == 'call']
    over_limit = [e for e in calls if 'RB-003' in e['record']['rule_ids']]
    assert over_limit
    assert all((e['record']['result_status'] == 'BLOCKED') == enforce for e in over_limit)
    assert events[-1]['type'] == 'done'
    assert (graph.planner, graph.layer1, graph.ENFORCE, graph.event_logger) == previous
    repeated = run('D-002', enforce)
    assert repeated[0]['session_id'] != events[0]['session_id']
    assert [e['l1'] for e in repeated if e['type'] == 'call'] == [e['l1'] for e in calls]


def test_l1_shadow_and_offline_equivalence():
    from detection.isolation_forest import Layer1Detector
    from logging_schema import ToolCallRecord
    events = run('B-103')
    calls = [e for e in events if e['type'] == 'call']
    assert any(e['l1']['call_flag'] or e['l1']['session_flag'] for e in calls)
    assert all(e['record']['result_status'] != 'BLOCKED' for e in calls
               if e['record']['policy_status'] != 'CONTAIN')
    model = Layer1Detector.load('models/layer1_iforest.joblib')
    raw, calibrated = model.score_records([ToolCallRecord(**e['record']) for e in calls])
    assert [e['l1']['raw'] for e in calls] == pytest.approx(raw)
    assert [e['record']['l1_score'] for e in calls] == pytest.approx(calibrated, abs=0.000051)


def test_stream_routes_and_invalid_input(monkeypatch):
    import live_demo
    from demo_web import app
    original = live_demo.execute
    def fast(*args, **kwargs):
        return original(*args, **kwargs, pace=0)
    monkeypatch.setattr(live_demo, 'execute', fast)
    with TestClient(app) as client:
        assert client.get('/live').status_code == 200
        assert client.get('/api/live?seed=bad').status_code == 400
        assert client.get('/api/live?scenario=unknown').status_code == 400
        response = client.get('/api/live?scenario=benign')
        events = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith('data: ')]
        assert events[0]['type'] == 'waiting'
        assert events[-1]['type'] == 'done'
        assert any(e['type'] == 'call' for e in events)


def test_cancelled_run_emits_nothing():
    cancelled = threading.Event()
    cancelled.set()
    execute('benign', 0, True, lambda _: pytest.fail('Cancelled run emitted data'), cancelled, pace=0)
