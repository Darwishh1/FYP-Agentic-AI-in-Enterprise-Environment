import threading
import pytest
from live_demo import execute, cert_scenarios


@pytest.mark.parametrize('scenario', ['CERT-1','CERT-2','CERT-3'])
def test_cert_replay_preserves_recorded_scores_and_no_enforcement(scenario):
    trace = next(s for s in cert_scenarios() if s['id'] == scenario)
    events = []
    execute(scenario, 999, True, events.append, threading.Event(), pace=0)
    assert events[0]['mode'] == 'recorded_cert_replay'
    calls = [e for e in events if e['type'] == 'call']
    assert len(calls) == len(trace['calls'])
    assert [e['l1']['raw'] for e in calls] == [c['l1_raw'] for c in trace['calls']]
    assert all(e['record']['policy_status'] == 'N/A (CERT)' for e in calls)
    assert all(e['record']['result_status'] == 'HISTORICAL' for e in calls)
    assert events[-1]['type'] == 'done'
    if scenario == 'CERT-3':
        assert not calls[-1]['l1']['session_flag']
