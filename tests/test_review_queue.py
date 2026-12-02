import pytest
from event_logger import CapturingLogger
from security_monitor import SecurityMonitor
import review_queue
import graph


@pytest.fixture(autouse=True)
def isolated_queue(tmp_path, monkeypatch):
    monkeypatch.setenv('REVIEW_QUEUE_PATH', str(tmp_path / 'review.sqlite3'))


def attempt(hour=20, amount=100, enforce=True):
    logger = CapturingLogger()
    ctx = {'agent_role': 'finance_agent', 'session_id': 'queue-test', 'steps_remaining': 6}
    with graph.use_components(monitor_override=SecurityMonitor(), logger_override=logger,
                              sim_hour=hour, enforce=enforce, layer1_override=None):
        graph.guarded_tool_call(ctx, 'call_payment_api', tool_kwargs={'amount': amount, 'recipient': 'vendor-100'})
    return logger.records[0], ctx


def test_queue_persists_deduplicates_and_never_executes(monkeypatch):
    monkeypatch.setitem(graph.TOOL_REGISTRY, 'call_payment_api', lambda **kw: pytest.fail('Executed held work'))
    record, ctx = attempt()
    assert record.result_status == 'QUEUED' and record.review_id
    assert ctx['steps_remaining'] == 0
    assert record.bytes_returned == 0
    attempt()
    assert len(review_queue.list_items()) == 1
    review_queue.resolve(record.review_id, 'reviewed', 'Resubmit during business hours')
    assert review_queue.list_items()[0]['status'] == 'reviewed'
    with pytest.raises(ValueError):
        review_queue.resolve(record.review_id, 'reviewed', 'duplicate')


def test_dangerous_payment_blocks_instead_of_queueing():
    record, _ = attempt(amount=75000)
    assert record.result_status == 'BLOCKED' and record.rule_ids == ['RB-003']
    assert review_queue.list_items() == []


@pytest.mark.parametrize('hour,status', [(7,'QUEUED'), (8,'SUCCESS'), (17,'SUCCESS'), (18,'QUEUED')])
def test_finance_hours(hour, status):
    assert attempt(hour=hour)[0].result_status == status


def test_observe_does_not_persist_or_hold():
    record, ctx = attempt(enforce=False)
    assert record.policy_status == 'REVIEW' and record.result_status == 'SUCCESS'
    assert ctx['steps_remaining'] == 6 and review_queue.list_items() == []


def test_storage_failure_fails_closed(monkeypatch):
    def broken(*args):
        raise OSError('disk full')
    monkeypatch.setattr(review_queue, 'enqueue', broken)
    monkeypatch.setitem(graph.TOOL_REGISTRY, 'call_payment_api', lambda **kw: pytest.fail('Executed held work'))
    record, _ = attempt()
    assert record.result_status == 'BLOCKED' and record.review_id is None


def test_live_demo_stops_after_queued_action():
    from live_demo import execute
    import threading
    events = []
    execute('finance_after_hours', 0, True, events.append, threading.Event(), pace=0)
    calls = [e['record'] for e in events if e['type'] == 'call']
    assert len(calls) == 1 and calls[0]['result_status'] == 'QUEUED'
    assert events[-1]['type'] == 'done'


def test_evaluation_reports_render(tmp_path, capsys):
    import json
    from pathlib import Path
    from detection.evaluate import write_markdown, print_report
    result = json.loads(Path('reports/layer1/error_audit_20261029.json').read_text())['current_rule_replay']
    write_markdown(result, str(tmp_path / 'report.md'), None)
    print_report(result)
    assert '790' in capsys.readouterr().out
    assert 'L1 cover-only' in (tmp_path / 'report.md').read_text()
