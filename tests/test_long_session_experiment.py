from types import SimpleNamespace
import numpy as np
import pytest
from detection.long_session_experiment import flags, kth_threshold, metrics


def records(labels=(False, False, False)):
    return [SimpleNamespace(session_id='s', turn_index=i+1, is_attack=label,
                            attack_id='test' if label else None) for i,label in enumerate(labels)]


def test_two_hit_rule_is_causal_and_requires_two():
    r = records()
    assert flags(r, np.array([.9,.1,.95]), .8, 2).tolist() == [False,False,True]
    assert flags(r[:2], np.array([.9,.1]), .8, 2).tolist() == [False,False]


def test_calibration_rejects_attack_labels():
    with pytest.raises(ValueError):
        kth_threshold(records((False,True,False)), np.array([.1,.2,.3]), 1)


def test_calibration_uses_session_order_statistic():
    assert kth_threshold(records(), np.array([.1,.8,.4]), 2) == .4


def test_cover_only_is_not_attack_attributed():
    r = records((False,True,False))
    result = metrics(r, np.array([True,False,False]))
    assert result['scenarios']['test']['anywhere'] == 1
    assert result['scenarios']['test']['attack_attributed'] == 0


def test_lost_attack_and_delay_are_explicit():
    r = records((True,True,False))
    base = np.array([True,False,False])
    delayed = metrics(r, np.array([False,True,False]), base)
    assert delayed['paired']['later_detection_sessions'] == 1
    assert delayed['paired']['maximum_added_calls'] == 1
    lost = metrics(r, np.array([False,False,False]), base)
    assert lost['paired']['lost_attack_attributed_ids'] == ['s']
