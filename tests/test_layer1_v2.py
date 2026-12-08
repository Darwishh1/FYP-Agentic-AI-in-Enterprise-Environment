"""Unit tests for Layer1PreDetector and train_v2 safety guards (`A1.3`)."""
from __future__ import annotations

import copy

import numpy as np
import pytest

from detection.layer1_v2 import MODEL_VERSION, Layer1PreDetector, Layer1PreScorer
from detection.train_v2 import DEFAULT_L1_PRE_MODEL, validate_models_v2_path
from event_logger import CORPUS, EventLogger


def _load_first_n_sessions(corpus_name: str, n_sessions: int) -> list:
    records = EventLogger.load_all(CORPUS[corpus_name])
    seen: list[str] = []
    keep: set[str] = set()
    for r in records:
        if r.session_id not in keep:
            if len(seen) >= n_sessions:
                continue
            seen.append(r.session_id)
            keep.add(r.session_id)
    return [r for r in records if r.session_id in keep]


@pytest.fixture(scope="module")
def fitted_l1_pre():
    train = _load_first_n_sessions("benign_train", 40)
    calib = _load_first_n_sessions("benign_calib", 20)
    holdout = _load_first_n_sessions("benign_holdout", 3)
    det = Layer1PreDetector(n_estimators=50, max_samples=128, seed=0).fit(train, calib)
    return det, train, calib, holdout


def test_benign_only_guard_raises_on_attack(fitted_l1_pre):
    _, train, calib, _ = fitted_l1_pre
    bad_train = copy.deepcopy(train[:10])
    bad_train[0].is_attack = True
    with pytest.raises(ValueError, match="benign"):
        Layer1PreDetector(n_estimators=10, max_samples=16, seed=0).fit(bad_train, calib[:10])

    bad_calib = copy.deepcopy(calib[:10])
    bad_calib[0].is_attack = True
    with pytest.raises(ValueError, match="benign"):
        Layer1PreDetector(n_estimators=10, max_samples=16, seed=0).fit(train[:20], bad_calib)


def test_save_load_round_trip(fitted_l1_pre, tmp_path):
    det, _, _, holdout = fitted_l1_pre
    out = tmp_path / "l1_pre.joblib"
    det.save(str(out))
    loaded = Layer1PreDetector.load(str(out))

    assert loaded.meta["version"] == MODEL_VERSION
    assert loaded.meta["stage"] == "pre_call"
    raw1, cal1 = det.score_records(holdout)
    raw2, cal2 = loaded.score_records(holdout)
    np.testing.assert_allclose(raw1, raw2, rtol=0.0, atol=0.0)
    np.testing.assert_allclose(cal1, cal2, rtol=0.0, atol=0.0)


def test_blanked_outcome_fields_give_same_score(fitted_l1_pre):
    det, _, _, holdout = fitted_l1_pre
    scorer = Layer1PreScorer(det)

    by_sess: dict[str, list] = {}
    for r in holdout:
        by_sess.setdefault(r.session_id, []).append(r)

    for sid, recs in by_sess.items():
        recs = sorted(recs, key=lambda r: r.turn_index)
        for r in recs:
            proposed_blank = copy.deepcopy(r)
            proposed_blank.result_status = ""
            proposed_blank.rows_returned = 0
            proposed_blank.bytes_returned = 0
            proposed_blank.latency_ms = 0.0

            proposed_extreme = copy.deepcopy(r)
            proposed_extreme.result_status = "DENIED"
            proposed_extreme.rows_returned = 500_000
            proposed_extreme.bytes_returned = 99_999_999
            proposed_extreme.latency_ms = 12345.6

            r_blank, c_blank, f_blank = scorer.peek(sid, proposed_blank)
            r_ext, c_ext, f_ext = scorer.peek(sid, proposed_extreme)
            r_orig, c_orig, f_orig = scorer.peek(sid, r)

            assert r_blank == r_ext == r_orig
            assert c_blank == c_ext == c_orig
            assert f_blank == f_ext == f_orig

            r_commit, c_commit, f_commit = scorer.commit(sid, r)
            assert r_commit == r_orig
            assert c_commit == c_orig
            assert f_commit == f_orig


def test_online_scorer_matches_batch_zero_drift(fitted_l1_pre):
    det, _, _, holdout = fitted_l1_pre
    raw_batch, cal_batch = det.score_records(holdout)

    scorer = Layer1PreScorer(det)
    order = sorted(range(len(holdout)), key=lambda i: (holdout[i].session_id, holdout[i].turn_index))
    raw_online = np.zeros(len(holdout))
    cal_online = np.zeros(len(holdout))
    for i in order:
        r = holdout[i]
        # Peek twice first to prove zero mutation
        p1 = scorer.peek(r.session_id, r)
        p2 = scorer.peek(r.session_id, r)
        assert p1 == p2
        c = scorer.commit(r.session_id, r)
        assert c == p1
        raw_online[i], cal_online[i], _ = c

    np.testing.assert_allclose(raw_online, raw_batch, rtol=0.0, atol=0.0)
    np.testing.assert_allclose(cal_online, cal_batch, rtol=0.0, atol=0.0)


def test_train_v2_refuses_paths_outside_models_v2():
    ok = validate_models_v2_path(DEFAULT_L1_PRE_MODEL)
    assert ok.name == "layer1_pre_iforest.joblib"

    for bad in (
        "models/layer1_iforest.joblib",
        "models/layer2_lstm_ae.joblib",
        "models/v2",
        "../outside.joblib",
        "reports/foo.joblib",
    ):
        with pytest.raises(ValueError, match="models/v2"):
            validate_models_v2_path(bad)
