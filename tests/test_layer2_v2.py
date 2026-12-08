"""Unit tests for PreSequenceFeaturizer, Layer2PreDetector, and Layer2PreScorer (`A1.4`)."""
from __future__ import annotations

import copy

import numpy as np
import pytest

from detection.layer2_v2 import MODEL_VERSION, Layer2PreDetector, Layer2PreScorer
from detection.train_v2 import DEFAULT_L2_PRE_MODEL, validate_models_v2_path
from event_logger import CORPUS, EventLogger


def _load_first_n_sessions(corpus_name: str, n_sessions: int, min_calls: int = 5) -> list:
    records = EventLogger.load_all(CORPUS[corpus_name])
    by_sess: dict[str, list] = {}
    for r in records:
        by_sess.setdefault(r.session_id, []).append(r)
    chosen: list = []
    count = 0
    for sid, recs in by_sess.items():
        if len(recs) >= min_calls:
            chosen.extend(recs)
            count += 1
            if count >= n_sessions:
                break
    return chosen


@pytest.fixture(scope="module")
def fitted_l2_pre():
    train = _load_first_n_sessions("benign_train", 25, min_calls=5)
    calib = _load_first_n_sessions("benign_calib", 12, min_calls=5)
    holdout = _load_first_n_sessions("benign_holdout", 3, min_calls=6)
    det = Layer2PreDetector(
        window_size=8,
        min_calls=4,
        feature_mode="transition",
        max_epochs=2,
        seed=0,
    ).fit(train, calib)
    return det, train, calib, holdout


def test_benign_only_guard_raises_on_attack(fitted_l2_pre):
    _, train, calib, _ = fitted_l2_pre
    bad_train = copy.deepcopy(train[:30])
    bad_train[0].is_attack = True
    with pytest.raises(ValueError, match="benign"):
        Layer2PreDetector(max_epochs=1, seed=0).fit(bad_train, calib[:20])

    bad_calib = copy.deepcopy(calib[:20])
    bad_calib[0].is_attack = True
    with pytest.raises(ValueError, match="benign"):
        Layer2PreDetector(max_epochs=1, seed=0).fit(train[:30], bad_calib)


def test_save_load_round_trip(fitted_l2_pre, tmp_path):
    det, _, _, holdout = fitted_l2_pre
    out = tmp_path / "l2_pre.joblib"
    det.save(str(out))
    loaded = Layer2PreDetector.load(str(out))

    assert loaded.meta["version"] == MODEL_VERSION
    assert loaded.meta["stage"] == "pre_call"
    assert "prev_bytes_dev" in loaded.meta["features"]
    assert "bytes_dev" not in loaded.meta["features"]

    w1, c1, s1 = det.score_records(holdout)
    w2, c2, s2 = loaded.score_records(holdout)
    np.testing.assert_allclose(w1, w2, rtol=0.0, atol=0.0, equal_nan=True)
    np.testing.assert_allclose(c1, c2, rtol=0.0, atol=0.0, equal_nan=True)
    np.testing.assert_allclose(s1, s2, rtol=0.0, atol=0.0, equal_nan=True)


def test_online_scorer_equals_batch_on_3_sessions(fitted_l2_pre):
    det, _, _, holdout = fitted_l2_pre
    win_batch, cal_batch, step_batch = det.score_records(holdout)

    scorer = Layer2PreScorer(det)
    order = sorted(range(len(holdout)), key=lambda i: (holdout[i].session_id, holdout[i].turn_index))
    win_online = np.full(len(holdout), np.nan, dtype=float)
    cal_online = np.full(len(holdout), np.nan, dtype=float)
    step_online = np.full(len(holdout), np.nan, dtype=float)

    for i in order:
        r = holdout[i]
        res = scorer.commit(r.session_id, r)
        if res["eligible"]:
            win_online[i] = res["win_raw"]
            cal_online[i] = res["l2_score"]
            step_online[i] = res["step_raw"]

    np.testing.assert_allclose(win_online, win_batch, rtol=1e-5, atol=1e-6, equal_nan=True)
    np.testing.assert_allclose(cal_online, cal_batch, rtol=0.0, atol=0.0, equal_nan=True)
    np.testing.assert_allclose(step_online, step_batch, rtol=1e-5, atol=1e-6, equal_nan=True)


def test_peek_leaves_state_unchanged_and_matches_commit(fitted_l2_pre):
    det, _, _, holdout = fitted_l2_pre
    scorer_peek = Layer2PreScorer(det)
    scorer_direct = Layer2PreScorer(det)

    order = sorted(range(len(holdout)), key=lambda i: (holdout[i].session_id, holdout[i].turn_index))
    for i in order:
        r = holdout[i]
        p1 = scorer_peek.peek(r.session_id, r)
        p2 = scorer_peek.peek(r.session_id, r)
        assert p1 == p2

        c_peek = scorer_peek.commit(r.session_id, r)
        c_direct = scorer_direct.commit(r.session_id, r)
        assert p1 == c_peek == c_direct


def test_outcome_perturbation_invariance(fitted_l2_pre):
    det, _, _, holdout = fitted_l2_pre
    scorer = Layer2PreScorer(det)

    by_sess: dict[str, list] = {}
    for r in holdout:
        by_sess.setdefault(r.session_id, []).append(r)

    eligible_checked = 0
    for sid, recs in by_sess.items():
        recs = sorted(recs, key=lambda r: r.turn_index)
        for r in recs:
            blank = copy.deepcopy(r)
            blank.result_status = ""
            blank.rows_returned = 0
            blank.bytes_returned = 0
            blank.latency_ms = 0.0

            extreme = copy.deepcopy(r)
            extreme.result_status = "DENIED"
            extreme.rows_returned = 250_000
            extreme.bytes_returned = 75_000_000
            extreme.latency_ms = 42_000.0

            res_orig = scorer.peek(sid, r)
            res_blank = scorer.peek(sid, blank)
            res_extreme = scorer.peek(sid, extreme)
            assert res_orig == res_blank == res_extreme
            if res_orig["eligible"]:
                eligible_checked += 1

            scorer.commit(sid, r)

    assert eligible_checked > 0


def test_default_l2_path_validated():
    ok = validate_models_v2_path(DEFAULT_L2_PRE_MODEL)
    assert ok.name == "layer2_pre_lstm_ae.joblib"
