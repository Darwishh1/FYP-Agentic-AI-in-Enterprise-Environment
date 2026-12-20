"""Enterprise detector training (Task 3b): profile, safety guards, a small end-to-end fit."""
import hashlib
import inspect
import json
import os
import shutil
from pathlib import Path

import pytest

from detection import train_enterprise as te
from detection.online import OnlineMonitor, PostScore, PreScore
from detection.train import load_split
from enterprise import benign_corpus as bc
from logging_schema import ToolCallRecord

ROOT = Path(__file__).resolve().parent.parent
needs_logs = pytest.mark.skipif(not (ROOT / "logs" / "benign_train.jsonl").exists(), reason="simulator corpora not present")

_PRIV = {"hr_agent": "MEDIUM", "finance_agent": "HIGH", "devops_agent": "HIGH", "customer_service_agent": "LOW"}


def _enterprise_like(split_sessions):
    """Records shaped like the recorded corpus, built from the templates without a database."""
    plans, _ = bc.make_plans(sessions=split_sessions)
    out = []
    for p in plans:
        for i, (tool, args) in enumerate(p.calls, 1):
            out.append(ToolCallRecord(
                session_id=p.session_id, turn_index=i, timestamp="2026-12-21T00:00:00+00:00", agent_role=p.role,
                privilege_level=_PRIV[p.role], delegation_source="orchestrator", tool_name=tool, args_raw=args,
                args_hash=ToolCallRecord.args_to_hash(args), schema_accessed=args.get("schema"),
                result_status="SUCCESS", rows_returned=1, bytes_returned=24, latency_ms=0.0, policy_status="PASS",
                sim_hour=p.hour, sim_time_seconds=1.5 * i, delegation_depth=1, enforcement_mode="observe",
                planner="scripted"))
    return out


def _first_sessions(records, n):
    keep = list(dict.fromkeys(r.session_id for r in records))[:n]
    return [r for r in records if r.session_id in set(keep)]


# --- profile -------------------------------------------------------------------------

def test_enterprise_profile_lists_the_five_files_and_simulator_stays_default():
    files = OnlineMonitor.required_files("models/v2", profile="enterprise")
    assert [p.as_posix() for p in files] == [
        "models/v2/enterprise/layer1_pre_iforest.joblib", "models/v2/enterprise/layer2_pre_lstm_ae.joblib",
        "models/v2/enterprise/fusion_calib_enterprise.joblib", "models/v2/enterprise/layer1_post_iforest.joblib",
        "models/v2/enterprise/layer2_post_lstm_ae.joblib"]
    assert sorted(te.FILES.values()) == sorted(p.name for p in files)
    for fn in (OnlineMonitor.load, OnlineMonitor.required_files, OnlineMonitor.missing_files):
        assert inspect.signature(fn).parameters["profile"].default == "simulator"


def test_enterprise_profile_returns_none_when_files_are_missing(tmp_path):
    assert OnlineMonitor.load(str(tmp_path), profile="enterprise") is None
    assert OnlineMonitor.load(str(tmp_path), profile="no_such_profile") is None


def test_settings_equal_those_of_the_current_simulator_models():
    from detection.layer2_v2 import Layer2PreDetector
    from detection.lstm_autoencoder import Layer2Detector
    base = Layer2Detector()
    assert (base.window_size, base.min_calls, base.feature_mode, base.max_epochs, base.q_call, base.q_session) == (
        te.SETTINGS["window_size"], te.SETTINGS["min_calls"], te.SETTINGS["feature_mode"], te.SETTINGS["max_epochs"],
        te.SETTINGS["q_call"], te.SETTINGS["q_session"])
    assert Layer2PreDetector().patience == base.patience == 3


# --- guards --------------------------------------------------------------------------

def test_seed_list_must_include_seed_zero_and_have_no_repeats():
    assert te.parse_seeds("0,1,2,3,4") == [0, 1, 2, 3, 4]
    with pytest.raises(SystemExit):
        te.parse_seeds("1,2,3")
    with pytest.raises(SystemExit):
        te.parse_seeds("0,1,1")


def test_seed_zero_is_the_profile_folder_and_other_seeds_go_below_it():
    assert te.seed_dir(0) == te.ENTERPRISE_DIR
    assert te.seed_dir(3) == te.ENTERPRISE_DIR / "seeds" / "3"


def test_saving_outside_models_v2_is_refused(tmp_path):
    with pytest.raises(ValueError, match="models/v2"):
        te.save_models({}, "models/frozen_place")
    with pytest.raises(ValueError, match="models/v2"):
        te.save_models({}, tmp_path)
    with pytest.raises(ValueError, match="models/v2"):
        te.main(["--out-dir", "models", "--data-dir", str(tmp_path)])      # refused before any data is read or trained


def _fake_corpus(folder: Path, change=False):
    folder.mkdir(parents=True, exist_ok=True)
    files = {}
    for name in ("train.jsonl", "calib.jsonl"):
        (folder / name).write_text('{"a": 1}\n', encoding="utf-8")
        files[name] = hashlib.sha256((folder / name).read_bytes()).hexdigest()
    (folder / "MANIFEST.json").write_text(json.dumps({"files": files}), encoding="utf-8")
    if change:
        (folder / "train.jsonl").write_text('{"a": 2}\n', encoding="utf-8")


def test_corpus_hashes_are_checked_before_training(tmp_path):
    _fake_corpus(tmp_path / "ok")
    hashes = te.verify_enterprise_data(tmp_path / "ok")
    assert len(hashes) == 3
    _fake_corpus(tmp_path / "edited", change=True)
    with pytest.raises(SystemExit, match="does not match"):
        te.verify_enterprise_data(tmp_path / "edited")
    with pytest.raises(SystemExit, match="missing"):
        te.verify_enterprise_data(tmp_path / "nothing_here")


def test_the_trainer_never_reads_the_holdout_file():
    source = (ROOT / "detection" / "train_enterprise.py").read_text(encoding="utf-8")
    assert "holdout" not in source.replace("holdout split is never read", "").replace("Holdout is never loaded", "")


# --- a small end-to-end fit ---------------------------------------------------------------

@needs_logs
def test_small_end_to_end_fit_saves_loads_and_scores(tmp_path):
    sim_train = _first_sessions(load_split("benign_train"), 150)
    sim_calib = _first_sessions(load_split("benign_calib"), 60)
    ent_train = _enterprise_like({"train": 12, "calib": 0, "holdout": 0})
    ent_calib = _enterprise_like({"train": 6, "calib": 0, "holdout": 0})
    ent_calib = [r for r in ent_calib]
    for r in ent_calib:
        r.session_id = "calib-" + r.session_id
    train, calib = sim_train + ent_train, sim_calib + ent_calib

    frozen = [ROOT / "models" / "layer1_iforest.joblib", ROOT / "models" / "layer2_lstm_ae.joblib"]
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in frozen if p.exists()}
    out = te.MODELS_V2_DIR / f"_test_enterprise_{os.getpid()}"
    try:
        models = te.train_models(train, calib, seed=0, settings={"max_epochs": 1}, verbose=False)
        paths = te.save_models(models, out)
        assert {p.name for p in paths.values()} == set(te.FILES.values())
        assert all(p.is_file() for p in paths.values())
        with pytest.raises(FileExistsError):
            te.save_models(models, out)
        te.save_models(models, out, overwrite=True)

        mon = te.load_monitor(out)
        assert isinstance(mon, OnlineMonitor)
        assert mon.fusion_calib.profile == "enterprise"
        assert mon.l1_pre.meta["n_train_sessions"] == len({r.session_id for r in train})
        assert mon.l1_post.meta["n_calib_sessions"] == len({r.session_id for r in calib})
        assert (mon.l2_pre.window_size, mon.l2_pre.min_calls) == (8, 4)

        # The enterprise sessions are in the training data, so they are in the fitted tables.
        assert "finance" in mon.l1_post.featurizer.schema.counts["finance_agent"]
        assert "accounts" in mon.l1_post.featurizer.schema.counts["finance_agent"]

        sid = ent_train[0].session_id
        calls = [r for r in ent_train if r.session_id == sid]
        for r in calls:
            proposed = ToolCallRecord(**{**r.__dict__, "result_status": "PROPOSED", "rows_returned": None, "bytes_returned": 0})
            assert isinstance(mon.score_pre(sid, proposed), PreScore)
            post = mon.score_post(sid, r)
            assert isinstance(post, PostScore) and post.fused is not None
        mon.end_session(sid)

        again = te.train_models(train, calib, seed=0, settings={"max_epochs": 1}, verbose=False)
        assert again["l1_post"].call_threshold_raw == models["l1_post"].call_threshold_raw      # seeded

        manifest = te.build_manifest({"counts": {"x": 1}, "hashes": {"f": "h"}}, [models], {0: paths})
        assert manifest["primary_seed"] == 0 and manifest["seeds"] == [0]
        assert {"python", "numpy", "scikit-learn", "torch", "joblib"} <= set(manifest["packages"])
        entry = manifest["runs"]["0"]["files"]["l1_pre"]
        assert entry["sha256"] == hashlib.sha256(paths["l1_pre"].read_bytes()).hexdigest()
        assert "selected" not in json.dumps(manifest).replace("No seed is ever selected by score", "")
    finally:
        shutil.rmtree(out, ignore_errors=True)
    for p, digest in before.items():
        assert hashlib.sha256(p.read_bytes()).hexdigest() == digest, f"{p} changed"
