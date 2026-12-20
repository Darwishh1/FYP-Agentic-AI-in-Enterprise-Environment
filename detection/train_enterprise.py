"""Train the enterprise detectors (Task 3b). Saves under `models/v2/enterprise/` only.

    python -m enterprise.benign_corpus        # first: record the normal work
    python -m detection.train_enterprise      # then: seed 0 plus seeds 1-4

What is trained, with the same settings as the current simulator models
(window 8, min_calls 4, transition features, 20 epochs, patience 3, q_call 0.99,
q_session 0.95, 300 trees):

    training data    simulator benign_train  +  enterprise train
    calibration data simulator benign_calib  +  enterprise calib

All four detectors use the existing classes, wired the way `detection/train.py`,
`train_layer2.py` and `train_v2.py` wire them: Layer 2 reuses the featurizer of the
Layer 1 detector of its own kind, then `build_fusion_calibration` joins them.

Seed 0 goes to `models/v2/enterprise/` and is the only one the benchmark uses. Seeds 1-4
go to `models/v2/enterprise/seeds/<n>/` and only show how much results move between seeds.
Nothing here ever picks the best seed. The holdout split is never read.
"""
from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, ".")

from detection.fusion_v2 import FusionCalibration, build_fusion_calibration  # noqa: E402
from detection.isolation_forest import Layer1Detector  # noqa: E402
from detection.layer1_v2 import Layer1PreDetector  # noqa: E402
from detection.layer2_v2 import Layer2PreDetector  # noqa: E402
from detection.lstm_autoencoder import Layer2Detector  # noqa: E402
from detection.online import OnlineMonitor  # noqa: E402
from detection.train import load_split  # noqa: E402
from detection.train_v2 import MODELS_V2_DIR, validate_models_v2_path  # noqa: E402
from detection.v2_manifest import sha256_file, verify_corpus_hashes  # noqa: E402
from event_logger import EventLogger  # noqa: E402

ENTERPRISE_DIR = MODELS_V2_DIR / "enterprise"
DATA_DIR = Path("data") / "enterprise_benign"
REPORT_DIR = Path("reports") / "enterprise_models_20261221"
PRIMARY_SEED = 0
DEFAULT_SEEDS = (0, 1, 2, 3, 4)

#: File names inside a model folder. They match OnlineMonitor's "enterprise" profile.
FILES = {
    "l1_pre": "layer1_pre_iforest.joblib",
    "l2_pre": "layer2_pre_lstm_ae.joblib",
    "l1_post": "layer1_post_iforest.joblib",
    "l2_post": "layer2_post_lstm_ae.joblib",
    "fusion_calib": "fusion_calib_enterprise.joblib",
}
#: Identical to the settings of models/layer2_lstm_ae.joblib and models/v2/layer2_pre_lstm_ae.joblib.
SETTINGS = {"window_size": 8, "min_calls": 4, "feature_mode": "transition", "max_epochs": 20,
            "q_call": 0.99, "q_session": 0.95}


# --- data ----------------------------------------------------------------------------

def verify_enterprise_data(data_dir: Path = DATA_DIR) -> dict[str, str]:
    """Check the recorded corpus is the one its MANIFEST describes. Returns file hashes."""
    manifest_path = Path(data_dir) / "MANIFEST.json"
    if not manifest_path.is_file():
        raise SystemExit(f"{manifest_path} is missing. Run first: python -m enterprise.benign_corpus")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    hashes = {}
    for name in ("train.jsonl", "calib.jsonl"):
        path = Path(data_dir) / name
        if not path.is_file():
            raise SystemExit(f"{path} is missing. Run first: python -m enterprise.benign_corpus")
        actual = sha256_file(path)
        if actual != manifest["files"].get(name):
            raise SystemExit(f"{path} does not match the hash in {manifest_path}: the data was changed after it was recorded.")
        hashes[str(path).replace("\\", "/")] = actual
    hashes[str(manifest_path).replace("\\", "/")] = sha256_file(manifest_path)
    return hashes


def load_training_data(data_dir: Path = DATA_DIR) -> dict:
    """Simulator and enterprise records. Holdout is never loaded."""
    verified_sim = verify_corpus_hashes()
    verified_ent = verify_enterprise_data(data_dir)
    sim_train, sim_calib = load_split("benign_train"), load_split("benign_calib")
    ent_train = EventLogger.load_all(str(Path(data_dir) / "train.jsonl"))
    ent_calib = EventLogger.load_all(str(Path(data_dir) / "calib.jsonl"))
    if not ent_train or not ent_calib:
        raise SystemExit("The enterprise corpus is empty.")
    return {"train": sim_train + ent_train, "calib": sim_calib + ent_calib,
            "counts": {"simulator_train_calls": len(sim_train), "simulator_calib_calls": len(sim_calib),
                       "enterprise_train_calls": len(ent_train), "enterprise_calib_calls": len(ent_calib)},
            "hashes": {**{k: v["sha256"] for k, v in verified_sim.items()}, **verified_ent}}


# --- training ------------------------------------------------------------------------

def train_models(train_recs, calib_recs, *, seed: int = PRIMARY_SEED, settings: dict | None = None,
                 verbose: bool = True) -> dict:
    """Fit the four detectors and the fusion calibration for one seed."""
    s = {**SETTINGS, **(settings or {})}
    started = time.perf_counter()
    l1_pre = Layer1PreDetector(seed=seed, q_call=s["q_call"], q_session=s["q_session"]).fit(train_recs, calib_recs)
    l2_pre = Layer2PreDetector(
        window_size=s["window_size"], min_calls=s["min_calls"], feature_mode=s["feature_mode"],
        max_epochs=s["max_epochs"], seed=seed, q_call=s["q_call"], q_session=s["q_session"],
    ).fit(train_recs, calib_recs, pretrained_featurizer=l1_pre.featurizer)
    l1_post = Layer1Detector(seed=seed, q_call=s["q_call"], q_session=s["q_session"]).fit(train_recs, calib_recs)
    l2_post = Layer2Detector(
        window_size=s["window_size"], min_calls=s["min_calls"], feature_mode=s["feature_mode"],
        max_epochs=s["max_epochs"], seed=seed, q_call=s["q_call"], q_session=s["q_session"],
    ).fit(train_recs, calib_recs, pretrained_featurizer=l1_post.featurizer)
    fusion = build_fusion_calibration(l1_pre=l1_pre, l2_pre=l2_pre, l1_post=l1_post, l2_post=l2_post,
                                      calib_records=calib_recs, profile="enterprise", q_call=s["q_call"])
    wall = round(time.perf_counter() - started, 1)
    if verbose:
        print(f"  seed {seed}: trained in {wall}s; post joint cutoff q95 = {fusion.post_threshold(0.95):.4f}, "
              f"pre joint cutoff q95 = {fusion.pre_threshold(0.95):.4f}")
    return {"l1_pre": l1_pre, "l2_pre": l2_pre, "l1_post": l1_post, "l2_post": l2_post,
            "fusion_calib": fusion, "seed": seed, "wall_time_s": wall}


def save_models(models: dict, out_dir: Path | str, *, overwrite: bool = False) -> dict[str, Path]:
    """Write the five artefacts. Refuses any path outside models/v2/."""
    out_dir = Path(out_dir)
    paths = {key: validate_models_v2_path(out_dir / name) for key, name in FILES.items()}
    existing = [str(p) for p in paths.values() if p.exists()]
    if existing and not overwrite:
        raise FileExistsError(f"Refusing to overwrite {existing}; pass --overwrite to replace them.")
    os.makedirs(out_dir, exist_ok=True)
    for key, path in paths.items():
        if key == "fusion_calib":
            models[key].save(path)
        else:
            models[key].save(str(path))
    return paths


def load_monitor(model_dir: Path | str) -> OnlineMonitor:
    """An OnlineMonitor from the five files in *model_dir* (also used for seeds 1-4)."""
    d = Path(model_dir)
    missing = [str(d / n) for n in FILES.values() if not (d / n).is_file()]
    if missing:
        raise FileNotFoundError(f"Missing model files: {missing}")
    return OnlineMonitor(
        Layer1PreDetector.load(str(d / FILES["l1_pre"])), Layer2PreDetector.load(str(d / FILES["l2_pre"])),
        Layer1Detector.load(str(d / FILES["l1_post"])), Layer2Detector.load(str(d / FILES["l2_post"])),
        FusionCalibration.load(d / FILES["fusion_calib"]))


def package_versions() -> dict[str, str]:
    out = {"python": platform.python_version()}
    for name in ("numpy", "scikit-learn", "scipy", "torch", "joblib"):
        try:
            out[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            out[name] = "not installed"
    return out


def _git_sha() -> str | None:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], stderr=subprocess.DEVNULL, text=True, timeout=5).strip() or None
    except Exception:
        return None


def build_manifest(data: dict, runs: list[dict], paths_by_seed: dict[int, dict[str, Path]]) -> dict:
    return {
        "schema_version": 1,
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_sha": _git_sha(),
        "profile": "enterprise",
        "primary_seed": PRIMARY_SEED,
        "seeds": [r["seed"] for r in runs],
        "seed_policy": "Seed 0 is the only seed the benchmark uses; seeds 1-4 only show variation. No seed is ever selected by score.",
        "settings": SETTINGS,
        "training_data": "simulator benign_train + enterprise train",
        "calibration_data": "simulator benign_calib + enterprise calib",
        "data_counts": data["counts"],
        "data_sha256": data["hashes"],
        "packages": package_versions(),
        "runs": {
            str(r["seed"]): {
                "wall_time_s": r["wall_time_s"],
                "post_joint_cutoff_q95": r["fusion_calib"].post_threshold(0.95),
                "pre_joint_cutoff_q95": r["fusion_calib"].pre_threshold(0.95),
                "files": {key: {"path": str(p).replace("\\", "/"), "sha256": sha256_file(p), "size_bytes": p.stat().st_size}
                          for key, p in paths_by_seed[r["seed"]].items()},
            } for r in runs},
    }


def seed_dir(seed: int, root: Path = ENTERPRISE_DIR) -> Path:
    return root if seed == PRIMARY_SEED else root / "seeds" / str(seed)


def parse_seeds(text: str) -> list[int]:
    seeds = [int(x) for x in text.split(",") if x.strip() != ""]
    if PRIMARY_SEED not in seeds:
        raise SystemExit(f"Seed {PRIMARY_SEED} must be included: it is the one the benchmark uses.")
    if len(set(seeds)) != len(seeds):
        raise SystemExit("Seeds must be distinct.")
    return seeds


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Train the enterprise detectors (models/v2/enterprise/ only).")
    ap.add_argument("--seeds", default=",".join(map(str, DEFAULT_SEEDS)))
    ap.add_argument("--data-dir", default=str(DATA_DIR))
    ap.add_argument("--out-dir", default=str(ENTERPRISE_DIR), help="must be inside models/v2/")
    ap.add_argument("--report-dir", default=str(REPORT_DIR))
    ap.add_argument("--overwrite", action="store_true")
    args = ap.parse_args(argv)

    seeds = parse_seeds(args.seeds)
    root = Path(args.out_dir)
    validate_models_v2_path(root / FILES["l1_pre"])           # refuse early, before any training
    data = load_training_data(Path(args.data_dir))
    n_ent = data["counts"]["enterprise_train_calls"]
    print(f"Training on {len(data['train'])} calls ({n_ent} enterprise), calibrating on {len(data['calib'])} calls.")

    runs, paths_by_seed = [], {}
    for seed in seeds:
        models = train_models(data["train"], data["calib"], seed=seed)
        paths_by_seed[seed] = save_models(models, seed_dir(seed, root), overwrite=args.overwrite)
        runs.append(models)
    manifest = build_manifest(data, runs, paths_by_seed)
    text = json.dumps(manifest, indent=2)
    (root / "MANIFEST.json").write_text(text, encoding="utf-8")
    report_dir = Path(args.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / "MANIFEST.json").write_text(text, encoding="utf-8")
    print(f"Saved {len(runs)} model set(s) under {root}; manifest also in {report_dir / 'MANIFEST.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
