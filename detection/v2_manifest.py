"""Train v2 pre-call models into `models/v2/` and write `reports/models_v2/MANIFEST.json` (`A1.5`).

    python -m detection.v2_manifest

Verifies training and calibration corpus SHA-256 hashes against
`reports/reconciliation_20261110/audit.json` before training and refuses to
write model artefacts anywhere outside `models/v2/`.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, ".")

from detection.train_v2 import (  # noqa: E402
    DEFAULT_L1_PRE_MODEL,
    DEFAULT_L2_PRE_MODEL,
    train_layer1_pre,
    train_layer2_pre,
    validate_models_v2_path,
)

AUDIT_PATH = Path("reports") / "reconciliation_20261110" / "audit.json"
DEFAULT_MANIFEST_PATH = Path("reports") / "models_v2" / "MANIFEST.json"
TRAINING_CORPORA = (
    "logs/benign_train.jsonl",
    "logs/benign_calib.jsonl",
)


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_corpus_hashes(
    audit_path: str | Path = AUDIT_PATH,
    corpora: tuple[str, ...] = TRAINING_CORPORA,
) -> dict[str, dict[str, object]]:
    """Verify each training/calibration corpus matches `audit.json` SHA-256.

    Raises RuntimeError loudly if any corpus is missing or mismatched.
    """
    audit_file = Path(audit_path)
    if not audit_file.exists():
        raise RuntimeError(f"Frozen audit manifest missing: {audit_file}")
    audit = json.loads(audit_file.read_text(encoding="utf-8"))
    expected_map: dict[str, str] = audit.get("source_sha256", {})

    verified: dict[str, dict[str, object]] = {}
    for rel in corpora:
        if rel not in expected_map:
            raise RuntimeError(f"Corpus {rel!r} missing from {audit_file}['source_sha256']")
        p = Path(rel)
        if not p.exists():
            raise RuntimeError(f"Corpus file missing: {p}")
        actual = sha256_file(p)
        expected = expected_map[rel]
        if actual != expected:
            raise RuntimeError(
                f"Frozen corpus hash mismatch for {rel}: actual={actual}, audit={expected}"
            )
        verified[rel] = {
            "sha256": actual,
            "size_bytes": p.stat().st_size,
            "matches_audit": True,
        }
    return verified


def _git_sha_full() -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        return out or None
    except Exception:
        return None


def build_and_write_manifest(
    *,
    l1_out: str | Path = DEFAULT_L1_PRE_MODEL,
    l2_out: str | Path = DEFAULT_L2_PRE_MODEL,
    manifest_out: str | Path = DEFAULT_MANIFEST_PATH,
    audit_path: str | Path = AUDIT_PATH,
    seed: int = 0,
    q_call: float = 0.99,
    q_session: float = 0.95,
    window_size: int = 8,
    min_calls: int = 4,
    feature_mode: str = "transition",
    max_epochs: int = 20,
    verbose: bool = True,
) -> dict:
    # 1. Safety guards: verify frozen corpora and output destinations first
    corpora_info = verify_corpus_hashes(audit_path=audit_path)
    l1_path = validate_models_v2_path(l1_out)
    l2_path = validate_models_v2_path(l2_out)

    os.makedirs(l1_path.parent, exist_ok=True)
    os.makedirs(l2_path.parent, exist_ok=True)

    # 2. Train Layer 1 pre-call detector
    t0 = time.perf_counter()
    l1_det = train_layer1_pre(
        seed=seed,
        q_call=q_call,
        q_session=q_session,
        verbose=verbose,
    )
    l1_wall = round(time.perf_counter() - t0, 3)
    l1_det.save(str(l1_path))

    # 3. Train Layer 2 pre-call detector (sharing the exact PreCallFeaturizer from L1)
    t1 = time.perf_counter()
    l2_det = train_layer2_pre(
        seed=seed,
        window_size=window_size,
        min_calls=min_calls,
        feature_mode=feature_mode,
        q_call=q_call,
        q_session=q_session,
        max_epochs=max_epochs,
        pretrained_featurizer=l1_det.featurizer,
        verbose=verbose,
    )
    l2_wall = round(time.perf_counter() - t1, 3)
    l2_det.save(str(l2_path))

    rel_l1 = l1_path.relative_to(Path.cwd().resolve()).as_posix()
    rel_l2 = l2_path.relative_to(Path.cwd().resolve()).as_posix()

    manifest = {
        "schema_version": 1,
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_sha": _git_sha_full(),
        "decision_record": "reports/decisions/0004-precall-split.md",
        "audit_reference": Path(audit_path).as_posix(),
        "corpora": corpora_info,
        "models": {
            "layer1_pre": {
                "path": rel_l1,
                "sha256": sha256_file(l1_path),
                "size_bytes": l1_path.stat().st_size,
                "model_version": l1_det.meta.get("version"),
                "seed": seed,
                "n_estimators": l1_det.n_estimators,
                "max_samples": l1_det.max_samples,
                "q_call": q_call,
                "q_session": q_session,
                "call_threshold_raw": round(float(l1_det.call_threshold_raw), 6),
                "session_threshold_raw": round(float(l1_det.session_threshold_raw), 6),
                "wall_time_s": l1_wall,
                "meta": l1_det.meta,
            },
            "layer2_pre": {
                "path": rel_l2,
                "sha256": sha256_file(l2_path),
                "size_bytes": l2_path.stat().st_size,
                "model_version": l2_det.meta.get("version"),
                "seed": seed,
                "window_size": window_size,
                "min_calls": min_calls,
                "feature_mode": feature_mode,
                "hidden_dim": l2_det.hidden_dim,
                "latent_dim": l2_det.latent_dim,
                "max_epochs": max_epochs,
                "epochs_ran": l2_det.meta.get("epochs_ran"),
                "best_epoch": l2_det.meta.get("best_epoch"),
                "best_val_mse": l2_det.meta.get("best_val_mse"),
                "q_call": q_call,
                "q_session": q_session,
                "window_threshold_raw": round(float(l2_det.window_threshold_raw), 6),
                "session_threshold_raw": round(float(l2_det.session_threshold_raw), 6),
                "wall_time_s": l2_wall,
                "meta": l2_det.meta,
            },
        },
    }

    mpath = Path(manifest_out)
    os.makedirs(mpath.parent, exist_ok=True)
    mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if verbose:
        print(f"Wrote v2 model manifest -> {mpath}")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Train v2 pre-call models into models/v2/ and write MANIFEST.json."
    )
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--max-epochs", type=int, default=20)
    ap.add_argument("--l1-out", default=DEFAULT_L1_PRE_MODEL)
    ap.add_argument("--l2-out", default=DEFAULT_L2_PRE_MODEL)
    ap.add_argument("--manifest-out", default=str(DEFAULT_MANIFEST_PATH))
    args = ap.parse_args(argv)

    build_and_write_manifest(
        l1_out=args.l1_out,
        l2_out=args.l2_out,
        manifest_out=args.manifest_out,
        seed=args.seed,
        max_epochs=args.max_epochs,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
