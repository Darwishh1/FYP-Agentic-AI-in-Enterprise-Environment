"""Unit tests for detection/v2_manifest.py safety guards (`A1.5`)."""
from __future__ import annotations

import json

import pytest

from detection.v2_manifest import (
    AUDIT_PATH,
    build_and_write_manifest,
    verify_corpus_hashes,
)


def test_verify_corpus_hashes_passes_against_real_audit():
    verified = verify_corpus_hashes(AUDIT_PATH)
    assert set(verified.keys()) == {
        "logs/benign_train.jsonl",
        "logs/benign_calib.jsonl",
    }
    for entry in verified.values():
        assert entry["matches_audit"] is True
        assert len(entry["sha256"]) == 64


def test_verify_corpus_hashes_fails_loudly_on_mismatch(tmp_path):
    bad_audit = tmp_path / "bad_audit.json"
    bad_audit.write_text(
        json.dumps(
            {
                "source_sha256": {
                    "logs/benign_train.jsonl": "0" * 64,
                    "logs/benign_calib.jsonl": "0" * 64,
                }
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="hash mismatch"):
        verify_corpus_hashes(bad_audit)


def test_build_and_write_manifest_refuses_outside_models_v2(tmp_path):
    with pytest.raises(ValueError, match="models/v2"):
        build_and_write_manifest(
            l1_out="models/layer1_iforest.joblib",
            manifest_out=tmp_path / "MANIFEST.json",
            verbose=False,
        )
    with pytest.raises(ValueError, match="models/v2"):
        build_and_write_manifest(
            l2_out="models/layer2_lstm_ae.joblib",
            manifest_out=tmp_path / "MANIFEST.json",
            verbose=False,
        )
