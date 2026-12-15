"""Environment pin and saved-model version compatibility checks (T1.2)."""
from __future__ import annotations

from importlib import metadata
from pathlib import Path
import re
import warnings

import joblib
import pytest
import sklearn

ROOT = Path(__file__).resolve().parent.parent
_PIN_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s#]+)")

MODEL_PATHS = (
    ROOT / "models" / "layer1_iforest.joblib",
    ROOT / "models" / "v2" / "layer1_pre_iforest.joblib",
    ROOT / "models" / "layer2_lstm_ae.joblib",
    ROOT / "models" / "v2" / "layer2_pre_lstm_ae.joblib",
    ROOT / "models" / "v2" / "fusion_calib_simulator.joblib",
)


def _parse_pins(path: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        m = _PIN_RE.match(line)
        if m:
            pins[m.group(1).lower()] = m.group(2)
    return pins


def assert_installed_matches_expected(
    pkg: str,
    installed: str | None,
    expected: str,
    *,
    reason: str = "",
) -> None:
    if installed == expected:
        return
    ctx = f" ({reason})" if reason else ""
    raise AssertionError(
        f"Package {pkg!r} version mismatch{ctx}: installed {installed!r}, expected {expected!r}. "
        f"Fix with: pip install {pkg}=={expected} "
        f"(or pip install -r requirements.txt -r requirements-layer2.txt)"
    )


def test_version_mismatch_helper_reports_fix_command():
    with pytest.raises(AssertionError) as exc_info:
        assert_installed_matches_expected(
            "scikit-learn", "1.10.0", "1.9.1", reason="saved model models/layer1_iforest.joblib"
        )
    msg = str(exc_info.value)
    assert "scikit-learn" in msg
    assert "1.10.0" in msg
    assert "1.9.1" in msg
    assert "pip install scikit-learn==1.9.1" in msg


def test_installed_ml_packages_match_pinned_requirements():
    pins = {**_parse_pins(ROOT / "requirements.txt"), **_parse_pins(ROOT / "requirements-layer2.txt")}
    for pkg in ("scikit-learn", "numpy", "joblib", "scipy", "torch"):
        assert pkg in pins, f"{pkg} must be pinned with == in requirements*.txt"
        installed = metadata.version(pkg)
        assert_installed_matches_expected(pkg, installed, pins[pkg], reason="requirements pin")


def test_saved_models_load_without_version_warnings_and_match_sklearn():
    for path in MODEL_PATHS:
        if not path.is_file():
            pytest.skip(f"Saved model not present: {path}")
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            obj = joblib.load(path)
        version_warnings = [
            w for w in caught if "InconsistentVersionWarning" in type(w.message).__name__
        ]
        assert not version_warnings, (
            f"Version warning loading {path}: {[str(w.message) for w in version_warnings]}. "
            f"Fix with: pip install -r requirements.txt -r requirements-layer2.txt"
        )
        forest = getattr(obj, "forest", None)
        if forest is not None:
            built_with = forest.__getstate__().get("_sklearn_version")
            assert_installed_matches_expected(
                "scikit-learn",
                sklearn.__version__,
                str(built_with),
                reason=f"saved model {path.relative_to(ROOT)}",
            )
