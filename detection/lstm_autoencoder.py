"""Layer 2: Sliding-Window Sequence Anomaly Detector (LSTM Autoencoder) and Controls.

Implements the locked specification in `reports/decisions/0002-layer2-design-decisions.md`:
  - Malhotra et al. (2016) LSTM Encoder-Decoder (`32 -> 16 -> 32`) trained strictly
    on benign windows (85% learning sessions, 15% early-stopping validation sessions).
  - Dual causal scoring at turn t (`D3`, `D9`):
      * `win_raw`:  masked mean reconstruction MSE across valid steps in the window
                    (raises session alarms; `np.nan` when session call count < `min_calls`).
      * `step_raw`: reconstruction MSE at the current step t (for call attribution).
  - ECDF calibration on `benign_calib` (`q_call = 0.99`, `q_session = 0.95`) over
    eligible sessions (`>= min_calls`), plus pre-declared length-bucket thresholds (`D11`).
  - Controlled baselines (`D3`):
      * `UnorderedWindowBaseline`: collapses the window to its masked mean vector
        (destroying step order) and measures reconstruction MSE through a 16-D bottleneck.
      * Shuffled-order evaluation (`score_shuffled_records` and `score_shuffled_windows`).
  - `Layer2Scorer` (`D18`): online call-by-call streaming wrapper guaranteed to produce
    the exact same scores as batch `score_records()`.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
import random
from typing import Any

import joblib
import numpy as np

from detection.features import Featurizer
from detection.sequences import (
    SequenceFeaturizer,
    TransitionSessionState,
    WindowBatch,
    build_windows,
    shuffle_session_records,
    shuffle_window_steps,
    split_benign_sessions,
)

MODEL_VERSION = 1
LENGTH_BUCKETS = (
    ("1-10", 1, 10),
    ("11-25", 11, 25),
    ("26+", 26, 10**9),
)


def _require_torch():
    try:
        import torch
        import torch.nn as nn
        from torch.utils.data import DataLoader, TensorDataset
        return torch, nn, DataLoader, TensorDataset
    except ImportError as exc:
        raise RuntimeError(
            "PyTorch is required for Layer 2 LSTM Autoencoder. "
            "Install it via: pip install -r requirements-layer2.txt"
        ) from exc


def _lock_seeds(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch, _, _, _ = _require_torch()
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    try:
        torch.use_deterministic_algorithms(True)
    except Exception:
        pass


def _build_torch_model(input_dim: int, window_size: int, hidden_dim: int = 32, latent_dim: int = 16):
    torch, nn, _, _ = _require_torch()

    class _LSTMAutoencoderNet(nn.Module):
        """Causal-window LSTM Encoder-Decoder (input_dim -> 32 -> 16 -> 32 -> input_dim)."""

        def __init__(self):
            super().__init__()
            self.input_dim = input_dim
            self.window_size = window_size
            self.hidden_dim = hidden_dim
            self.latent_dim = latent_dim

            self.encoder_lstm = nn.LSTM(
                input_size=input_dim,
                hidden_size=hidden_dim,
                num_layers=1,
                batch_first=True,
            )
            self.to_latent = nn.Sequential(
                nn.Linear(hidden_dim, latent_dim),
                nn.Tanh(),
            )
            # Decoder receives the 16-D latent bottleneck plus a step-position one-hot
            # so it can reconstruct each ordered slot 0..W-1 from the compressed state.
            self.decoder_lstm = nn.LSTM(
                input_size=latent_dim + window_size,
                hidden_size=hidden_dim,
                num_layers=1,
                batch_first=True,
            )
            self.to_output = nn.Linear(hidden_dim, input_dim)
            self.register_buffer(
                "pos_eye",
                torch.eye(window_size, dtype=torch.float32),
                persistent=False,
            )

        def forward(self, x, mask):
            # Zero out left-padded slots before encoding
            m = mask.unsqueeze(-1).float()
            x_masked = x * m
            _, (h_n, _) = self.encoder_lstm(x_masked)
            z = self.to_latent(h_n[-1])  # (B, latent_dim)
            z_rep = z.unsqueeze(1).expand(-1, self.window_size, -1)
            pos = self.pos_eye.unsqueeze(0).expand(x.size(0), -1, -1)
            dec_in = torch.cat([z_rep, pos], dim=-1)
            dec_out, _ = self.decoder_lstm(dec_in)
            recon = self.to_output(dec_out)
            return recon

    return _LSTMAutoencoderNet()


def _bucket_name(length: int) -> str:
    for name, lo, hi in LENGTH_BUCKETS:
        if lo <= length <= hi:
            return name
    return "26+"


def _session_lengths(records: list) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for r in records:
        counts[r.session_id] += 1
    return dict(counts)


def _session_max_finite(records: list, win_raw: np.ndarray) -> dict[str, float]:
    """Per-session maximum over finite (eligible) window scores only.

    Sessions with zero eligible windows (< min_calls) are excluded from the
    returned dict so they are never silently assigned 0.0 ('normal') (`D4`).
    """
    out: dict[str, float] = {}
    for r, val in zip(records, win_raw):
        if np.isfinite(val):
            sid = r.session_id
            prev = out.get(sid, -np.inf)
            if float(val) > prev:
                out[sid] = float(val)
    return out


@dataclass
class Layer2Detector:
    """Layer 2 LSTM Autoencoder detector (`D1`–`D18`)."""

    window_size: int = 8
    min_calls: int = 4
    feature_mode: str = "transition"
    hidden_dim: int = 32
    latent_dim: int = 16
    batch_size: int = 128
    max_epochs: int = 20
    patience: int = 3
    lr: float = 1e-3
    seed: int = 0
    q_call: float = 0.99
    q_session: float = 0.95

    seq_featurizer: SequenceFeaturizer | None = None
    state_dict_numpy: dict[str, np.ndarray] | None = None
    calib_win: np.ndarray | None = None
    calib_step: np.ndarray | None = None
    calib_session_max: np.ndarray | None = None
    window_threshold_raw: float | None = None
    step_threshold_raw: float | None = None
    session_threshold_raw: float | None = None
    length_thresholds_raw: dict[str, float] = field(default_factory=dict)
    training_history: list[dict[str, float]] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    _net: Any = field(default=None, init=False, repr=False)

    def _ensure_net(self):
        if self._net is not None:
            return self._net
        if self.seq_featurizer is None or self.state_dict_numpy is None:
            raise RuntimeError("Layer2Detector is not fitted.")
        torch, _, _, _ = _require_torch()
        net = _build_torch_model(
            input_dim=self.seq_featurizer.input_dim,
            window_size=self.window_size,
            hidden_dim=self.hidden_dim,
            latent_dim=self.latent_dim,
        )
        sd = {k: torch.from_numpy(np.asarray(v, dtype=np.float32)) for k, v in self.state_dict_numpy.items()}
        net.load_state_dict(sd, strict=True)
        net.eval()
        self._net = net
        return net

    def fit(
        self,
        train_records: list,
        calib_records: list,
        *,
        pretrained_featurizer: Featurizer | None = None,
    ) -> "Layer2Detector":
        if any(getattr(r, "is_attack", False) for r in train_records) or any(
            getattr(r, "is_attack", False) for r in calib_records
        ):
            raise ValueError("Layer 2 trains and calibrates on benign records only.")

        _lock_seeds(self.seed)
        torch, _, DataLoader, TensorDataset = _require_torch()

        learn_recs, val_recs = split_benign_sessions(train_records, train_frac=0.85, seed=self.seed)
        self.seq_featurizer = SequenceFeaturizer(mode=self.feature_mode).fit(
            learn_recs,
            pretrained_featurizer=pretrained_featurizer,
            seed=self.seed,
        )

        X_learn = self.seq_featurizer.transform(learn_recs, use_cross_fit=True, seed=self.seed)
        X_val = self.seq_featurizer.transform(val_recs, use_cross_fit=False)

        b_learn = build_windows(learn_recs, X_learn, self.window_size, self.min_calls)
        b_val = build_windows(val_recs, X_val, self.window_size, self.min_calls)

        w_learn = b_learn.windows[b_learn.eligible]
        m_learn = b_learn.masks[b_learn.eligible]
        w_val = b_val.windows[b_val.eligible]
        m_val = b_val.masks[b_val.eligible]

        if len(w_learn) == 0 or len(w_val) == 0:
            raise ValueError("No eligible windows (>= min_calls) found in training/validation split.")

        net = _build_torch_model(
            input_dim=self.seq_featurizer.input_dim,
            window_size=self.window_size,
            hidden_dim=self.hidden_dim,
            latent_dim=self.latent_dim,
        )
        optimizer = torch.optim.Adam(net.parameters(), lr=self.lr)

        gen = torch.Generator()
        gen.manual_seed(self.seed)
        train_ds = TensorDataset(torch.from_numpy(w_learn), torch.from_numpy(m_learn))
        train_loader = DataLoader(
            train_ds,
            batch_size=min(self.batch_size, len(w_learn)),
            shuffle=True,
            generator=gen,
        )
        t_w_val = torch.from_numpy(w_val)
        t_m_val = torch.from_numpy(m_val)

        best_val_loss = float("inf")
        best_epoch = 0
        best_state: dict[str, np.ndarray] | None = None
        bad_epochs = 0
        self.training_history = []

        for epoch in range(1, self.max_epochs + 1):
            net.train()
            epoch_loss_sum = 0.0
            epoch_count = 0
            for bx, bm in train_loader:
                optimizer.zero_grad()
                recon = net(bx, bm)
                step_mse = ((bx - recon) ** 2).mean(dim=-1)  # (B, W)
                mask_f = bm.float()
                win_mse = (step_mse * mask_f).sum(dim=-1) / mask_f.sum(dim=-1).clamp(min=1.0)
                loss = win_mse.mean()
                loss.backward()
                optimizer.step()
                epoch_loss_sum += float(win_mse.sum().item())
                epoch_count += len(bx)

            net.eval()
            with torch.no_grad():
                val_recon = net(t_w_val, t_m_val)
                val_step_mse = ((t_w_val - val_recon) ** 2).mean(dim=-1)
                val_mask_f = t_m_val.float()
                val_win_mse = (val_step_mse * val_mask_f).sum(dim=-1) / val_mask_f.sum(dim=-1).clamp(min=1.0)
                val_loss = float(val_win_mse.mean().item())

            train_loss = epoch_loss_sum / max(epoch_count, 1)
            self.training_history.append(
                {"epoch": epoch, "train_mse": round(train_loss, 6), "val_mse": round(val_loss, 6)}
            )

            if val_loss < best_val_loss - 1e-6:
                best_val_loss = val_loss
                best_epoch = epoch
                best_state = {k: v.detach().cpu().numpy().copy() for k, v in net.state_dict().items()}
                bad_epochs = 0
            else:
                bad_epochs += 1
                if bad_epochs >= self.patience:
                    break

        assert best_state is not None
        self.state_dict_numpy = best_state
        self._net = None
        self._ensure_net()

        # Calibrate on benign_calib (`D4`, `D11`, `D17`)
        win_cal, step_cal = self.raw_scores(calib_records)
        finite_win = win_cal[np.isfinite(win_cal)]
        finite_step = step_cal[np.isfinite(step_cal)]
        if len(finite_win) == 0:
            raise ValueError("No eligible windows in calib_records for calibration.")

        self.calib_win = np.sort(finite_win)
        self.calib_step = np.sort(finite_step)
        self.window_threshold_raw = float(np.quantile(self.calib_win, self.q_call))
        self.step_threshold_raw = float(np.quantile(self.calib_step, self.q_call))

        sess_max = _session_max_finite(calib_records, win_cal)
        self.calib_session_max = np.sort(np.array(list(sess_max.values()), dtype=float))
        self.session_threshold_raw = float(np.quantile(self.calib_session_max, self.q_session))

        calib_lengths = _session_lengths(calib_records)
        self.length_thresholds_raw = {}
        for bname, lo, hi in LENGTH_BUCKETS:
            vals = [v for s, v in sess_max.items() if lo <= calib_lengths.get(s, 0) <= hi]
            self.length_thresholds_raw[bname] = (
                float(np.quantile(vals, self.q_session)) if len(vals) >= 5 else self.session_threshold_raw
            )

        total_calib_sessions = len({r.session_id for r in calib_records})
        self.meta = {
            "version": MODEL_VERSION,
            "window_size": self.window_size,
            "min_calls": self.min_calls,
            "feature_mode": self.feature_mode,
            "input_dim": self.seq_featurizer.input_dim,
            "features": list(self.seq_featurizer.feature_names),
            "hidden_dim": self.hidden_dim,
            "latent_dim": self.latent_dim,
            "seed": self.seed,
            "best_epoch": best_epoch,
            "best_val_mse": round(best_val_loss, 6),
            "epochs_ran": len(self.training_history),
            "n_train_calls": len(train_records),
            "n_learn_sessions": len({r.session_id for r in learn_recs}),
            "n_val_sessions": len({r.session_id for r in val_recs}),
            "n_learn_windows": int(len(w_learn)),
            "n_val_windows": int(len(w_val)),
            "n_calib_calls": len(calib_records),
            "n_calib_sessions_total": total_calib_sessions,
            "n_calib_sessions_eligible": len(sess_max),
            "calib_session_coverage": round(len(sess_max) / max(total_calib_sessions, 1), 4),
        }
        return self

    def score_batch(self, batch: WindowBatch) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return `(win_raw, step_raw, per_step_mse_matrix)` for a `WindowBatch`.

        Uneligible turns (`< min_calls`) receive `np.nan` in `win_raw` and `step_raw`.
        """
        torch, _, _, _ = _require_torch()
        net = self._ensure_net()
        n = len(batch.windows)
        win_raw = np.full(n, np.nan, dtype=float)
        step_raw = np.full(n, np.nan, dtype=float)
        all_step_mse = np.full((n, self.window_size), np.nan, dtype=float)

        idx = np.flatnonzero(batch.eligible)
        if len(idx) == 0:
            return win_raw, step_raw, all_step_mse

        with torch.no_grad():
            bx = torch.from_numpy(batch.windows[idx])
            bm = torch.from_numpy(batch.masks[idx])
            recon = net(bx, bm)
            step_mse = ((bx - recon) ** 2).mean(dim=-1).cpu().numpy()  # (M, W)

        mask_f = batch.masks[idx].astype(float)
        w_mse = (step_mse * mask_f).sum(axis=-1) / np.maximum(mask_f.sum(axis=-1), 1.0)
        s_mse = step_mse[:, -1]

        win_raw[idx] = w_mse
        step_raw[idx] = s_mse
        all_step_mse[idx] = step_mse
        return win_raw, step_raw, all_step_mse

    def raw_scores(self, records: list) -> tuple[np.ndarray, np.ndarray]:
        """Return `(win_raw, step_raw)` for `records` (`np.nan` where `< min_calls`)."""
        if self.seq_featurizer is None:
            raise RuntimeError("Layer2Detector is not fitted.")
        X = self.seq_featurizer.transform(records)
        batch = build_windows(records, X, self.window_size, self.min_calls)
        win_raw, step_raw, _ = self.score_batch(batch)
        return win_raw, step_raw

    def calibrated(self, win_raw: np.ndarray) -> np.ndarray:
        """Map raw window MSE to [0, 1] via calibration ECDF (`np.nan` preserved)."""
        out = np.full(len(win_raw), np.nan, dtype=float)
        valid = np.isfinite(win_raw)
        if np.any(valid):
            out[valid] = (
                np.searchsorted(self.calib_win, win_raw[valid], side="right") / len(self.calib_win)
            )
        return out

    def calibrated_session_scores(self, records: list, win_raw: np.ndarray) -> dict[str, float]:
        """Map each eligible session's max window MSE to [0, 1] via `calib_session_max` ECDF."""
        sess_max = _session_max_finite(records, win_raw)
        if self.calib_session_max is None or len(self.calib_session_max) == 0:
            raise RuntimeError("Layer2Detector session calibration missing.")
        return {
            s: float(np.searchsorted(self.calib_session_max, m, side="right") / len(self.calib_session_max))
            for s, m in sess_max.items()
        }

    def score_records(self, records: list) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return `(win_raw, win_calibrated, step_raw)` for `records`."""
        win_raw, step_raw = self.raw_scores(records)
        return win_raw, self.calibrated(win_raw), step_raw

    def flag_windows(self, win_raw: np.ndarray) -> np.ndarray:
        """Boolean array: True where `win_raw` is finite and exceeds `window_threshold_raw`."""
        return np.isfinite(win_raw) & (win_raw > self.window_threshold_raw)

    def flag_sessions(self, records: list, win_raw: np.ndarray) -> dict[str, bool]:
        """Flag eligible sessions (`>= min_calls`) whose max window MSE > `session_threshold_raw`."""
        return {
            s: (m > self.session_threshold_raw)
            for s, m in _session_max_finite(records, win_raw).items()
        }

    def flag_sessions_by_length(self, records: list, win_raw: np.ndarray) -> dict[str, bool]:
        """Pre-declared length-conditioned session flag variant (`D11`)."""
        lengths = _session_lengths(records)
        out: dict[str, bool] = {}
        for s, m in _session_max_finite(records, win_raw).items():
            bname = _bucket_name(lengths.get(s, 0))
            thresh = self.length_thresholds_raw.get(bname, self.session_threshold_raw)
            out[s] = bool(m > thresh)
        return out

    def score_shuffled_records(self, records: list, seed: int = 0) -> tuple[np.ndarray, np.ndarray]:
        """Shuffle raw calls within each session before featurization (`D3`, `D15`)."""
        shuf_recs = shuffle_session_records(records, seed=seed)
        return self.raw_scores(shuf_recs)

    def score_shuffled_windows(self, records: list, seed: int = 0) -> tuple[np.ndarray, np.ndarray]:
        """Shuffle valid step positions inside each already-built window tensor (`D3`)."""
        assert self.seq_featurizer is not None
        X = self.seq_featurizer.transform(records)
        batch = build_windows(records, X, self.window_size, self.min_calls)
        shuf_batch = shuffle_window_steps(batch, seed=seed)
        win_raw, step_raw, _ = self.score_batch(shuf_batch)
        return win_raw, step_raw

    def save(self, path: str) -> None:
        self._net = None
        joblib.dump(self, path)

    @staticmethod
    def load(path: str) -> "Layer2Detector":
        det = joblib.load(path)
        if not isinstance(det, Layer2Detector) or det.meta.get("version") != MODEL_VERSION:
            raise ValueError(f"{path} is not a v{MODEL_VERSION} Layer2Detector; retrain it.")
        det._net = None
        return det


@dataclass
class UnorderedWindowBaseline:
    """Controlled baseline (`D3`): averages the valid steps in each window (ignoring order)
    and measures reconstruction MSE through a 16-D linear bottleneck fitted on the 85%
    benign learning windows, calibrated identically on `benign_calib`.
    """

    window_size: int = 8
    min_calls: int = 4
    feature_mode: str = "transition"
    latent_dim: int = 16
    seed: int = 0
    q_call: float = 0.99
    q_session: float = 0.95

    seq_featurizer: SequenceFeaturizer | None = None
    mean_vec: np.ndarray | None = None
    components: np.ndarray | None = None
    calib_win: np.ndarray | None = None
    window_threshold_raw: float | None = None
    session_threshold_raw: float | None = None

    def fit(
        self,
        train_records: list,
        calib_records: list,
        *,
        seq_featurizer: SequenceFeaturizer | None = None,
    ) -> "UnorderedWindowBaseline":
        if any(getattr(r, "is_attack", False) for r in train_records) or any(
            getattr(r, "is_attack", False) for r in calib_records
        ):
            raise ValueError("UnorderedWindowBaseline trains and calibrates on benign records only.")
        learn_recs, _ = split_benign_sessions(train_records, train_frac=0.85, seed=self.seed)
        self.seq_featurizer = (
            seq_featurizer
            if seq_featurizer is not None
            else SequenceFeaturizer(mode=self.feature_mode).fit(learn_recs, seed=self.seed)
        )
        X_learn = self.seq_featurizer.transform(learn_recs, use_cross_fit=True, seed=self.seed)
        b_learn = build_windows(learn_recs, X_learn, self.window_size, self.min_calls)
        pooled = self._pool(b_learn)[b_learn.eligible]

        self.mean_vec = pooled.mean(axis=0)
        centered = pooled - self.mean_vec
        _, _, vt = np.linalg.svd(centered, full_matrices=False)
        k = min(self.latent_dim, vt.shape[0], max(1, vt.shape[1] - 1))
        self.components = vt[:k]  # (k, D)

        win_cal = self.raw_scores(calib_records)
        finite_cal = win_cal[np.isfinite(win_cal)]
        self.calib_win = np.sort(finite_cal)
        self.window_threshold_raw = float(np.quantile(self.calib_win, self.q_call))
        sess_max = _session_max_finite(calib_records, win_cal)
        self.session_threshold_raw = float(np.quantile(list(sess_max.values()), self.q_session))
        return self

    @staticmethod
    def _pool(batch: WindowBatch) -> np.ndarray:
        mask_f = batch.masks.astype(np.float32)[:, :, None]
        denom = np.maximum(mask_f.sum(axis=1), 1.0)
        return (batch.windows * mask_f).sum(axis=1) / denom

    def raw_scores(self, records: list) -> np.ndarray:
        assert self.seq_featurizer is not None and self.mean_vec is not None and self.components is not None
        X = self.seq_featurizer.transform(records)
        batch = build_windows(records, X, self.window_size, self.min_calls)
        out = np.full(len(records), np.nan, dtype=float)
        idx = np.flatnonzero(batch.eligible)
        if len(idx) == 0:
            return out
        pooled = self._pool(batch)[idx]
        centered = pooled - self.mean_vec
        recon = (centered @ self.components.T) @ self.components + self.mean_vec
        out[idx] = ((pooled - recon) ** 2).mean(axis=-1)
        return out

    def flag_sessions(self, records: list, win_raw: np.ndarray) -> dict[str, bool]:
        return {
            s: (m > self.session_threshold_raw)
            for s, m in _session_max_finite(records, win_raw).items()
        }


class Layer2Scorer:
    """Online call-by-call streaming wrapper for Layer 2 (`D18`).

    Maintains per-session `TransitionSessionState` and a rolling deque of up to `W`
    standardized call vectors. Guaranteed to match batch `Layer2Detector.score_records`
    on every call of every session.
    """

    def __init__(self, detector: Layer2Detector, max_sessions: int = 10_000):
        self.det = detector
        self.max_sessions = max_sessions
        self.states: dict[str, TransitionSessionState] = {}
        self.buffers: dict[str, deque] = {}

    @classmethod
    def load(cls, path: str) -> "Layer2Scorer":
        return cls(Layer2Detector.load(path))

    def score_record(self, record) -> dict[str, float | bool | None]:
        """Update session state with `record` and return online Layer 2 scores.

        Returns:
          {
            "win_raw": float | None,
            "l2_score": float | None,    # calibrated window score in [0, 1]
            "step_raw": float | None,
            "eligible": bool,
            "flagged": bool,
          }
        """
        assert self.det.seq_featurizer is not None
        if len(self.states) > self.max_sessions:
            self.states.clear()
            self.buffers.clear()

        sid = record.session_id
        st = self.states.setdefault(sid, TransitionSessionState())
        buf = self.buffers.setdefault(sid, deque(maxlen=self.det.window_size))

        vec = self.det.seq_featurizer.vector_online(st, record)
        buf.append(vec)
        c = len(buf)
        if c < self.det.min_calls:
            return {
                "win_raw": None,
                "l2_score": None,
                "step_raw": None,
                "eligible": False,
                "flagged": False,
            }

        w = self.det.window_size
        dim = self.det.seq_featurizer.input_dim
        win_arr = np.zeros((1, w, dim), dtype=np.float32)
        mask_arr = np.zeros((1, w), dtype=bool)
        win_arr[0, w - c :, :] = np.stack(list(buf), axis=0)
        mask_arr[0, w - c :] = True

        single_batch = WindowBatch(
            windows=win_arr,
            masks=mask_arr,
            eligible=np.array([True], dtype=bool),
            session_ids=[sid],
            turn_indices=np.array([int(record.turn_index or c)], dtype=int),
            window_has_attack=np.array([bool(getattr(record, "is_attack", False))], dtype=bool),
            step_is_attack=np.array([bool(getattr(record, "is_attack", False))], dtype=bool),
        )
        win_raw, step_raw, _ = self.det.score_batch(single_batch)
        cal = self.det.calibrated(win_raw)
        w_val = float(win_raw[0])
        c_val = round(float(cal[0]), 4)
        s_val = float(step_raw[0])
        return {
            "win_raw": w_val,
            "l2_score": c_val,
            "step_raw": s_val,
            "eligible": True,
            "flagged": bool(w_val > self.det.window_threshold_raw),
        }
