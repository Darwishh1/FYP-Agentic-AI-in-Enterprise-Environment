"""Pre-call Layer 2 detector (LSTM Autoencoder) and non-mutating `peek` scorer (`A1.4`).

Subclasses frozen `detection.lstm_autoencoder.Layer2Detector` and `Layer2Scorer`
without modifying `detection/lstm_autoencoder.py`. Uses `PreSequenceFeaturizer`
with identical architecture (`32 -> 16 -> 32`), window length `8`, `min_calls=4`,
`feature_mode="transition"`, `seed=0`, and `max_epochs=20`.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass

import joblib
import numpy as np

from detection.features_v2 import PreCallFeaturizer
from detection.lstm_autoencoder import (
    LENGTH_BUCKETS,
    Layer2Detector,
    Layer2Scorer,
    _build_torch_model,
    _lock_seeds,
    _require_torch,
    _session_lengths,
    _session_max_finite,
)
from detection.sequences import WindowBatch, build_windows, split_benign_sessions
from detection.sequences_v2 import PreSequenceFeaturizer, PreTransitionSessionState

MODEL_VERSION = 2


@dataclass
class Layer2PreDetector(Layer2Detector):
    """Layer 2 LSTM Autoencoder trained on pre-call sequence features (`MODEL_VERSION = 2`)."""

    def fit(
        self,
        train_records: list,
        calib_records: list,
        *,
        pretrained_featurizer: PreCallFeaturizer | None = None,
    ) -> "Layer2PreDetector":
        if any(getattr(r, "is_attack", False) for r in train_records) or any(
            getattr(r, "is_attack", False) for r in calib_records
        ):
            raise ValueError("Layer 2 pre-call detector trains and calibrates on benign records only.")

        _lock_seeds(self.seed)
        torch, _, DataLoader, TensorDataset = _require_torch()

        learn_recs, val_recs = split_benign_sessions(train_records, train_frac=0.85, seed=self.seed)
        self.seq_featurizer = PreSequenceFeaturizer(mode=self.feature_mode).fit(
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
                step_mse = ((bx - recon) ** 2).mean(dim=-1)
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
                val_win_mse = (val_step_mse * val_mask_f).sum(dim=-1) / val_mask_f.sum(dim=-1).clamp(
                    min=1.0
                )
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
            "stage": "pre_call",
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

    @staticmethod
    def load(path: str) -> "Layer2PreDetector":
        det = joblib.load(path)
        if not isinstance(det, Layer2PreDetector) or det.meta.get("version") != MODEL_VERSION:
            raise ValueError(
                f"{path} is not a v{MODEL_VERSION} Layer2PreDetector; retrain it."
            )
        det._net = None
        return det


class Layer2PreScorer(Layer2Scorer):
    """Online streaming scorer for `Layer2PreDetector` with non-mutating `peek()`."""

    def __init__(self, detector: Layer2PreDetector, max_sessions: int = 10_000):
        super().__init__(detector, max_sessions=max_sessions)
        self.states: dict[str, PreTransitionSessionState] = {}

    @classmethod
    def load(cls, path: str) -> "Layer2PreScorer":
        return cls(Layer2PreDetector.load(path))

    def _score_window(
        self,
        session_id: str,
        vecs: list[np.ndarray],
        record,
    ) -> dict[str, float | bool | None]:
        c = len(vecs)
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
        take = min(c, w)
        win_arr = np.zeros((1, w, dim), dtype=np.float32)
        mask_arr = np.zeros((1, w), dtype=bool)
        win_arr[0, w - take :, :] = np.stack(vecs[-take:], axis=0)
        mask_arr[0, w - take :] = True

        single_batch = WindowBatch(
            windows=win_arr,
            masks=mask_arr,
            eligible=np.array([True], dtype=bool),
            session_ids=[session_id],
            turn_indices=np.array([int(record.turn_index or c)], dtype=int),
            window_has_attack=np.array([bool(getattr(record, "is_attack", False))], dtype=bool),
            step_is_attack=np.array([bool(getattr(record, "is_attack", False))], dtype=bool),
        )
        win_raw, step_raw, _ = self.det.score_batch(single_batch)
        cal = self.det.calibrated(win_raw)
        w_val = float(win_raw[0])
        c_val = float(cal[0])
        s_val = float(step_raw[0])
        return {
            "win_raw": w_val,
            "l2_score": c_val,
            "step_raw": s_val,
            "eligible": True,
            "flagged": bool(w_val > self.det.window_threshold_raw),
        }

    def peek(self, session_id: str, proposed) -> dict[str, float | bool | None]:
        """Score the sliding window including `proposed` without mutating session state."""
        assert isinstance(self.det.seq_featurizer, PreSequenceFeaturizer)
        st = self.states.get(session_id)
        if st is None:
            st = PreTransitionSessionState()
        vec = self.det.seq_featurizer.peek_online(st, proposed)
        existing = list(self.buffers.get(session_id, ()))
        return self._score_window(session_id, existing + [vec], proposed)

    def commit(self, session_id: str, record) -> dict[str, float | bool | None]:
        """Score `record` and commit it to session state and rolling window buffer."""
        assert isinstance(self.det.seq_featurizer, PreSequenceFeaturizer)
        if len(self.states) > self.max_sessions and session_id not in self.states:
            self.states.clear()
            self.buffers.clear()

        st = self.states.setdefault(session_id, PreTransitionSessionState())
        buf = self.buffers.setdefault(session_id, deque(maxlen=self.det.window_size))
        vec = self.det.seq_featurizer.vector_online(st, record)
        buf.append(vec)
        return self._score_window(session_id, list(buf), record)

    def score_record(self, record) -> dict[str, float | bool | None]:
        """Alias for `commit(record.session_id, record)` matching `Layer2Scorer`."""
        return self.commit(record.session_id, record)

    def end_session(self, session_id: str) -> None:
        self.states.pop(session_id, None)
        self.buffers.pop(session_id, None)
