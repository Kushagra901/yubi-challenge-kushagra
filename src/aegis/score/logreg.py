"""Pure-NumPy sparse one-vs-rest logistic regression with Adam, L2, and PAV calibration."""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import numpy as np

from aegis.gen.labels import GeneratedCall
from aegis.schema import CallRecord
from aegis.score.features import NUM_BUCKETS, extract_features
from aegis.score.isotonic import IsotonicCalibrator

SCORED_POLICIES: Final[tuple[str, ...]] = (
    "P02",
    "P07",
    "P08",
    "P09",
    "P10",
    "P12",
    "P13",
    "P16",
)


def _sigmoid(z: float) -> float:
    if z >= 0.0:
        ez = math.exp(-z)
        return 1.0 / (1.0 + ez)
    ez = math.exp(z)
    return ez / (1.0 + ez)


@dataclass(frozen=True, slots=True)
class BinaryLogRegModel:
    """Single-policy sparse linear weights, bias, and isotonic probability calibrator."""

    policy_id: str
    weights: np.ndarray  # shape (NUM_BUCKETS,), float32
    bias: float
    calibrator: IsotonicCalibrator

    def raw_score(self, feats: dict[int, float]) -> float:
        z = self.bias
        w = self.weights
        for idx, val in feats.items():
            z += float(w[idx]) * val
        return _sigmoid(z)

    def predict_proba(self, feats: dict[int, float]) -> float:
        raw = self.raw_score(feats)
        iso = self.calibrator.predict_one(raw)
        # Convex blend preserves monotonicity while avoiding degenerate {0, 1} PAV step collapse.
        return max(0.0, min(1.0, 0.30 * raw + 0.70 * iso))


def _fit_binary_adam(
    *,
    policy_id: str,
    train_feats: list[dict[int, float]],
    train_y: list[int],
    val_feats: list[dict[int, float]],
    val_y: list[int],
    seed: int,
    epochs: int = 24,
    lr: float = 0.06,
    l2: float = 7e-4,
) -> BinaryLogRegModel:
    rng = np.random.default_rng(seed)
    w = np.zeros(NUM_BUCKETS, dtype=np.float64)
    m = np.zeros(NUM_BUCKETS, dtype=np.float64)
    v = np.zeros(NUM_BUCKETS, dtype=np.float64)
    bias = 0.0
    m_b = 0.0
    v_b = 0.0

    # Pre-pack sparse dicts as contiguous NumPy index/value arrays for C-speed dot products.
    tr_arrays = [
        (
            np.fromiter(f.keys(), dtype=np.int64, count=len(f)),
            np.fromiter(f.values(), dtype=np.float64, count=len(f)),
        )
        for f in train_feats
    ]
    va_arrays = [
        (
            np.fromiter(f.keys(), dtype=np.int64, count=len(f)),
            np.fromiter(f.values(), dtype=np.float64, count=len(f)),
        )
        for f in val_feats
    ]

    n_samples = len(train_feats)
    n_pos = max(1, sum(train_y))
    n_neg = max(1, n_samples - n_pos)
    pos_weight = min(15.0, float(n_neg) / float(n_pos))

    best_loss = float("inf")
    best_w = w.copy()
    best_b = bias
    step_t = 0
    beta1, beta2, eps = 0.9, 0.999, 1e-8

    order = np.arange(n_samples)
    batch_size = 32
    for _epoch in range(epochs):
        rng.shuffle(order)
        for start in range(0, n_samples, batch_size):
            batch_ids = order[start : start + batch_size]
            if len(batch_ids) == 0:
                continue
            step_t += 1
            grad_acc: dict[int, float] = {}
            grad_b = 0.0
            for idx_int in batch_ids:
                i = int(idx_int)
                cols_i, vals_i = tr_arrays[i]
                y = train_y[i]
                z = bias + (float(np.dot(w[cols_i], vals_i)) if len(cols_i) else 0.0)
                p = _sigmoid(z)
                sample_w = pos_weight if y == 1 else 1.0
                err = sample_w * (p - float(y))
                grad_b += err
                for col_i, fval in zip(cols_i.tolist(), vals_i.tolist(), strict=True):
                    grad_acc[col_i] = grad_acc.get(col_i, 0.0) + err * fval

            inv_bs = 1.0 / float(len(batch_ids))
            grad_b *= inv_bs
            m_b = beta1 * m_b + (1.0 - beta1) * grad_b
            v_b = beta2 * v_b + (1.0 - beta2) * (grad_b * grad_b)
            bc1 = 1.0 - beta1**step_t
            bc2 = 1.0 - beta2**step_t
            bias -= lr * (m_b / bc1) / (math.sqrt(v_b / bc2) + eps)

            if grad_acc:
                cols = np.fromiter(grad_acc.keys(), dtype=np.int64, count=len(grad_acc))
                grads = np.fromiter(grad_acc.values(), dtype=np.float64, count=len(grad_acc))
                grads = grads * inv_bs + l2 * w[cols]
                m[cols] = beta1 * m[cols] + (1.0 - beta1) * grads
                v[cols] = beta2 * v[cols] + (1.0 - beta2) * (grads * grads)
                m_hat = m[cols] / bc1
                v_hat = v[cols] / bc2
                w[cols] -= lr * m_hat / (np.sqrt(v_hat) + eps)

        # Validation weighted BCE for early stopping
        if va_arrays:
            val_loss = 0.0
            for (vcols, vvals), vy in zip(va_arrays, val_y, strict=True):
                z = bias + (float(np.dot(w[vcols], vvals)) if len(vcols) else 0.0)
                p = max(1e-7, min(1.0 - 1e-7, _sigmoid(z)))
                sw = pos_weight if vy == 1 else 1.0
                val_loss -= sw * (vy * math.log(p) + (1 - vy) * math.log(1.0 - p))
            val_loss /= float(len(va_arrays))
            if val_loss < best_loss - 1e-5:
                best_loss = val_loss
                best_w = w.copy()
                best_b = bias

    final_w = best_w.astype(np.float32)
    final_b = best_b if best_loss < float("inf") else bias

    # Fit isotonic calibrator on validation split
    raw_val = []
    for vcols, vvals in va_arrays:
        z = final_b + (float(np.dot(final_w[vcols], vvals)) if len(vcols) else 0.0)
        raw_val.append(_sigmoid(z))
    cal = IsotonicCalibrator.fit(raw_val, val_y)
    return BinaryLogRegModel(policy_id=policy_id, weights=final_w, bias=final_b, calibrator=cal)


class Tier2Scorer:
    """Multi-policy Tier-2 logistic + isotonic risk scorer."""

    def __init__(
        self,
        *,
        models: dict[str, BinaryLogRegModel],
        seed: int,
        pack_hash: str,
    ) -> None:
        self.models = models
        self.seed = seed
        self.pack_hash = pack_hash

    def score_call(self, record: CallRecord) -> dict[str, float]:
        """Return calibrated risk scores in [0.0, 1.0] per scored policy."""
        feats = extract_features(record)
        return {
            pol: model.predict_proba(feats)
            for pol, model in sorted(self.models.items())
        }

    def save(self, path: str | Path) -> Path:
        """Persist weights, isotonic knots, seed, and pack hash to compressed .npz."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, np.ndarray] = {}
        meta = {
            "seed": self.seed,
            "pack_hash": self.pack_hash,
            "policies": sorted(self.models.keys()),
        }
        payload["__meta__"] = np.asarray(json.dumps(meta, sort_keys=True))
        for pol, mod in sorted(self.models.items()):
            payload[f"{pol}__w"] = mod.weights.astype(np.float32)
            payload[f"{pol}__b"] = np.asarray([mod.bias], dtype=np.float64)
            ix, iy = mod.calibrator.to_arrays()
            payload[f"{pol}__ix"] = ix
            payload[f"{pol}__iy"] = iy
        np.savez_compressed(str(target), **payload)  # type: ignore[arg-type]
        return target

    @classmethod
    def load(cls, path: str | Path) -> Tier2Scorer:
        """Load persisted Tier-2 scorer from compressed .npz."""
        data = np.load(str(path), allow_pickle=False)
        meta = json.loads(str(data["__meta__"].item()))
        models: dict[str, BinaryLogRegModel] = {}
        for pol in meta["policies"]:
            w = np.asarray(data[f"{pol}__w"], dtype=np.float32)
            b = float(data[f"{pol}__b"][0])
            ix = tuple(float(v) for v in data[f"{pol}__ix"].tolist())
            iy = tuple(float(v) for v in data[f"{pol}__iy"].tolist())
            models[pol] = BinaryLogRegModel(
                policy_id=pol,
                weights=w,
                bias=b,
                calibrator=IsotonicCalibrator(x_thresholds=ix, y_values=iy),
            )
        return cls(models=models, seed=int(meta["seed"]), pack_hash=str(meta["pack_hash"]))


def train_tier2_scorer(
    *,
    train_calls: Sequence[GeneratedCall],
    val_calls: Sequence[GeneratedCall],
    seed: int = 42,
    pack_hash: str = "",
    policies: tuple[str, ...] = SCORED_POLICIES,
    epochs: int = 20,
) -> Tier2Scorer:
    """Train one-vs-rest pure-NumPy logistic regression + PAV calibrator per policy."""
    train_feats = [extract_features(gc.record) for gc in train_calls]
    val_feats = [extract_features(gc.record) for gc in val_calls]

    models: dict[str, BinaryLogRegModel] = {}
    for offset, pol in enumerate(policies):
        y_tr = [1 if pol in gc.violated_policies() else 0 for gc in train_calls]
        y_val = [1 if pol in gc.violated_policies() else 0 for gc in val_calls]
        models[pol] = _fit_binary_adam(
            policy_id=pol,
            train_feats=train_feats,
            train_y=y_tr,
            val_feats=val_feats,
            val_y=y_val,
            seed=seed + offset,
            epochs=epochs,
        )
    return Tier2Scorer(models=models, seed=seed, pack_hash=pack_hash)
