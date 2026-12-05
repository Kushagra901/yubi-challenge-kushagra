"""Pool-Adjacent-Violators (PAV) isotonic probability calibration."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True, slots=True)
class IsotonicCalibrator:
    """Piecewise-constant non-decreasing calibration mapping from [0, 1] -> [0, 1]."""

    x_thresholds: tuple[float, ...]
    y_values: tuple[float, ...]

    @classmethod
    def fit(cls, scores: Sequence[float], labels: Sequence[int]) -> IsotonicCalibrator:
        """Fit monotone non-decreasing probability map via Pool-Adjacent-Violators."""
        if len(scores) != len(labels):
            raise ValueError("scores and labels must have identical length")
        if not scores:
            return cls(x_thresholds=(0.0, 1.0), y_values=(0.5, 0.5))

        order = sorted(range(len(scores)), key=lambda i: (float(scores[i]), int(labels[i])))
        # Group identical x scores first
        blocks: list[list[float]] = []  # [sum_y, weight, max_x]
        for idx in order:
            x_val = float(scores[idx])
            y_val = float(labels[idx])
            if blocks and abs(blocks[-1][2] - x_val) <= 1e-12:
                blocks[-1][0] += y_val
                blocks[-1][1] += 1.0
            else:
                blocks.append([y_val, 1.0, x_val])

        # PAV pooling loop
        pooled: list[list[float]] = []
        for blk in blocks:
            pooled.append(blk)
            while len(pooled) >= 2:
                m_prev = pooled[-2][0] / pooled[-2][1]
                m_curr = pooled[-1][0] / pooled[-1][1]
                if m_prev > m_curr:
                    last = pooled.pop()
                    pooled[-1][0] += last[0]
                    pooled[-1][1] += last[1]
                    pooled[-1][2] = last[2]
                else:
                    break

        xs = tuple(float(b[2]) for b in pooled)
        ys = tuple(max(0.0, min(1.0, float(b[0] / b[1]))) for b in pooled)
        return cls(x_thresholds=xs, y_values=ys)

    def predict_one(self, score: float) -> float:
        """Map a single raw score to a monotone calibrated probability in [0.0, 1.0]."""
        if not self.x_thresholds:
            return max(0.0, min(1.0, float(score)))
        xs = self.x_thresholds
        ys = self.y_values
        if score <= xs[0]:
            return ys[0]
        if score >= xs[-1]:
            return ys[-1]
        # Piecewise-linear interpolation between adjacent PAV blocks avoids binary cliffs
        # while strictly preserving non-decreasing monotonicity.
        lo, hi = 0, len(xs) - 1
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if xs[mid] <= score:
                lo = mid
            else:
                hi = mid
        span = xs[hi] - xs[lo]
        if span <= 1e-12:
            return ys[lo]
        frac = (score - xs[lo]) / span
        return max(0.0, min(1.0, ys[lo] + frac * (ys[hi] - ys[lo])))

    def predict(self, scores: Sequence[float]) -> list[float]:
        """Map a sequence of scores to calibrated probabilities."""
        return [self.predict_one(float(s)) for s in scores]

    def to_arrays(self) -> tuple[np.ndarray, np.ndarray]:
        return (
            np.asarray(self.x_thresholds, dtype=np.float64),
            np.asarray(self.y_values, dtype=np.float64),
        )
