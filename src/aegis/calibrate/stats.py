"""Statistical calibration, confidence interval, agreement, and drift metrics (no scipy)."""

from __future__ import annotations

import math
from collections.abc import Callable, Sequence

import numpy as np


def _binom_pmf(j: int, n: int, p: float) -> float:
    if p <= 0.0:
        return 1.0 if j == 0 else 0.0
    if p >= 1.0:
        return 1.0 if j == n else 0.0
    log_c = math.lgamma(n + 1) - math.lgamma(j + 1) - math.lgamma(n - j + 1)
    return math.exp(log_c + j * math.log(p) + (n - j) * math.log(1.0 - p))


def _binom_cdf_ge(k: int, n: int, p: float) -> float:
    return min(1.0, sum(_binom_pmf(j, n, p) for j in range(k, n + 1)))


def _binom_cdf_le(k: int, n: int, p: float) -> float:
    return min(1.0, sum(_binom_pmf(j, n, p) for j in range(0, k + 1)))


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float] | None:
    """Exact two-sided Clopper-Pearson binomial confidence interval via bisection."""
    if n <= 0:
        return None
    k = max(0, min(n, k))
    half_alpha = alpha / 2.0

    if k == 0:
        lo = 0.0
    else:
        a, b = 0.0, 1.0
        for _ in range(60):
            mid = 0.5 * (a + b)
            if _binom_cdf_ge(k, n, mid) < half_alpha:
                a = mid
            else:
                b = mid
        lo = 0.5 * (a + b)

    if k == n:
        hi = 1.0
    else:
        a, b = 0.0, 1.0
        for _ in range(60):
            mid = 0.5 * (a + b)
            if _binom_cdf_le(k, n, mid) < half_alpha:
                b = mid
            else:
                a = mid
        hi = 0.5 * (a + b)

    return max(0.0, lo), min(1.0, hi)


def wilson_ci(
    k: int, n: int, z: float = 1.959963984540054
) -> tuple[float, float] | None:
    """Wilson score interval for binomial proportion (None when n <= 0)."""
    if n <= 0:
        return None
    k = max(0, min(n, k))
    phat = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (phat + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def bootstrap_ci(
    values: Sequence[float],
    stat_fn: Callable[[np.ndarray], float] | None = None,
    *,
    seed: int = 42,
    n_boot: int = 1000,
    alpha: float = 0.05,
) -> tuple[float, float] | None:
    """Explicitly seeded non-parametric bootstrap percentile CI."""
    if not values:
        return None
    arr = np.asarray(values, dtype=np.float64)
    fn = stat_fn if stat_fn is not None else (lambda x: float(np.mean(x)))
    rng = np.random.default_rng(seed)
    n = len(arr)
    stats = np.empty(n_boot, dtype=np.float64)
    for b in range(n_boot):
        idx = rng.integers(0, n, size=n)
        stats[b] = fn(arr[idx])
    lo = float(np.quantile(stats, alpha / 2.0))
    hi = float(np.quantile(stats, 1.0 - alpha / 2.0))
    return lo, hi


def cohens_kappa(y_true: Sequence[int], y_pred: Sequence[int]) -> float | None:
    """Compute binary Cohen's kappa (returns None when undefined)."""
    if len(y_true) != len(y_pred) or not y_true:
        return None
    n = len(y_true)
    tp = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a == 1 and b == 1)
    tn = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a == 0 and b == 0)
    fp = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a == 0 and b == 1)
    fn = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a == 1 and b == 0)
    p_o = (tp + tn) / n
    p_yes = ((tp + fp) / n) * ((tp + fn) / n)
    p_no = ((tn + fn) / n) * ((tn + fp) / n)
    p_e = p_yes + p_no
    if abs(1.0 - p_e) < 1e-12:
        return None
    return (p_o - p_e) / (1.0 - p_e)


def brier_score(probs: Sequence[float], labels: Sequence[int]) -> float | None:
    """Compute mean squared error Brier score."""
    if len(probs) != len(labels) or not probs:
        return None
    return sum((float(p) - float(y)) ** 2 for p, y in zip(probs, labels, strict=True)) / len(
        probs
    )


def expected_calibration_error(
    probs: Sequence[float], labels: Sequence[int], *, n_bins: int = 15
) -> float | None:
    """Compute equal-mass Expected Calibration Error without splitting score ties."""
    if len(probs) != len(labels) or not probs:
        return None
    n = len(probs)
    order = sorted(range(n), key=lambda i: float(probs[i]))
    sorted_p = [float(probs[i]) for i in order]
    sorted_y = [float(labels[i]) for i in order]

    target_size = max(1.0, n / max(1, min(n_bins, n)))
    bins: list[tuple[int, int]] = []
    start = 0
    while start < n:
        end = min(n, int(round(start + target_size)))
        if end <= start:
            end = start + 1
        # Keep identical probabilities together in the same bin so ECE is tie-order invariant.
        while end < n and abs(sorted_p[end] - sorted_p[end - 1]) <= 1e-12:
            end += 1
        bins.append((start, end))
        start = end

    ece = 0.0
    for s, e in bins:
        cnt = e - s
        mean_p = sum(sorted_p[s:e]) / cnt
        mean_y = sum(sorted_y[s:e]) / cnt
        ece += (cnt / n) * abs(mean_p - mean_y)
    return ece


def psi(
    expected_scores: Sequence[float], actual_scores: Sequence[float], *, n_bins: int = 10
) -> float:
    """Compute Population Stability Index between baseline and current score distributions."""
    if not expected_scores or not actual_scores:
        return 0.0
    exp_arr = np.asarray(expected_scores, dtype=np.float64)
    act_arr = np.asarray(actual_scores, dtype=np.float64)
    lo = float(min(np.min(exp_arr), np.min(act_arr)))
    hi = float(max(np.max(exp_arr), np.max(act_arr)))
    if hi <= lo:
        return 0.0

    quantiles = np.linspace(0.0, 1.0, n_bins + 1)
    q_edges = np.quantile(exp_arr, quantiles)
    # Interior strictly increasing cutpoints strictly inside (lo, hi) prevent mass collapse at 0.0.
    interior = sorted({float(v) for v in q_edges[1:-1] if lo < float(v) < hi})
    if len(interior) < max(2, n_bins // 3):
        grid = np.linspace(lo, hi, n_bins + 1)
        unique_edges = [-float("inf")] + [float(v) for v in grid[1:-1]] + [float("inf")]
        if abs(lo) < 1e-12 and float(np.mean(exp_arr <= 1e-12)) > 0.15:
            unique_edges = [-float("inf"), 1e-12] + [
                float(v) for v in np.linspace(0.1, max(hi, 0.2), n_bins)[1:-1] if float(v) > 1e-12
            ] + [float("inf")]
    else:
        unique_edges = [-float("inf")] + interior + [float("inf")]
    exp_hist, _ = np.histogram(exp_arr, bins=unique_edges)
    act_hist, _ = np.histogram(act_arr, bins=unique_edges)
    exp_pct = np.maximum(exp_hist / float(len(exp_arr)), 1e-6)
    act_pct = np.maximum(act_hist / float(len(act_arr)), 1e-6)
    return float(np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct)))


def two_sample_ks(sample_a: Sequence[float], sample_b: Sequence[float]) -> tuple[float, float]:
    """Compute exact two-sample KS statistic D and asymptotic p-value."""
    if not sample_a or not sample_b:
        return 0.0, 1.0
    a = np.sort(np.asarray(sample_a, dtype=np.float64))
    b = np.sort(np.asarray(sample_b, dtype=np.float64))
    n1, n2 = len(a), len(b)
    all_vals = np.sort(np.concatenate([a, b]))
    cdf_a = np.searchsorted(a, all_vals, side="right") / float(n1)
    cdf_b = np.searchsorted(b, all_vals, side="right") / float(n2)
    d_stat = float(np.max(np.abs(cdf_a - cdf_b)))

    n_eff = (n1 * n2) / float(n1 + n2)
    sq_eff = math.sqrt(n_eff)
    lam = (sq_eff + 0.12 + 0.11 / max(1e-9, sq_eff)) * d_stat
    if lam <= 0.0:
        return d_stat, 1.0
    p_sum = 0.0
    for j in range(1, 51):
        term = (-1.0) ** (j - 1) * math.exp(-2.0 * (j * j) * (lam * lam))
        p_sum += term
        if abs(term) < 1e-12:
            break
    p_val = max(0.0, min(1.0, 2.0 * p_sum))
    return d_stat, p_val


def page_hinkley_drift(
    values: Sequence[float],
    *,
    delta: float = 0.01,
    threshold: float = 5.0,
    min_samples: int = 0,
) -> tuple[bool, int | None]:
    """Sequential Page-Hinkley mean-shift drift detector with optional warmup min_samples."""
    if not values:
        return False, None
    mean = 0.0
    m_t = 0.0
    min_m = 0.0
    for t_idx, x in enumerate(values, start=1):
        val = float(x)
        mean = mean + (val - mean) / t_idx
        if t_idx <= min_samples:
            continue
        m_t = m_t + (val - mean - delta)
        if m_t < min_m:
            min_m = m_t
        if (m_t - min_m) > threshold:
            return True, t_idx - 1
    return False, None


def safe_precision_recall_f1(tp: int, fp: int, fn: int) -> dict[str, float | None]:
    """Compute precision/recall/F1 returning None ('n/a') on zero denominators (E35)."""
    precision = (tp / float(tp + fp)) if (tp + fp) > 0 else None
    recall = (tp / float(tp + fn)) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0.0:
        f1: float | None = 2.0 * precision * recall / (precision + recall)
    else:
        f1 = None
    return {"precision": precision, "recall": recall, "f1": f1}
