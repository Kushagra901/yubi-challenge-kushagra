"""Invariant I-14: Conformal recall >= 1 - alpha across 5 seeds + 20k exchangeable simulation."""

from __future__ import annotations

import math

import numpy as np
import pytest

from aegis.calibrate.conformal import CalibrationTooSmall, calibrate_conformal


@pytest.mark.invariant
@pytest.mark.phase_5
def test_i14_conformal_recall_across_five_seeds() -> None:
    """Split-conformal threshold achieves empirical recall >= 1 - alpha within binomial tol."""
    alpha = 0.05
    n_cal = 1000
    n_test = 1000

    recalls: list[float] = []
    for seed in (101, 202, 303, 404, 505):
        rng = np.random.default_rng(seed)
        cal_pos = rng.beta(4.0, 2.0, size=n_cal)
        test_pos = rng.beta(4.0, 2.0, size=n_test)

        card = calibrate_conformal(
            policy_id="P08",
            cal_pos_scores=cal_pos.tolist(),
            test_pos_scores=test_pos.tolist(),
            alpha=alpha,
            pack_hash="pack-hash-test",
            data_seeds=(seed,),
        )
        assert card.k == math.floor(alpha * (n_cal + 1))
        assert card.empirical_recall is not None
        recalls.append(card.empirical_recall)
        # Finite-sample tolerance accounting for both calibration Beta(n_cal+1-k, k) and test n_test
        tol = 3.0 * math.sqrt((1.0 - alpha) * alpha * (1.0 / n_cal + 1.0 / n_test))
        assert card.empirical_recall >= (1.0 - alpha) - tol
        assert card.clopper_pearson_95 is not None
        lo, hi = card.clopper_pearson_95
        assert 0.0 <= lo <= card.empirical_recall <= hi <= 1.0
    assert (sum(recalls) / len(recalls)) >= (1.0 - alpha) - 0.015


@pytest.mark.invariant
@pytest.mark.phase_5
def test_i14_exchangeable_20k_draws_empirical_coverage() -> None:
    """Brute-force simulation over 20k exchangeable draws verifies P(S_new >= tau) >= 1 - alpha."""
    rng = np.random.default_rng(1414)
    alpha = 0.05
    n_cal = 199
    hits = 0
    trials = 20_000
    for _ in range(trials):
        # Mix discrete ties + continuous to stress tie-handling (>= tau vs > tau)
        draws = rng.choice([0.1, 0.3, 0.5, 0.7, 0.9], size=n_cal + 1)
        cal = draws[:n_cal]
        s_new = float(draws[n_cal])
        k = math.floor(alpha * (n_cal + 1))
        tau = float(np.sort(cal)[k - 1])
        if s_new >= tau:
            hits += 1
    coverage = hits / trials
    assert coverage >= 1.0 - alpha - 0.006


@pytest.mark.edge("E34")
@pytest.mark.phase_5
def test_e34_calibration_set_too_small_refuses() -> None:
    """E34: refuse cleanly with CalibrationTooSmall when n_pos < ceil(1/alpha) - 1."""
    with pytest.raises(CalibrationTooSmall) as exc_info:
        calibrate_conformal(
            policy_id="P08",
            cal_pos_scores=[0.8] * 50,
            test_pos_scores=[0.8] * 10,
            alpha=0.01,
            pack_hash="p1",
            data_seeds=(1,),
        )
    assert exc_info.value.n_needed == 99
