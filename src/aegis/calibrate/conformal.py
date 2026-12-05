"""Split-conformal calibration producing finite-sample recall guarantees (D2, I-14, E34)."""

from __future__ import annotations

import math
import warnings
from collections.abc import Sequence
from dataclasses import dataclass

from aegis.calibrate.stats import clopper_pearson_ci


class CalibrationTooSmall(ValueError):  # noqa: N818
    """Raised when positive calibration samples cannot support requested alpha (E34)."""

    def __init__(self, *, n_pos: int, n_needed: int, alpha: float) -> None:
        self.n_pos = n_pos
        self.n_needed = n_needed
        self.alpha = alpha
        super().__init__(
            f"calibration positives n_pos={n_pos} < n_needed={n_needed} for alpha={alpha}"
        )


class VacuousCalibrationError(ValueError):  # noqa: N818
    """Raised when calibrated conformal tau collapses to degenerate bounds <=0 or >=1."""

    def __init__(self, *, policy_id: str, tau: float, reason: str) -> None:
        self.policy_id = policy_id
        self.tau = tau
        self.reason = reason
        super().__init__(f"{policy_id}: vacuous conformal threshold tau={tau:.4f} ({reason})")


@dataclass(frozen=True, slots=True)
class CalibrationCard:
    """Auditable conformal calibration report for a single semantic policy."""

    policy_id: str
    alpha: float
    n_pos: int
    k: int
    tau: float
    empirical_recall: float | None
    clopper_pearson_95: tuple[float, float] | None
    pack_hash: str
    data_seeds: tuple[int, ...]
    caveats: str = (
        "Coverage guarantee assumes exchangeability and is voided under distribution shift."
    )
    stale: bool = False
    vacuous: bool = False
    vacuous_reason: str | None = None


def calibrate_conformal(
    *,
    policy_id: str,
    cal_pos_scores: Sequence[float],
    test_pos_scores: Sequence[float] | None = None,
    alpha: float = 0.05,
    pack_hash: str = "",
    data_seeds: tuple[int, ...] = (),
    stale: bool = False,
    refuse_vacuous: bool = False,
) -> CalibrationCard:
    """Compute split-conformal quantile threshold tau = s_(k) where k = floor(alpha*(n_pos+1))."""
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must be in (0, 1), got {alpha}")
    n_pos = len(cal_pos_scores)
    n_needed = math.ceil(1.0 / alpha) - 1
    k = math.floor(alpha * (n_pos + 1))
    if k < 1 or n_pos < n_needed:
        raise CalibrationTooSmall(n_pos=n_pos, n_needed=n_needed, alpha=alpha)

    sorted_scores = sorted(float(s) for s in cal_pos_scores)
    tau = sorted_scores[k - 1]

    vacuous = False
    vacuous_reason: str | None = None
    caveats = (
        "Coverage guarantee assumes exchangeability and is voided under distribution shift."
    )
    if tau <= 0.0:
        vacuous = True
        vacuous_reason = "tau<=0.0 accepts every call and provides no screening discrimination"
    elif tau >= 1.0:
        vacuous = True
        vacuous_reason = (
            "tau>=1.0 saturates at upper probability bound and fails selective screening"
        )

    if vacuous and vacuous_reason is not None:
        if refuse_vacuous:
            raise VacuousCalibrationError(policy_id=policy_id, tau=tau, reason=vacuous_reason)
        warnings.warn(
            f"{policy_id}: vacuous conformal threshold tau={tau:.4f} ({vacuous_reason})",
            UserWarning,
            stacklevel=2,
        )
        caveats = f"{caveats} WARNING: {vacuous_reason}."

    empirical_recall: float | None = None
    cp_95: tuple[float, float] | None = None
    if test_pos_scores is not None and len(test_pos_scores) > 0:
        n_test = len(test_pos_scores)
        hits = sum(1 for s in test_pos_scores if float(s) >= tau)
        empirical_recall = hits / float(n_test)
        cp_95 = clopper_pearson_ci(hits, n_test, alpha=0.05)

    return CalibrationCard(
        policy_id=policy_id,
        alpha=alpha,
        n_pos=n_pos,
        k=k,
        tau=tau,
        empirical_recall=empirical_recall,
        clopper_pearson_95=cp_95,
        pack_hash=pack_hash,
        data_seeds=data_seeds,
        caveats=caveats,
        stale=stale,
        vacuous=vacuous,
        vacuous_reason=vacuous_reason,
    )
