"""Invariant I-15: Uniform and reproducible seeded hash-based random-audit sampling."""

from __future__ import annotations

import pytest

from aegis.route.router import select_random_audit


@pytest.mark.invariant
@pytest.mark.phase_5
def test_i15_random_audit_uniformity_chi_square_and_replay() -> None:
    """Across 100k call_ids in 4 strata, selection rate matches target r via chi-square."""
    rate = 0.02
    seed = 2026
    strata = ("v1.0", "v1.1", "v2.0", "v2.1")
    per_stratum = 25_000  # 100,000 total IDs

    chi_sq = 0.0
    expected_yes = per_stratum * rate
    expected_no = per_stratum * (1.0 - rate)

    first_pass: list[bool] = []
    for s_idx, ver in enumerate(strata):
        yes = 0
        for i in range(per_stratum):
            cid = f"call-{s_idx}-{i:06d}"
            chosen = select_random_audit(seed=seed, call_id=cid, agent_version=ver, rate=rate)
            if i < 200:
                first_pass.append(chosen)
            if chosen:
                yes += 1
        no = per_stratum - yes
        chi_sq += ((yes - expected_yes) ** 2) / expected_yes
        chi_sq += ((no - expected_no) ** 2) / expected_no

    # df = 4 strata -> chi-square critical at p=0.001 is 18.47
    assert chi_sq < 18.47, f"chi-square={chi_sq:.2f} suggests non-uniform sampling"

    # Exact replay equality regardless of order
    replay: list[bool] = []
    for s_idx, ver in enumerate(strata):
        for i in range(200):
            cid = f"call-{s_idx}-{i:06d}"
            replay.append(select_random_audit(seed=seed, call_id=cid, agent_version=ver, rate=rate))
    assert first_pass == replay
