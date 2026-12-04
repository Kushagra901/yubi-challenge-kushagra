"""Invariant I-04: Determinism across repeated runs and 1 vs N spawned workers."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.gen.generator import generate_dataset
from aegis.ledger.chain import SQLiteLedger
from aegis.pipeline import AuditConfig, run_audit_records


@pytest.mark.invariant
@pytest.mark.edge("E43")
@pytest.mark.phase_6
def test_i04_determinism_twice_and_1_vs_4_workers(tmp_path: Path) -> None:
    """Same input + pack + seed gives byte-identical deterministic verdicts (1 vs 4 workers)."""
    calls = generate_dataset(seed=604, n=80, prevalence=0.20, split="train")
    raw_records = [c.record.model_dump(mode="json") for c in calls]

    out_1a = tmp_path / "run_1a"
    out_1b = tmp_path / "run_1b"
    out_4w = tmp_path / "run_4w"

    res_1a = run_audit_records(
        raw_records,
        out_dir=out_1a,
        config=AuditConfig(num_workers=1, seed=2026),
    )
    run_audit_records(
        raw_records,
        out_dir=out_1b,
        config=AuditConfig(num_workers=1, seed=2026),
    )
    res_4w = run_audit_records(
        raw_records,
        out_dir=out_4w,
        config=AuditConfig(num_workers=4, seed=2026),
    )

    assert res_1a.audited == 80
    assert res_4w.audited == 80

    v_1a = {v["call_key"]: v for v in SQLiteLedger(out_1a / "aegis.db").list_verdicts()}
    v_1b = {v["call_key"]: v for v in SQLiteLedger(out_1b / "aegis.db").list_verdicts()}
    v_4w = {v["call_key"]: v for v in SQLiteLedger(out_4w / "aegis.db").list_verdicts()}

    assert set(v_1a.keys()) == set(v_1b.keys()) == set(v_4w.keys())
    for ck in sorted(v_1a.keys()):
        assert v_1a[ck]["deterministic_fields_hash"] == v_1b[ck]["deterministic_fields_hash"]
        assert v_1a[ck]["deterministic_fields_hash"] == v_4w[ck]["deterministic_fields_hash"]
        assert v_1a[ck] == v_1b[ck] == v_4w[ck]
