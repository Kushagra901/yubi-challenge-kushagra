"""Invariant I-11: Verdicts independent of call order, batch size, and worker count."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from aegis.gen.generator import generate_dataset
from aegis.ledger.chain import SQLiteLedger
from aegis.pipeline import AuditConfig, run_audit_records


@pytest.mark.invariant
@pytest.mark.phase_6
def test_i11_verdicts_independent_of_order_batch_size_and_workers(tmp_path: Path) -> None:
    """Shuffling call order and varying batch size (1/7/1000) & workers preserves verdicts."""
    calls = generate_dataset(seed=611, n=45, prevalence=0.20, split="train")
    ordered_records = [c.record.model_dump(mode="json") for c in calls]

    rng = random.Random(911)
    shuffled_records = list(ordered_records)
    rng.shuffle(shuffled_records)

    out_ref = tmp_path / "ref"
    out_shuf_b1 = tmp_path / "shuf_b1"
    out_shuf_b7 = tmp_path / "shuf_b7"

    run_audit_records(
        ordered_records,
        out_dir=out_ref,
        config=AuditConfig(num_workers=1, batch_size=1000, seed=42),
    )
    run_audit_records(
        shuffled_records,
        out_dir=out_shuf_b1,
        config=AuditConfig(num_workers=2, batch_size=1, seed=42),
    )
    run_audit_records(
        shuffled_records,
        out_dir=out_shuf_b7,
        config=AuditConfig(num_workers=3, batch_size=7, seed=42),
    )

    ref_map = {v["call_key"]: v for v in SQLiteLedger(out_ref / "aegis.db").list_verdicts()}
    b1_map = {v["call_key"]: v for v in SQLiteLedger(out_shuf_b1 / "aegis.db").list_verdicts()}
    b7_map = {v["call_key"]: v for v in SQLiteLedger(out_shuf_b7 / "aegis.db").list_verdicts()}

    assert set(ref_map) == set(b1_map) == set(b7_map)
    for ck in ref_map:
        assert ref_map[ck]["deterministic_fields_hash"] == b1_map[ck]["deterministic_fields_hash"]
        assert ref_map[ck]["deterministic_fields_hash"] == b7_map[ck]["deterministic_fields_hash"]
