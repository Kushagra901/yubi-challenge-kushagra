"""Invariant I-13: Policy versioning appends new records without mutating old records."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.gen.generator import generate_dataset
from aegis.ledger.chain import SQLiteLedger
from aegis.ledger.verify import verify_ledger
from aegis.pipeline import AuditConfig, reaudit_database, run_audit_records


@pytest.mark.invariant
@pytest.mark.phase_6
def test_i13_reaudit_under_new_pack_appends_never_mutates_old(tmp_path: Path) -> None:
    """Re-auditing under pack v2 appends new rows and leaves v1 ledger rows byte-identical."""
    calls = generate_dataset(seed=613, n=25, prevalence=0.20, split="train")
    raw_records = [c.record.model_dump(mode="json") for c in calls]

    out_dir = tmp_path / "reaudit"
    run_audit_records(raw_records, out_dir=out_dir, config=AuditConfig(num_workers=1, seed=42))
    db_path = out_dir / "aegis.db"

    ledger = SQLiteLedger(db_path)
    v1_rows_before = ledger.list_raw_entries()
    v1_pack_hash = v1_rows_before[0]["pack_hash"]

    # Create modified policy pack v2 (e.g. changing P05 calling window)
    pack_v2_path = tmp_path / "pack_v2.yaml"
    orig_yaml = Path("policies/pack_v1.yaml").read_text(encoding="utf-8")
    mod_yaml = orig_yaml.replace("version: 1", "version: 2").replace('"19:00"', '"17:00"')
    pack_v2_path.write_text(mod_yaml, encoding="utf-8")

    reaudit_res = reaudit_database(
        db_path=db_path,
        pack_path=pack_v2_path,
        out_dir=out_dir,
        seed=42,
    )
    assert reaudit_res.audited == 25

    all_rows_after = ledger.list_raw_entries()
    assert len(all_rows_after) == 2 * len(v1_rows_before)

    v1_rows_after = [r for r in all_rows_after if r["pack_hash"] == v1_pack_hash]
    assert v1_rows_after == v1_rows_before
    assert verify_ledger(db_path, anchors_path=out_dir / "anchors.json").ok is True
