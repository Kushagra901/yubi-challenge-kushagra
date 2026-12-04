"""Invariant I-07: Ledger tamper detection (500x byte flip, delete, swap, truncate)."""

from __future__ import annotations

import random
import shutil
import sqlite3
from pathlib import Path

import pytest

from aegis.gen.generator import generate_dataset
from aegis.ledger.verify import verify_ledger
from aegis.pipeline import AuditConfig, run_audit_records


@pytest.mark.invariant
@pytest.mark.edge("E38")
@pytest.mark.phase_6
def test_i07_ledger_tamper_byte_flip_delete_swap_truncate(tmp_path: Path) -> None:
    """Flipping any byte 500x, deleting, swapping, or truncating tail are all detected."""
    calls = generate_dataset(seed=607, n=30, prevalence=0.25, split="train")
    raw_records = [c.record.model_dump(mode="json") for c in calls]
    out_dir = tmp_path / "clean"
    run_audit_records(raw_records, out_dir=out_dir, config=AuditConfig(num_workers=1, seed=42))

    jsonl_path = out_dir / "ledger.jsonl"
    anchors_path = out_dir / "anchors.json"
    db_path = out_dir / "aegis.db"

    assert verify_ledger(jsonl_path, anchors_path=anchors_path).ok is True
    assert verify_ledger(db_path, anchors_path=anchors_path).ok is True

    # 1. Flip a byte at 500 random offsets in ledger.jsonl -> every single mutation detected
    orig_bytes = jsonl_path.read_bytes()
    rng = random.Random(707)
    lines = orig_bytes.splitlines()
    for _ in range(500):
        pos = rng.randrange(len(orig_bytes))
        if orig_bytes[pos : pos + 1] == b"\n":
            # Pick a non-newline byte to mutate record content or JSON structure
            pos = (pos + 1) % len(orig_bytes)
            if orig_bytes[pos : pos + 1] == b"\n":
                continue
        mutated = bytearray(orig_bytes)
        mutated[pos] ^= 0x01
        tampered_jsonl = tmp_path / "flip.jsonl"
        tampered_jsonl.write_bytes(bytes(mutated))
        res = verify_ledger(tampered_jsonl, anchors_path=anchors_path)
        assert res.ok is False, f"Undetected byte flip at offset {pos}"

    # 2. Delete a middle line from JSONL -> detected
    del_jsonl = tmp_path / "deleted.jsonl"
    del_jsonl.write_bytes(b"\n".join(lines[:10] + lines[11:]) + b"\n")
    assert verify_ledger(del_jsonl, anchors_path=anchors_path).ok is False

    # 3. Swap two lines in JSONL -> detected
    swapped = list(lines)
    swapped[5], swapped[6] = swapped[6], swapped[5]
    swap_jsonl = tmp_path / "swapped.jsonl"
    swap_jsonl.write_bytes(b"\n".join(swapped) + b"\n")
    assert verify_ledger(swap_jsonl, anchors_path=anchors_path).ok is False

    # 4. Truncate tail beyond last anchor -> detected via anchors.json (E38)
    trunc_jsonl = tmp_path / "truncated.jsonl"
    trunc_jsonl.write_bytes(b"\n".join(lines[:-2]) + b"\n")
    res_trunc = verify_ledger(trunc_jsonl, anchors_path=anchors_path)
    assert res_trunc.ok is False

    # 5. Tamper directly inside SQLite ledger DB (drop trigger + modify row / delete tail)
    tamper_db = tmp_path / "tamper.db"
    shutil.copy2(db_path, tamper_db)
    conn = sqlite3.connect(str(tamper_db))
    try:
        conn.execute("DROP TRIGGER IF EXISTS trg_ledger_no_update")
        conn.execute("UPDATE ledger SET body_json = '{\"tampered\":true}' WHERE seq = 1")
        conn.commit()
    finally:
        conn.close()
    res_db = verify_ledger(tamper_db, anchors_path=anchors_path)
    assert res_db.ok is False
    assert res_db.first_bad_seq == 1
