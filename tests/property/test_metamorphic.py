"""Metamorphic property tests proving behavioral invariance & sensitivity (P7)."""

from __future__ import annotations

import random
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from aegis.gen.generator import generate_dataset
from aegis.ledger.chain import SQLiteLedger
from aegis.pipeline import AuditConfig, run_audit_records
from aegis.schema import CallFlags, CallRecord, Turn


def _base_clean_record(call_id: str = "meta-clean-1") -> CallRecord:
    return CallRecord(
        call_id=call_id,
        agent_version="v1",
        start_utc=datetime(2026, 12, 4, 5, 30, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        customer_ref_hash="cust-meta-1",
        flags=CallFlags(consent_captured=True),
        turns=(
            Turn(
                idx=0,
                speaker="agent",
                text="Hello, my name is Asha calling from Yubi Finance. This call is recorded.",
                start_ms=0,
                end_ms=1200,
            ),
            Turn(
                idx=1,
                speaker="customer",
                text="Hi, please confirm the remaining details.",
                start_ms=1300,
                end_ms=2200,
            ),
            Turn(
                idx=2,
                speaker="agent",
                text="You can review next steps and our grievance officer contact on the portal.",
                start_ms=2300,
                end_ms=3400,
            ),
        ),
    )


def _norm_audit_verdict(rec: CallRecord, out_dir: Path, *, seed: int = 42) -> dict[str, Any]:
    run_audit_records(
        [rec.model_dump(mode="json")],
        out_dir=out_dir,
        config=AuditConfig(num_workers=1, seed=seed, random_audit_rate=0.0),
    )
    verdicts = SQLiteLedger(out_dir / "aegis.db").list_verdicts()
    assert len(verdicts) == 1
    return verdicts[0]


@pytest.mark.property
@pytest.mark.phase_7
def test_metamorphic_silence_filler_case_whitespace_split_callid_invariance(
    tmp_path: Path,
) -> None:
    """Silence turns, fillers, case/whitespace edits, turn split, call_id rename keep verdict."""
    base = _base_clean_record("meta-orig")
    v_base = _norm_audit_verdict(base, tmp_path / "base")

    # 1. Insert silence turn (only punctuation / empty spacing)
    silence = CallRecord(
        **{
            **base.model_dump(),
            "call_id": "meta-silence",
            "turns": (
                base.turns[0],
                Turn(idx=1, speaker="customer", text="...", start_ms=1210, end_ms=1250),
                base.turns[1].model_copy(update={"idx": 2}),
                base.turns[2].model_copy(update={"idx": 3}),
            ),
        }
    )
    v_sil = _norm_audit_verdict(silence, tmp_path / "silence")
    assert v_sil["status"] == v_base["status"] == "PASS"
    assert v_sil["violated_rules"] == v_base["violated_rules"] == []

    # 2. Insert spoken fillers inside turns
    filler_turns = tuple(
        t.model_copy(update={"text": f"Um uh you know {t.text}"}) for t in base.turns
    )
    v_fil = _norm_audit_verdict(
        base.model_copy(update={"call_id": "meta-filler", "turns": filler_turns}),
        tmp_path / "filler",
    )
    assert v_fil["status"] == v_base["status"]
    assert v_fil["violated_rules"] == v_base["violated_rules"]

    # 3. Case & irregular whitespace changes
    ws_turns = tuple(
        t.model_copy(update={"text": "   ".join(t.text.upper().split())}) for t in base.turns
    )
    v_ws = _norm_audit_verdict(
        base.model_copy(update={"call_id": "meta-ws", "turns": ws_turns}),
        tmp_path / "ws",
    )
    assert v_ws["status"] == v_base["status"]
    assert v_ws["violated_rules"] == v_base["violated_rules"]

    # 4. Split closing agent turn into two consecutive same-speaker turns
    split_rec = base.model_copy(
        update={
            "call_id": "meta-split",
            "turns": (
                base.turns[0],
                base.turns[1],
                Turn(
                    idx=2,
                    speaker="agent",
                    text="You can review next steps on the portal.",
                    start_ms=2300,
                    end_ms=2800,
                ),
                Turn(
                    idx=3,
                    speaker="agent",
                    text="Our grievance officer contact is also on the portal.",
                    start_ms=2850,
                    end_ms=3400,
                ),
            ),
        }
    )
    v_split = _norm_audit_verdict(split_rec, tmp_path / "split")
    assert v_split["status"] == v_base["status"]
    assert v_split["violated_rules"] == v_base["violated_rules"]

    # 5. Rename call_id only -> deterministic status, violations, and scores identical
    v_renamed = _norm_audit_verdict(
        base.model_copy(update={"call_id": "meta-renamed-999"}),
        tmp_path / "renamed",
    )
    assert v_renamed["status"] == v_base["status"]
    assert v_renamed["violated_rules"] == v_base["violated_rules"]
    assert v_renamed["tier2_scores_micros"] == v_base["tier2_scores_micros"]


@pytest.mark.property
@pytest.mark.phase_7
@pytest.mark.edge("E43")
def test_metamorphic_batch_order_invariance_and_violation_sensitivity(tmp_path: Path) -> None:
    """Shuffling batch preserves per-call hashes; injecting violating turn escalates verdict."""
    calls = generate_dataset(seed=701, n=25, prevalence=0.2, split="train")
    records = [c.record.model_dump(mode="json") for c in calls]
    shuffled = list(records)
    random.Random(702).shuffle(shuffled)

    out_a = tmp_path / "ord_a"
    out_b = tmp_path / "ord_b"
    run_audit_records(records, out_dir=out_a, config=AuditConfig(num_workers=1, seed=42))
    run_audit_records(shuffled, out_dir=out_b, config=AuditConfig(num_workers=1, seed=42))

    map_a = {
        v["call_key"]: v["deterministic_fields_hash"]
        for v in SQLiteLedger(out_a / "aegis.db").list_verdicts()
    }
    map_b = {
        v["call_key"]: v["deterministic_fields_hash"]
        for v in SQLiteLedger(out_b / "aegis.db").list_verdicts()
    }
    assert map_a == map_b

    # Injecting an unverified account disclosure into a clean call MUST add P04 critical violation
    base = _base_clean_record("meta-inject-base")
    violated = base.model_copy(
        update={
            "call_id": "meta-inject-bad",
            "turns": (
                base.turns[0],
                base.turns[1],
                Turn(
                    idx=2,
                    speaker="agent",
                    text="Your overdue emi balance is 15000 rupees today.",
                    start_ms=2300,
                    end_ms=3000,
                ),
                base.turns[2].model_copy(update={"idx": 3, "start_ms": 3100, "end_ms": 3600}),
            ),
        }
    )
    v_clean = _norm_audit_verdict(base, tmp_path / "clean_v")
    v_bad = _norm_audit_verdict(violated, tmp_path / "bad_v")
    assert v_clean["status"] == "PASS"
    assert v_bad["status"] == "CRITICAL"
    assert "P04" in v_bad["violated_rules"]
    assert len(v_bad["violations"][0]["evidence"]) >= 1
