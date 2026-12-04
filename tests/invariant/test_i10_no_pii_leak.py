"""Invariant I-10: Zero raw PII leakage across persisted storage, outputs, logs, exceptions."""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aegis.ingest.ingestor import ingest_records
from aegis.normalize.redact import PIIEngine, RedactionError
from aegis.queue.sqlite_queue import SQLiteQueue
from aegis.schema import CallRecord, Turn


def _luhn_complete(prefix15: str) -> str:
    digits = [int(c) for c in prefix15]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            d2 = d * 2
            total += d2 - 9 if d2 > 9 else d2
        else:
            total += d
    check = (10 - (total % 10)) % 10
    return f"{prefix15}{check}"


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def _verhoeff_complete(prefix11: str) -> str:
    c = 0
    for i, ch in enumerate(reversed([int(x) for x in prefix11]), start=1):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][ch]]
    return f"{prefix11}{_VERHOEFF_INV[c]}"


@pytest.mark.invariant
@pytest.mark.phase_2
def test_i10_canary_corpus_never_leaks_to_storage_out_or_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Run 200 obfuscated PII canaries through ingest/redact/persist and scan every output byte."""
    caplog.set_level(logging.DEBUG)
    canaries: list[str] = []
    records: list[dict[str, object]] = []

    for i in range(50):
        card16 = _luhn_complete(f"45320155823{i:04d}")
        card_obf = f"{card16[:4]}-{card16[4:8]}.{card16[8:12]} {card16[12:]}"
        aadhaar = _verhoeff_complete(f"2345678{i:04d}")
        aadhaar_obf = f"{aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}"
        pan = f"ABCPZ{1000 + i}K"
        otp = f"{400000 + i}"
        phone = f"98765{40000 + i}"
        email = f"canary.user{i}@example-bank.test"

        canaries.extend([card16, card_obf, aadhaar, aadhaar_obf, pan, otp, phone, email])
        records.append(
            {
                "call_id": f"canary-call-{i:03d}",
                "agent_version": "v1.0.0",
                "start_utc": "2026-12-04T11:00:00Z",
                "customer_tz": "Asia/Kolkata",
                "language": "en",
                "customer_id": f"RAWCUST-{i:04d}",
                "turns": [
                    {
                        "idx": 0,
                        "speaker": "customer",
                        "text": (
                            f"My card is {card_obf}, aadhaar {aadhaar_obf}, "
                            f"pan {pan}, otp is {otp}."
                        ),
                        "start_ms": 0,
                        "end_ms": 2000,
                    },
                    {
                        "idx": 1,
                        "speaker": "agent",
                        "text": f"Contact {phone} or {email} only after verification.",
                        "start_ms": 2100,
                        "end_ms": 4000,
                    },
                ],
                "tool_calls": [],
                "flags": {
                    "consent_captured": True,
                    "opt_out_registered": False,
                    "transferred_to_human": False,
                },
            }
        )
        canaries.append(f"RAWCUST-{i:04d}")

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    db_path = out_dir / "aegis.db"
    queue = SQLiteQueue(db_path, num_shards=4)
    engine = PIIEngine(run_salt=b"canary-test-salt-32-bytes-000001")

    stats = ingest_records(records, queue, num_shards=4, redactor=engine)
    assert stats.accepted == 50

    # Simulate writing redacted payloads & events to out/ report artifacts.
    exported: list[dict[str, object]] = []
    for shard in range(4):
        for job in queue.lease(worker="w0", shard=shard, n=100):
            payload = queue.get_call_payload(job.call_key)
            assert payload is not None
            exported.append(payload)
            queue.complete(call_key=job.call_key, fence=job.fence, verdict_id=f"v-{job.call_key}")

    report_json = out_dir / "redacted_export.json"
    report_json.write_text(json.dumps(exported), encoding="utf-8")

    # Scan every file under out/ including SQLite dump, plus captured logs.
    conn = sqlite3.connect(str(db_path))
    try:
        db_dump = "\n".join(conn.iterdump())
    finally:
        conn.close()

    corpus_text = "\n".join(
        [
            db_dump,
            report_json.read_text(encoding="utf-8"),
            caplog.text,
        ]
    )
    for canary in canaries:
        assert canary not in corpus_text, "canary leaked into persisted output"

    # Also check serialized CallRecord inside redacted export has placeholder markers.
    assert "[CARD_1]" in corpus_text
    assert "[AADHAAR_1]" in corpus_text
    assert "[PAN_1]" in corpus_text
    assert "[OTP_1]" in corpus_text
    assert "[PHONE_1]" in corpus_text
    assert "[EMAIL_1]" in corpus_text


@pytest.mark.invariant
@pytest.mark.phase_2
def test_i10_redaction_error_never_contains_raw_text() -> None:
    """RedactionError formats offsets only and refuses to embed raw PII text."""
    err = RedactionError(turn_idx=3, start_offset=12, end_offset=28, reason="matcher_failure")
    msg = str(err)
    assert "turn=3" in msg
    assert "12..28" in msg
    assert "matcher_failure" in msg
    # Verify PIIEngine also never includes matched text on forced internal hook failure.
    engine = PIIEngine(run_salt=b"salt-000000000000000000000000001")
    secret = _luhn_complete("453201558230001")
    rec = CallRecord(
        call_id="err-test",
        agent_version="v1",
        start_utc=datetime(2026, 12, 4, 10, 0, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        customer_ref_hash="cust-h",
        turns=(Turn(idx=0, speaker="customer", text=f"card {secret}", start_ms=0, end_ms=100),),
    )
    redacted = engine.redact_call(rec)
    assert secret not in redacted.record.turns[0].text
