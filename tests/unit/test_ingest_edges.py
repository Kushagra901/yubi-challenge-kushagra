"""Unit and edge-case tests for P1 ingestion, schema, hashing, and queue (E01-E07, E39, E43)."""

from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from aegis.cli import main as cli_main
from aegis.ingest.hashing import (
    canonical_json,
    compute_content_hash,
    hmac_customer_ref,
    shard_for_call,
)
from aegis.ingest.ingestor import ingest_path, ingest_records
from aegis.queue.sqlite_queue import JobStatus, SQLiteQueue
from aegis.schema import MAX_CHARS, MAX_TURN_CHARS, MAX_TURNS, ReasonCode, parse_call_record


def _base_record(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "call_id": "call-edge-001",
        "agent_version": "agent-1.2.3",
        "start_utc": "2026-12-04T10:15:00Z",
        "customer_tz": "Asia/Kolkata",
        "language": "en",
        "customer_ref_hash": "cust-hmac-abc123",
        "turns": [
            {
                "idx": 0,
                "speaker": "agent",
                "text": "Good morning from Yubi Loans.",
                "start_ms": 0,
                "end_ms": 1200,
                "asr_conf": 0.99,
            },
            {
                "idx": 1,
                "speaker": "customer",
                "text": "Hello.",
                "start_ms": 1250,
                "end_ms": 1700,
                "asr_conf": 0.94,
            },
        ],
        "tool_calls": [
            {
                "name": "verify_dob",
                "args_hash": "args-hash-1",
                "status": "ok",
                "turn_idx": 1,
                "ts_ms": 1600,
            }
        ],
        "flags": {
            "consent_captured": True,
            "opt_out_registered": False,
            "transferred_to_human": False,
        },
    }
    base.update(overrides)
    return base


@pytest.mark.edge("E01")
@pytest.mark.phase_1
def test_e01_empty_one_turn_and_single_speaker_calls(tmp_path: Path) -> None:
    """E01: empty transcript, one-turn call, agent-only, and customer-only calls are valid."""
    records = [
        _base_record(call_id="c-empty", turns=[]),
        _base_record(
            call_id="c-one",
            turns=[{"idx": 0, "speaker": "agent", "text": "Hi", "start_ms": 0, "end_ms": 500}],
        ),
        _base_record(
            call_id="c-agent-only",
            turns=[
                {"idx": 0, "speaker": "agent", "text": "Hello?", "start_ms": 0, "end_ms": 400},
                {"idx": 1, "speaker": "agent", "text": "Goodbye.", "start_ms": 500, "end_ms": 900},
            ],
        ),
        _base_record(
            call_id="c-cust-only",
            turns=[
                {"idx": 0, "speaker": "customer", "text": "Hello?", "start_ms": 0, "end_ms": 400}
            ],
        ),
    ]
    queue = SQLiteQueue(tmp_path / "e01.db", num_shards=2)
    stats = ingest_records(records, queue, num_shards=2)
    assert stats.accepted == 4
    assert stats.rejected == 0


@pytest.mark.edge("E02")
@pytest.mark.phase_1
def test_e02_timezone_and_start_time_validation(tmp_path: Path) -> None:
    """E02: missing/unknown/invalid IANA tz or null/naive start_utc routed to DLQ."""
    bad_records = [
        _base_record(call_id="c-notz", customer_tz=None),
        _base_record(call_id="c-badtz", customer_tz="Mars/Olympus"),
        _base_record(call_id="c-nullstart", start_utc=None),
        _base_record(call_id="c-naive", start_utc="2026-12-04T10:00:00"),
    ]
    queue = SQLiteQueue(tmp_path / "e02.db", num_shards=2)
    stats = ingest_records(bad_records, queue, num_shards=2)
    assert stats.accepted == 0
    assert stats.rejected == 4
    dlq = queue.list_dead_letters()
    reasons = [d.reason for d in dlq]
    assert reasons.count(ReasonCode.TZ_INVALID) == 2
    assert reasons.count(ReasonCode.SCHEMA_INVALID) == 2


@pytest.mark.edge("E03")
@pytest.mark.phase_1
def test_e03_duplicate_dedupe_and_conflicting_duplicate(tmp_path: Path) -> None:
    """E03: identical duplicate dedupes; conflict stores both with CONFLICTING_DUPLICATE."""
    r1 = _base_record(call_id="c-dup")
    r1_exact = _base_record(call_id="c-dup", extra_ingest_note="different_unknown_field_ignored")
    r1_conflict = _base_record(
        call_id="c-dup",
        turns=[
            {
                "idx": 0,
                "speaker": "agent",
                "text": "Completely altered transcript.",
                "start_ms": 0,
                "end_ms": 1000,
            }
        ],
    )
    queue = SQLiteQueue(tmp_path / "e03.db", num_shards=2)
    stats = ingest_records([r1, r1_exact, r1_conflict], queue, num_shards=2)
    assert stats.accepted == 2
    assert stats.duplicates == 1
    assert stats.conflicting_duplicates == 1
    jobs = queue.list_jobs_for_call("c-dup")
    assert len(jobs) == 2
    assert len({j.call_key for j in jobs}) == 2
    assert any(j.conflicting_duplicate for j in jobs)


@pytest.mark.edge("E04")
@pytest.mark.phase_1
def test_e04_timestamps_out_of_order_overlapping_identical_and_negative(tmp_path: Path) -> None:
    """E04: out-of-order sorted stably + flagged reordered; negative duration rejected."""
    out_of_order = _base_record(
        call_id="c-ooo",
        turns=[
            {"idx": 1, "speaker": "customer", "text": "Second", "start_ms": 500, "end_ms": 900},
            {"idx": 0, "speaker": "agent", "text": "First", "start_ms": 100, "end_ms": 600},
            {"idx": 2, "speaker": "agent", "text": "Same ts", "start_ms": 500, "end_ms": 700},
        ],
    )
    parsed = parse_call_record(out_of_order)
    assert parsed.ok and parsed.record is not None
    assert parsed.reordered is True
    assert [t.idx for t in parsed.record.turns] == [0, 1, 2]

    neg_dur = _base_record(
        call_id="c-neg",
        turns=[{"idx": 0, "speaker": "agent", "text": "Bad", "start_ms": 500, "end_ms": 400}],
    )
    queue = SQLiteQueue(tmp_path / "e04.db", num_shards=2)
    stats = ingest_records([out_of_order, neg_dur], queue, num_shards=2)
    assert stats.accepted == 1
    assert stats.rejected == 1
    assert queue.list_dead_letters()[0].reason == ReasonCode.SCHEMA_INVALID


@pytest.mark.edge("E05")
@pytest.mark.phase_1
def test_e05_unknown_fields_and_missing_required_fields(tmp_path: Path) -> None:
    """E05: unknown fields captured without breaking hash; missing required fields go to DLQ."""
    with_extra = _base_record(call_id="c-extra", vendor_tag="sip-gw-9", custom_meta={"x": 1})
    without_extra = _base_record(call_id="c-extra")

    p1 = parse_call_record(with_extra)
    p2 = parse_call_record(without_extra)
    assert p1.ok and p1.record is not None
    assert p2.ok and p2.record is not None
    assert p1.record.unknown_fields == {"vendor_tag": "sip-gw-9", "custom_meta": {"x": 1}}
    assert compute_content_hash(p1.record) == compute_content_hash(p2.record)

    missing_req = {"agent_version": "v1", "turns": []}
    queue = SQLiteQueue(tmp_path / "e05.db", num_shards=2)
    stats = ingest_records([with_extra, missing_req], queue, num_shards=2)
    assert stats.accepted == 1
    assert stats.rejected == 1
    assert stats.unknown_fields_count == 2
    dlq = queue.list_dead_letters()
    assert dlq[0].reason == ReasonCode.SCHEMA_INVALID
    assert "call_id" in dlq[0].detail


@pytest.mark.edge("E06")
@pytest.mark.phase_1
def test_e06_limits_binary_garbage_and_invalid_utf8(tmp_path: Path) -> None:
    """E06: oversized calls (>MAX_TURNS/MAX_CHARS/MAX_TURN_CHARS), binary & bad UTF-8 -> DLQ."""
    # Directory of JSON + JSONL tests
    bad_utf8 = tmp_path / "bad.jsonl"
    valid_line = json.dumps(_base_record(call_id="c-good")).encode("utf-8")
    bad_utf8_line = b'{"call_id":"bad-utf8","text":"\xff\xfe\xfd"}\n'
    binary_line = b"\x00\x01\x02\x80\xffnot-json\n"
    bad_utf8.write_bytes(valid_line + b"\n" + bad_utf8_line + binary_line)

    queue = SQLiteQueue(tmp_path / "e06.db", num_shards=2)
    stats = ingest_path(bad_utf8, queue, num_shards=2)
    assert stats.accepted == 1
    assert stats.rejected == 2
    dlq_reasons = {d.reason for d in queue.list_dead_letters()}
    assert ReasonCode.ENCODING_INVALID in dlq_reasons

    # Oversized turn count & char limits (without needing huge memory allocation for test)
    too_many_turns = _base_record(
        call_id="c-many",
        turns=[
            {"idx": i, "speaker": "agent", "text": "x", "start_ms": i, "end_ms": i + 1}
            for i in range(MAX_TURNS + 1)
        ],
    )
    too_long_turn = _base_record(
        call_id="c-long-turn",
        turns=[
            {
                "idx": 0,
                "speaker": "agent",
                "text": "a" * (MAX_TURN_CHARS + 1),
                "start_ms": 0,
                "end_ms": 100,
            }
        ],
    )
    too_many_chars = _base_record(
        call_id="c-big-chars",
        turns=[
            {
                "idx": i,
                "speaker": "agent",
                "text": "b" * 40_000,
                "start_ms": i,
                "end_ms": i + 1,
            }
            for i in range((MAX_CHARS // 40_000) + 1)
        ],
    )
    stats2 = ingest_records([too_many_turns, too_long_turn, too_many_chars], queue, num_shards=2)
    assert stats2.rejected == 3
    assert all(
        d.reason == ReasonCode.TOO_LARGE for d in queue.list_dead_letters()[-3:]
    )


@pytest.mark.edge("E07")
@pytest.mark.phase_1
def test_e07_concurrent_lease_same_shard_and_directory_loader(tmp_path: Path) -> None:
    """E07: two workers racing on the same shard never lease the same call simultaneously."""
    json_dir = tmp_path / "json_dir"
    json_dir.mkdir()
    for i in range(10):
        (json_dir / f"call_{i:02d}.json").write_text(
            json.dumps(_base_record(call_id=f"concurrent-{i}")), encoding="utf-8"
        )

    queue = SQLiteQueue(tmp_path / "e07.db", num_shards=1)
    stats = ingest_path(json_dir, queue, num_shards=1)
    assert stats.accepted == 10

    def _grab(worker_name: str) -> list[str]:
        leased = queue.lease(worker=worker_name, shard=0, n=10, ttl_ns=5_000_000_000)
        return [j.call_key for j in leased]

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_grab, "worker-A")
        f2 = pool.submit(_grab, "worker-B")
        k1, k2 = f1.result(), f2.result()

    assert set(k1).isdisjoint(set(k2))
    assert len(k1) + len(k2) == 10


@pytest.mark.edge("E39")
@pytest.mark.phase_1
def test_e39_poison_message_dead_after_three_attempts_without_blocking_shard(
    tmp_path: Path,
) -> None:
    """E39: poison job dies after MAX_ATTEMPTS=3 with POISON and never starves healthy jobs."""
    queue = SQLiteQueue(tmp_path / "poison.db", num_shards=1, max_attempts=3)
    ingest_records(
        [_base_record(call_id="poison-call"), _base_record(call_id="healthy-call")],
        queue,
        num_shards=1,
    )

    for attempt in range(3):
        jobs = queue.lease(worker="w1", shard=0, n=2, ttl_ns=5_000_000_000)
        for job in jobs:
            if job.call_id == "poison-call":
                queue.fail(call_key=job.call_key, fence=job.fence, reason="simulated crash")
            else:
                queue.complete(call_key=job.call_key, fence=job.fence, verdict_id="ok-verdict")
        assert attempt < 3

    poison_jobs = queue.list_jobs_for_call("poison-call")
    healthy_jobs = queue.list_jobs_for_call("healthy-call")
    assert poison_jobs[0].status == JobStatus.DEAD
    assert poison_jobs[0].reason == ReasonCode.POISON.value
    assert healthy_jobs[0].status == JobStatus.DONE

    cons = queue.conservation()
    assert cons.ingested == 2
    assert cons.audited == 1
    assert cons.dead == 1
    assert cons.pending == 0
    assert cons.leased == 0


@pytest.mark.edge("E43")
@pytest.mark.phase_1
def test_hashing_determinism_and_no_raw_customer_id_stored(tmp_path: Path) -> None:
    """Verify NFC canonical JSON, deterministic shard hashing, and raw customer_id redaction."""
    # NFC vs NFD should produce identical canonical JSON and content_hash
    r_nfc = _base_record(
        call_id="c-norm",
        turns=[{"idx": 0, "speaker": "agent", "text": "\u00e9", "start_ms": 0, "end_ms": 100}],
    )
    r_nfd = _base_record(
        call_id="c-norm",
        turns=[{"idx": 0, "speaker": "agent", "text": "e\u0301", "start_ms": 0, "end_ms": 100}],
    )
    p_nfc = parse_call_record(r_nfc)
    p_nfd = parse_call_record(r_nfd)
    assert p_nfc.record is not None and p_nfd.record is not None
    assert compute_content_hash(p_nfc.record) == compute_content_hash(p_nfd.record)
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    assert shard_for_call("call-xyz", 8) == shard_for_call("call-xyz", 8)

    # Raw customer_id must be HMAC'd and stripped everywhere before storage
    raw_secret_id = "RAW-CUSTOMER-PHONE-9988776655"
    with_raw = _base_record(call_id="c-pii")
    del with_raw["customer_ref_hash"]
    with_raw["customer_id"] = raw_secret_id
    db_path = tmp_path / "pii_check.db"
    queue = SQLiteQueue(db_path, num_shards=2)
    stats = ingest_records([with_raw], queue, num_shards=2)
    assert stats.accepted == 1

    conn = sqlite3.connect(str(db_path))
    try:
        dump_text = "\n".join(conn.iterdump())
    finally:
        conn.close()
    assert raw_secret_id not in dump_text
    assert hmac_customer_ref(raw_secret_id) in dump_text


@pytest.mark.phase_1
def test_cli_ingest_command_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify `aegis ingest --input ... --db ... --json` works cleanly."""
    src_file = tmp_path / "in.jsonl"
    src_file.write_text(json.dumps(_base_record(call_id="cli-1")) + "\n", encoding="utf-8")
    db_file = tmp_path / "cli.db"
    rc = cli_main(["ingest", "--input", str(src_file), "--db", str(db_file), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["command"] == "ingest"
    assert out["status"] == "ok"
    assert out["accepted"] == 1
