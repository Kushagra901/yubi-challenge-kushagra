"""Invariant I-01: Exactly one terminal verdict per (call_id, content_hash, pack_hash)."""

from __future__ import annotations

import json
import random
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest


def _make_call_dict(i: int) -> dict[str, object]:
    return {
        "call_id": f"call-{i:05d}",
        "agent_version": "v1.0.0",
        "start_utc": "2026-12-04T10:00:00Z",
        "customer_tz": "Asia/Kolkata",
        "language": "en",
        "customer_ref_hash": f"custhash-{i % 250:04d}",
        "turns": [
            {
                "idx": 0,
                "speaker": "agent",
                "text": f"Hello, this is Alex from Yubi regarding call {i}.",
                "start_ms": 0,
                "end_ms": 1200,
                "asr_conf": 0.98,
            },
            {
                "idx": 1,
                "speaker": "customer",
                "text": "Okay, go ahead.",
                "start_ms": 1300,
                "end_ms": 2100,
                "asr_conf": 0.95,
            },
        ],
        "tool_calls": [],
        "flags": {
            "consent_captured": True,
            "opt_out_registered": False,
            "transferred_to_human": False,
        },
    }


_WORKER_SCRIPT = """
import os
import random
import sqlite3
import sys
import time
from aegis.queue.sqlite_queue import SQLiteQueue

db_path = sys.argv[1]
shard = int(sys.argv[2])
worker_id = sys.argv[3]
seed = int(sys.argv[4])
pack_hash = sys.argv[5]
rng = random.Random(seed)
q = SQLiteQueue(db_path, num_shards=8)

while True:
    leased = q.lease(worker=worker_id, shard=shard, n=10, ttl_ns=60_000_000)
    if not leased:
        break
    for job in leased:
        roll = rng.random()
        if roll < 0.01:
            os._exit(1)  # crash after lease
        verdict_id = f"v-{job.call_key[:16]}-{pack_hash[:8]}"
        if roll < 0.02:
            os._exit(1)  # crash after compute
        # Stub verdict write guarded by UNIQUE(call_key, pack_hash)
        q.record_stub_verdict(
            call_key=job.call_key,
            pack_hash=pack_hash,
            verdict_id=verdict_id,
            fence=job.fence,
        )
        if roll < 0.03:
            os._exit(1)  # crash after write, before complete
        q.complete(call_key=job.call_key, fence=job.fence, verdict_id=verdict_id)
"""


@pytest.mark.invariant
@pytest.mark.phase_1
def test_i01_exactly_once_under_duplicates_and_worker_crashes(tmp_path: Path) -> None:
    """Ingest 2000 calls (1-5x dupes), crash 8 shard workers via os._exit, assert 1 verdict/key."""
    from aegis.ingest.ingestor import ingest_path
    from aegis.queue.sqlite_queue import SQLiteQueue

    rng = random.Random(20261204)
    records: list[str] = []
    for i in range(2000):
        line = json.dumps(_make_call_dict(i), separators=(",", ":"))
        repeats = rng.randint(1, 5)
        for _ in range(repeats):
            records.append(line)
    rng.shuffle(records)

    jsonl_path = tmp_path / "calls.jsonl"
    jsonl_path.write_text("\n".join(records) + "\n", encoding="utf-8")

    db_path = tmp_path / "queue.db"
    queue = SQLiteQueue(db_path, num_shards=8)
    stats = ingest_path(jsonl_path, queue, num_shards=8)

    assert stats.accepted == 2000
    assert stats.duplicates == len(records) - 2000
    assert stats.rejected == 0

    pack_hash = "pack-v1-stub-hash"
    worker_file = tmp_path / "worker.py"
    worker_file.write_text(_WORKER_SCRIPT, encoding="utf-8")

    # Run 8 shard workers in parallel; restart crashed workers until all shards drain.
    attempt = 0
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        cons = queue.conservation()
        if cons.pending == 0 and cons.leased == 0:
            break

        procs: list[tuple[int, subprocess.Popen[bytes]]] = []
        for shard in range(8):
            attempt += 1
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(worker_file),
                    str(db_path),
                    str(shard),
                    f"w-{shard}-{attempt}",
                    str(1000 + attempt),
                    pack_hash,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            procs.append((shard, proc))

        for _, proc in procs:
            _, stderr = proc.communicate(timeout=30)
            assert proc.returncode in (0, 1), stderr.decode("utf-8", errors="replace")

        # Wait briefly so any crashed worker's 60ms lease expires before next wave.
        time.sleep(0.08)

    final_cons = queue.conservation()
    assert final_cons.ingested == 2000
    assert final_cons.audited == 2000
    assert final_cons.dead == 0
    assert final_cons.pending == 0
    assert final_cons.leased == 0

    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT call_key, COUNT(*) FROM stub_verdicts WHERE pack_hash = ? GROUP BY call_key",
            (pack_hash,),
        ).fetchall()
    finally:
        conn.close()

    assert len(rows) == 2000
    assert all(count == 1 for _, count in rows)


@pytest.mark.invariant
@pytest.mark.phase_1
def test_i01_stale_fence_cannot_complete_or_overwrite(tmp_path: Path) -> None:
    """A worker holding an expired fence must fail complete() and stub verdict write."""
    from aegis.ingest.ingestor import ingest_records
    from aegis.queue.sqlite_queue import SQLiteQueue

    now_ns = [1_000_000_000]
    queue = SQLiteQueue(tmp_path / "fence.db", num_shards=1, clock_ns=lambda: now_ns[0])
    ingest_records([_make_call_dict(1)], queue, num_shards=1)

    job_w1 = queue.lease(worker="w1", shard=0, n=1, ttl_ns=100)
    assert len(job_w1) == 1
    assert job_w1[0].fence == 1

    # Advance clock past TTL so w2 reclaims with fence=2.
    now_ns[0] += 500
    job_w2 = queue.lease(worker="w2", shard=0, n=1, ttl_ns=100)
    assert len(job_w2) == 1
    assert job_w2[0].fence == 2

    # Stale w1 returns and attempts to write verdict + complete with old fence=1.
    assert (
        queue.record_stub_verdict(
            call_key=job_w1[0].call_key,
            pack_hash="p1",
            verdict_id="stale-verdict",
            fence=1,
        )
        is False
    )
    assert queue.complete(call_key=job_w1[0].call_key, fence=1, verdict_id="stale-verdict") is False

    # Active w2 succeeds with fence=2.
    assert (
        queue.record_stub_verdict(
            call_key=job_w2[0].call_key,
            pack_hash="p1",
            verdict_id="fresh-verdict",
            fence=2,
        )
        is True
    )
    assert queue.complete(call_key=job_w2[0].call_key, fence=2, verdict_id="fresh-verdict") is True

    cons = queue.conservation()
    assert cons.ingested == 1
    assert cons.audited == 1
    assert cons.pending == 0
    assert cons.leased == 0
    assert cons.dead == 0
