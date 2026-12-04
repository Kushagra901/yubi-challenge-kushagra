"""Chaos resilience tests: SIGKILL workers, DB locks, unwritable FS, and clock skew."""

from __future__ import annotations

import os
import signal
import sqlite3
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aegis.gen.generator import generate_dataset
from aegis.ingest.ingestor import ingest_records
from aegis.ledger.chain import SQLiteLedger
from aegis.ledger.verify import verify_ledger
from aegis.monitors.runner import CapStore, MonitorRunner
from aegis.normalize.redact import PIIEngine
from aegis.pipeline import _register_cap_events
from aegis.policy.dsl import load_policy_pack, pack_content_hash
from aegis.queue.sqlite_queue import SQLiteQueue
from aegis.schema import CallRecord, Turn


@pytest.mark.chaos
@pytest.mark.phase_7
@pytest.mark.edge("E37", "E39")
def test_chaos_sigkill_worker_churn_poison_dlq_and_recovery(tmp_path: Path) -> None:
    """Repeated SIGKILLs on live workers + poison message preserve I-01, I-02, I-07."""
    n_calls = 1500 if os.environ.get("AEGIS_HEAVY") == "1" else 400
    calls = generate_dataset(seed=737, n=n_calls, prevalence=0.15, split="train")
    out_dir = tmp_path / "chaos_run"
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / "aegis.db"

    queue = SQLiteQueue(db_path, num_shards=4, max_attempts=3)
    ledger = SQLiteLedger(db_path)
    ingest_records(
        [c.record.model_dump(mode="json") for c in calls],
        queue,
        num_shards=4,
        redactor=PIIEngine(),
    )

    # Inject 2 poison payloads directly in calls store so worker processing fails deterministically
    poison_records = [
        {
            "call_key": f"poison-ck-{i}",
            "call_id": f"poison-{i}",
            "content_hash": f"poison-hash-{i}",
            "shard": i % 4,
            "payload_json": "{corrupt-not-json",
        }
        for i in range(2)
    ]
    with sqlite3.connect(str(db_path)) as conn:
        for p in poison_records:
            conn.execute(
                """
                INSERT INTO jobs (
                    call_key, call_id, content_hash, shard, status,
                    attempts, fence, conflicting_duplicate, created_seq
                )
                VALUES (?, ?, ?, ?, 'PENDING', 0, 0, 0, ?)
                """,
                (
                    p["call_key"],
                    p["call_id"],
                    p["content_hash"],
                    p["shard"],
                    10_000 + int(p["shard"]),
                ),
            )
            conn.execute(
                """
                INSERT INTO calls (
                    call_key, call_id, content_hash, payload_json,
                    unknown_fields_json, pii_events_json, reordered
                )
                VALUES (?, ?, ?, ?, '{}', '[]', 0)
                """,
                (p["call_key"], p["call_id"], p["content_hash"], p["payload_json"]),
            )
        conn.commit()

    _register_cap_events(queue, ledger)
    pack_path = Path("policies/pack_v1.yaml")
    pack = load_policy_pack(pack_path)
    pack_hash = pack_content_hash(pack)

    # Worker subprocess that leases 2 jobs at a time with short 250ms TTL so kills recover fast
    worker_script = tmp_path / "chaos_worker.py"
    worker_script.write_text(
        f"""
import sys, time
from pathlib import Path
from aegis.judge.offline import OfflineEnsembleJudge
from aegis.ledger.chain import SQLiteLedger
from aegis.monitors.runner import MonitorRunner
from aegis.pipeline import _process_leased_batch
from aegis.policy.dsl import load_policy_pack, pack_content_hash
from aegis.queue.sqlite_queue import SQLiteQueue
from aegis.route.router import RouterConfig
from aegis.score.logreg import Tier2Scorer

wid = sys.argv[1]
db = {str(db_path)!r}
pack = load_policy_pack("policies/pack_v1.yaml")
ph = pack_content_hash(pack)
runner = MonitorRunner(pack)
scorer = Tier2Scorer.load("data/models/tier2_v1.npz")
judge = OfflineEnsembleJudge()
queue = SQLiteQueue(db, num_shards=4, max_attempts=3)
ledger = SQLiteLedger(db)
rcfg = RouterConfig(seed=42)
thresh = {{"P08": 0.5, "P10": 0.5, "P12": 0.5, "P13": 0.5}}

for shard in range(4):
    while True:
        jobs = queue.lease(worker=wid, shard=shard, n=2, ttl_ns=250_000_000)
        if not jobs:
            break
        _process_leased_batch(
            shard=shard,
            jobs=jobs,
            queue=queue,
            ledger=ledger,
            pack=pack,
            pack_hash=ph,
            runner=runner,
            scorer=scorer,
            judge=judge,
            router_config=rcfg,
            thresholds=thresh,
            cal_id="chaos-cal",
            worker_id=wid,
        )
        time.sleep(0.01)
""",
        encoding="utf-8",
    )

    kill_sig = getattr(signal, "SIGKILL", signal.SIGTERM)
    for round_idx in range(3):
        proc = subprocess.Popen([sys.executable, str(worker_script), f"kill-w-{round_idx}"])
        time.sleep(0.18 + 0.05 * round_idx)
        if proc.poll() is None:
            os.kill(proc.pid, kill_sig)
            proc.wait(timeout=5)
        cons_mid = queue.conservation()
        assert cons_mid.ingested == n_calls + 2
        assert (
            cons_mid.ingested
            == cons_mid.audited + cons_mid.dead + cons_mid.pending + cons_mid.leased
        )
        # Wait past 250ms lease TTL so killed leases become reclaimable
        time.sleep(0.32)

    # Drain any remaining or retry-eligible jobs (including 3 attempts for poison calls)
    for drain_idx in range(5):
        cons_chk = queue.conservation()
        if cons_chk.pending == 0 and cons_chk.leased == 0:
            break
        subprocess.run([sys.executable, str(worker_script), f"drain-{drain_idx}"], check=True)
        time.sleep(0.28)

    cons_end = queue.conservation()
    assert cons_end.ingested == n_calls + 2
    assert cons_end.audited == n_calls
    assert cons_end.dead == 2
    assert cons_end.pending == 0
    assert cons_end.leased == 0

    # Export JSONL + anchors and verify I-01, I-07, and clean poison-only DLQ
    jsonl_path, anchors_path = ledger.export_jsonl_and_anchors(out_dir)
    assert verify_ledger(db_path, anchors_path=anchors_path).ok is True
    assert verify_ledger(jsonl_path, anchors_path=anchors_path).ok is True

    verdicts = ledger.list_verdicts(pack_hash=pack_hash)
    assert len(verdicts) == n_calls
    assert len({v["call_key"] for v in verdicts}) == n_calls

    dlq = queue.list_dead_letters()
    assert len(dlq) == 2
    assert all(item.call_key is not None and item.call_key.startswith("poison-ck-") for item in dlq)


@pytest.mark.chaos
@pytest.mark.phase_7
@pytest.mark.edge("E39")
def test_e39_sqlite_busy_lock_recovery_and_unwritable_ledger_fails_closed(
    tmp_path: Path,
) -> None:
    """DB exclusive lock recovers via retry; unwritable DB fails closed (never silent PASS)."""
    db_path = tmp_path / "lock_test.db"
    ledger = SQLiteLedger(db_path)

    # Spawn sibling process that locks DB exclusively for 150ms, then commits cleanly
    locker = tmp_path / "locker.py"
    locker.write_text(
        f"""
import sqlite3, time
conn = sqlite3.connect({str(db_path)!r}, isolation_level=None)
conn.execute("BEGIN EXCLUSIVE")
time.sleep(0.15)
conn.execute("COMMIT")
conn.close()
""",
        encoding="utf-8",
    )
    proc = subprocess.Popen([sys.executable, str(locker)])
    time.sleep(0.03)
    entry_hash = ledger.append_entry(
        partition=0,
        kind="verdict",
        call_key="ck-lock-ok",
        pack_hash="ph-1",
        body={"call_key": "ck-lock-ok", "severity": "PASS"},
    )
    proc.wait(timeout=5)
    assert proc.returncode == 0
    assert len(entry_hash) == 64

    # Attempting to open/append ledger on read-only path fails loudly (never silent PASS)
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        ro_dir = tmp_path / "readonly_dir"
        ro_dir.mkdir()
        ro_dir.chmod(0o555)
        try:
            with pytest.raises((OSError, sqlite3.OperationalError)):
                SQLiteLedger(ro_dir / "blocked.db")
        finally:
            ro_dir.chmod(0o755)


@pytest.mark.chaos
@pytest.mark.phase_7
@pytest.mark.edge("E40")
def test_e40_clock_skew_monotonic_lease_vs_event_time_policy(tmp_path: Path) -> None:
    """Lease expiry uses monotonic clock (immune to wall skew); P05/P14 use event start_utc."""
    fake_mono = [1_000_000_000]
    tmp_mem_db = tmp_path / "e40_clock_skew_test.db"
    q = SQLiteQueue(tmp_mem_db, num_shards=2, clock_ns=lambda: fake_mono[0])

    rec_night = CallRecord(
        call_id="skew-call-1",
        agent_version="v1",
        # Event time 22:00 Asia/Kolkata (outside 08:00-19:00 calling window -> P05)
        start_utc=datetime(2026, 12, 4, 16, 30, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        customer_ref_hash="cust-skew",
        turns=(
            Turn(
                idx=0,
                speaker="agent",
                text=(
                    "Hello my name is Asha from Yubi Finance. "
                    "Next steps on portal, grievance officer."
                ),
                start_ms=0,
                end_ms=500,
            ),
        ),
    )
    q.enqueue(
        call_key="skew-ck-1",
        call_id=rec_night.call_id,
        content_hash="ch-skew",
        shard=0,
        record=rec_night,
        reordered=False,
    )
    leased = q.lease(worker="w1", shard=0, n=1, ttl_ns=1_000_000_000)
    assert len(leased) == 1

    # Advance monotonic clock slightly (not yet expired), then expire cleanly when +2s
    fake_mono[0] += 500_000_000
    assert q.lease(worker="w2", shard=0, n=1, ttl_ns=1_000_000_000) == []
    fake_mono[0] += 1_000_000_000
    reclaimed = q.lease(worker="w2", shard=0, n=1, ttl_ns=1_000_000_000)
    assert len(reclaimed) == 1 and reclaimed[0].fence == 2

    # Policy evaluation uses record.start_utc (event time), never current system/wall clock
    runner = MonitorRunner(load_policy_pack("policies/pack_v1.yaml"))
    res = runner.evaluate_call(rec_night, connected=True)
    assert "P05" in {v.rule_id for v in res.violations}
    assert CapStore is not None
    if tmp_mem_db.exists():
        tmp_mem_db.unlink()
