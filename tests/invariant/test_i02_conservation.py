"""Invariant I-02: Conservation: ingested == audited + dead + pending + leased."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from aegis.ingest.ingestor import ingest_records
from aegis.queue.sqlite_queue import SQLiteQueue
from aegis.schema import ReasonCode


class QueueConservationMachine(RuleBasedStateMachine):
    """Stateful property test exercising queue transitions and conservation invariant."""

    def __init__(self) -> None:
        super().__init__()
        self._tmpdir = tempfile.TemporaryDirectory()
        self._now_ns = 1_000_000_000
        self.queue = SQLiteQueue(
            Path(self._tmpdir.name) / "stateful.db",
            num_shards=4,
            max_attempts=3,
            clock_ns=lambda: self._now_ns,
        )
        self.seq = 0
        self.leases: list[tuple[str, int]] = []
        self.known_call_ids: list[str] = []

    def teardown(self) -> None:
        self._tmpdir.cleanup()

    @rule(duplicate_existing=st.booleans(), conflict=st.booleans())
    def enqueue_call(self, duplicate_existing: bool, conflict: bool) -> None:
        if duplicate_existing and self.known_call_ids:
            call_id = self.known_call_ids[self.seq % len(self.known_call_ids)]
            text = f"variant-{self.seq}" if conflict else "steady-text"
        else:
            self.seq += 1
            call_id = f"call-{self.seq}"
            self.known_call_ids.append(call_id)
            text = "steady-text"

        rec = {
            "call_id": call_id,
            "agent_version": "v1.0.0",
            "start_utc": "2026-12-04T10:00:00Z",
            "customer_tz": "Asia/Kolkata",
            "language": "en",
            "customer_ref_hash": "cust-hmac-01",
            "turns": [
                {
                    "idx": 0,
                    "speaker": "agent",
                    "text": text,
                    "start_ms": 0,
                    "end_ms": 100,
                    "asr_conf": 0.99,
                }
            ],
            "tool_calls": [],
            "flags": {
                "consent_captured": True,
                "opt_out_registered": False,
                "transferred_to_human": False,
            },
        }
        ingest_records([rec], self.queue, num_shards=4)

    @rule(reason=st.sampled_from([ReasonCode.SCHEMA_INVALID, ReasonCode.TZ_INVALID]))
    def ingest_invalid_record(self, reason: ReasonCode) -> None:
        self.seq += 1
        bad = {"call_id": f"bad-{self.seq}"} if reason == ReasonCode.SCHEMA_INVALID else {
            "call_id": f"bad-{self.seq}",
            "agent_version": "v1.0.0",
            "start_utc": "2026-12-04T10:00:00Z",
            "customer_tz": "Invalid/Mars",
            "turns": [],
        }
        ingest_records([bad], self.queue, num_shards=4)

    @rule(shard=st.integers(min_value=0, max_value=3), n=st.integers(min_value=1, max_value=3))
    def lease_from_shard(self, shard: int, n: int) -> None:
        jobs = self.queue.lease(worker=f"w-{shard}", shard=shard, n=n, ttl_ns=500)
        for job in jobs:
            self.leases.append((job.call_key, job.fence))

    @rule(idx=st.integers(min_value=0, max_value=100), stale_delta=st.sampled_from([0, -1, 1]))
    def complete_leased(self, idx: int, stale_delta: int) -> None:
        if not self.leases:
            return
        call_key, fence = self.leases[idx % len(self.leases)]
        self.queue.complete(call_key=call_key, fence=max(0, fence + stale_delta), verdict_id="v1")

    @rule(idx=st.integers(min_value=0, max_value=100), stale_delta=st.sampled_from([0, -1]))
    def fail_leased(self, idx: int, stale_delta: int) -> None:
        if not self.leases:
            return
        call_key, fence = self.leases[idx % len(self.leases)]
        self.queue.fail(call_key=call_key, fence=max(0, fence + stale_delta), reason="transient")

    @rule(delta_ns=st.sampled_from([100, 600]))
    def advance_clock(self, delta_ns: int) -> None:
        self._now_ns += delta_ns

    @invariant()
    def check_conservation(self) -> None:
        c = self.queue.conservation()
        assert c.ingested >= 0
        assert c.audited >= 0
        assert c.dead >= 0
        assert c.pending >= 0
        assert c.leased >= 0
        assert c.ingested == c.audited + c.dead + c.pending + c.leased


@pytest.mark.invariant
@pytest.mark.property
@pytest.mark.phase_1
def test_i02_queue_conservation_stateful() -> None:
    """Verify conservation invariant across arbitrary interleavings of queue operations."""
    from hypothesis.stateful import run_state_machine_as_test

    run_state_machine_as_test(
        QueueConservationMachine,
        settings=settings(max_examples=40, stateful_step_count=30, deadline=None, database=None),
    )
