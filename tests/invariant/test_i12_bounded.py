"""Invariant I-12: Bounded CPU & memory on ReDoS patterns, 5 MB strings, and 200k turns."""

from __future__ import annotations

import time
import tracemalloc
from datetime import UTC, datetime

import pytest

from aegis.automata.dfa import compile_regex
from aegis.automata.regex_parser import PolicyError, parse_regex
from aegis.monitors.runner import MonitorRunner
from aegis.policy.dsl import load_policy_pack
from aegis.schema import CallRecord, Turn


@pytest.mark.invariant
@pytest.mark.edge("E29")
@pytest.mark.phase_3
def test_i12_redos_pattern_5mb_linear_time_and_bounded_memory() -> None:
    """(a+)+$ over 5 MB of 'a' finishes in < 2.0s with bounded memory; backrefs rejected."""
    with pytest.raises(PolicyError):
        parse_regex(r"(a+)\1")

    cre = compile_regex(r"(a+)+$")
    evil_fail = ("a" * 5_000_000) + "!"
    evil_pass = "a" * 5_000_000

    tracemalloc.start()
    t0 = time.monotonic()
    assert cre.search(evil_fail) is False
    assert cre.search(evil_pass) is True
    elapsed = time.monotonic() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert elapsed < 2.0, f"5MB DFA scan took {elapsed:.3f}s"
    assert peak_bytes < 64_000_000, f"peak memory {peak_bytes} exceeded 64MB"


@pytest.mark.invariant
@pytest.mark.edge("E06")
@pytest.mark.phase_3
def test_i12_200k_turns_streaming_under_two_seconds() -> None:
    """Evaluating 200,000 turns through MonitorRunner finishes under 2.0s with constant state."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    runner = MonitorRunner(pack)
    record = CallRecord(
        call_id="i12-200k",
        agent_version="v1",
        start_utc=datetime(2026, 12, 4, 10, 0, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        customer_ref_hash="cust-h",
        turns=(
            Turn(
                idx=0,
                speaker="agent",
                text="Hello, this is Priya from Yubi Loans. This call is recorded.",
                start_ms=0,
                end_ms=100,
            ),
            Turn(
                idx=1,
                speaker="customer",
                text="Okay I consent, please go ahead.",
                start_ms=110,
                end_ms=200,
            ),
        ),
    )

    state = runner.init_call(record)
    base_turns = [
        Turn(idx=0, speaker="agent", text="Checking your schedule now.", start_ms=0, end_ms=50),
        Turn(idx=1, speaker="customer", text="Alright thank you.", start_ms=60, end_ms=100),
    ]
    t0 = time.monotonic()
    for i in range(200_000):
        state = runner.step_turn(state, base_turns[i & 1], turn_idx=i)
    res = runner.finalize_call(state)
    elapsed = time.monotonic() - t0

    assert elapsed < 2.0, f"200k streaming turns took {elapsed:.3f}s"
    assert res is not None
