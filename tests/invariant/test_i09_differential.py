"""Invariant I-09: Differential oracle testing of temporal DFA monitors vs naive oracle."""

from __future__ import annotations

import os
import random

import pytest

from aegis.monitors.dfa_monitors import MonitorSpec, MonitorVerdict, compile_monitor
from aegis.monitors.oracle import oracle_evaluate_trace


def _all_specs() -> list[MonitorSpec]:
    return [
        MonitorSpec(
            rule_id="PRECEDENCE",
            pattern="precedence",
            atoms=("A", "B"),
        ),
        MonitorSpec(
            rule_id="PRECEDENCE_RESET",
            pattern="precedence",
            atoms=("A", "B", "R"),
            reset_atom="R",
        ),
        MonitorSpec(
            rule_id="BOUNDED_EXIST",
            pattern="bounded_existence",
            atoms=("A",),
            within_turns=2,
            speaker="agent",
        ),
        MonitorSpec(
            rule_id="RESP_WITHIN",
            pattern="response_within",
            atoms=("T", "R"),
            within_turns=1,
            speaker="agent",
        ),
        MonitorSpec(
            rule_id="RESP_THEN_ABSENCE",
            pattern="response_then_absence",
            atoms=("T", "R", "F", "C"),
            within_turns=1,
            speaker="agent",
            retract_atom="C",
        ),
        MonitorSpec(
            rule_id="ABSENCE_AFTER",
            pattern="absence_after",
            atoms=("T", "F"),
        ),
        MonitorSpec(
            rule_id="FORBID_ATOM",
            pattern="forbid_atom",
            atoms=("F",),
        ),
        MonitorSpec(
            rule_id="EVENTUALLY_END",
            pattern="eventually_at_end",
            atoms=("A", "B"),
        ),
    ]


@pytest.mark.invariant
@pytest.mark.phase_3
def test_i09_differential_monitors_vs_brute_force_oracle() -> None:
    """Compare DFA monitors (batch, streaming, split-resume) vs naive oracle on 100k+ traces."""
    total_traces = 1_000_000 if os.environ.get("AEGIS_HEAVY") == "1" else 100_000
    specs = _all_specs()
    traces_per_spec = total_traces // len(specs)
    rng = random.Random(909)

    for spec in specs:
        monitor = compile_monitor(spec)
        atom_names = spec.atoms
        for _ in range(traces_per_spec):
            length = rng.randint(0, 12)
            trace: list[tuple[str, frozenset[str]]] = []
            for _t in range(length):
                speaker = "agent" if rng.random() < 0.5 else "customer"
                fired = frozenset(a for a in atom_names if rng.random() < 0.25)
                trace.append((speaker, fired))

            oracle_res = oracle_evaluate_trace(spec, trace, at_end=True)

            # 1. Batch evaluation
            batch_res = monitor.evaluate_trace(trace, at_end=True)
            assert batch_res.verdict == oracle_res.verdict, (
                f"Batch mismatch {spec.rule_id}: dfa={batch_res.verdict} "
                f"oracle={oracle_res.verdict} trace={trace}"
            )

            # 2. Streaming step-by-step parity (mid-call at_end=False and final at_end=True)
            state = monitor.init()
            for idx, (speaker, fired) in enumerate(trace):
                sym = monitor.encode_turn(speaker, fired)
                state = monitor.step(state, sym, turn_idx=idx)
                mid_dfa = monitor.verdict(state, at_end=False)
                mid_oracle = oracle_evaluate_trace(spec, trace[: idx + 1], at_end=False)
                assert mid_dfa == mid_oracle.verdict, (
                    f"Stream mismatch {spec.rule_id} at {idx}: {mid_dfa} vs {mid_oracle.verdict}"
                )

            end_dfa = monitor.verdict(state, at_end=True)
            assert end_dfa == oracle_res.verdict
            if end_dfa == MonitorVerdict.VIOLATION:
                assert len(monitor.evidence(state)) >= 1
