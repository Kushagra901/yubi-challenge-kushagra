"""Invariant I-05: Severity monotonicity (appending turns never lowers VIOLATION to OK)."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aegis.monitors.dfa_monitors import MonitorSpec, MonitorVerdict, compile_monitor

_SAFETY_SPECS = [
    MonitorSpec(rule_id="P_PREC", pattern="precedence", atoms=("A", "B")),
    MonitorSpec(
        rule_id="P_RESP",
        pattern="response_within",
        atoms=("T", "R"),
        within_turns=1,
        speaker="agent",
    ),
    MonitorSpec(
        rule_id="P_RTA",
        pattern="response_then_absence",
        atoms=("T", "R", "F", "C"),
        within_turns=1,
        speaker="agent",
        retract_atom="C",
    ),
    MonitorSpec(rule_id="P_ABS", pattern="absence_after", atoms=("T", "F")),
    MonitorSpec(rule_id="P_FORBID", pattern="forbid_atom", atoms=("F",)),
    MonitorSpec(
        rule_id="P_BOUND",
        pattern="bounded_existence",
        atoms=("A",),
        within_turns=2,
        speaker="agent",
    ),
]

_TURN_ST = st.tuples(
    st.sampled_from(["agent", "customer"]),
    st.frozensets(st.sampled_from(["A", "B", "T", "R", "F", "C"])),
)


@pytest.mark.invariant
@pytest.mark.property
@pytest.mark.phase_3
@given(
    spec_idx=st.integers(min_value=0, max_value=len(_SAFETY_SPECS) - 1),
    prefix=st.lists(_TURN_ST, min_size=0, max_size=10),
    suffix=st.lists(_TURN_ST, min_size=1, max_size=8),
)
@settings(max_examples=300, deadline=None, database=None)
def test_i05_appending_turns_never_lowers_violation(
    spec_idx: int,
    prefix: list[tuple[str, frozenset[str]]],
    suffix: list[tuple[str, frozenset[str]]],
) -> None:
    """Once any safety monitor enters VIOLATION, appending arbitrary turns keeps it VIOLATION."""
    spec = _SAFETY_SPECS[spec_idx]
    mon = compile_monitor(spec)

    # Check streaming monotonicity (at_end=False) and post-violation end monotonicity.
    state = mon.init()
    for idx, (speaker, fired) in enumerate(prefix):
        state = mon.step(state, mon.encode_turn(speaker, fired), turn_idx=idx)
    v_prefix_stream = mon.verdict(state, at_end=False)
    v_prefix_end = mon.verdict(state, at_end=True)

    for offset, (speaker, fired) in enumerate(suffix):
        state = mon.step(state, mon.encode_turn(speaker, fired), turn_idx=len(prefix) + offset)
    v_full_stream = mon.verdict(state, at_end=False)
    v_full_end = mon.verdict(state, at_end=True)

    if v_prefix_stream == MonitorVerdict.VIOLATION:
        assert v_full_stream == MonitorVerdict.VIOLATION
        assert v_full_end == MonitorVerdict.VIOLATION

    # For safety properties with no early-end deadline ambiguity:
    if spec.pattern in {"precedence", "absence_after", "forbid_atom"}:
        if v_prefix_end == MonitorVerdict.VIOLATION:
            assert v_full_end == MonitorVerdict.VIOLATION
