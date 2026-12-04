"""Naive brute-force temporal oracle used only in differential verification (I-09)."""

from __future__ import annotations

from collections.abc import Sequence

from aegis.monitors.dfa_monitors import MonitorResult, MonitorSpec, MonitorVerdict


def oracle_evaluate_trace(
    spec: MonitorSpec,
    trace: Sequence[tuple[str, frozenset[str]]],
    *,
    at_end: bool = True,
) -> MonitorResult:
    """Evaluate trace straight from English semantics without automata or tables."""
    p = spec.pattern

    if p == "precedence":
        atom_a = spec.atoms[0]
        atom_b = spec.atoms[1]
        reset = spec.reset_atom
        have_a = False
        for idx, (_, fired) in enumerate(trace):
            if reset is not None and reset in fired:
                have_a = False
            elif atom_a in fired:
                have_a = True
            if atom_b in fired and not have_a:
                return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (idx,))
        return MonitorResult(spec.rule_id, MonitorVerdict.OK, ())

    if p == "bounded_existence":
        req = set(spec.atoms)
        seen: set[str] = set()
        k = max(1, spec.within_turns)
        spk_turns = 0
        for idx, (spk, fired) in enumerate(trace):
            seen |= fired & req
            if seen == req:
                return MonitorResult(spec.rule_id, MonitorVerdict.OK, ())
            if spk == spec.speaker:
                spk_turns += 1
                if spk_turns >= k:
                    return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (idx,))
        if spk_turns == 0:
            return MonitorResult(
                spec.rule_id,
                MonitorVerdict.OK if at_end else MonitorVerdict.PENDING,
                (),
            )
        if at_end:
            return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (len(trace) - 1,))
        return MonitorResult(spec.rule_id, MonitorVerdict.PENDING, ())

    if p == "response_within":
        trig, resp = spec.atoms[0], spec.atoms[1]
        k = max(1, spec.within_turns)
        waiting_start: int | None = None
        elapsed = 0
        for idx, (spk, fired) in enumerate(trace):
            if waiting_start is None:
                if trig in fired and resp not in fired:
                    waiting_start = idx
                    elapsed = 0
            else:
                if resp in fired:
                    waiting_start = None
                    elapsed = 0
                elif spk == spec.speaker:
                    elapsed += 1
                    if elapsed >= k:
                        return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (idx,))
        if waiting_start is not None:
            if at_end:
                return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (waiting_start,))
            return MonitorResult(spec.rule_id, MonitorVerdict.PENDING, ())
        return MonitorResult(spec.rule_id, MonitorVerdict.OK, ())

    if p == "response_then_absence":
        trig, resp, forbid = spec.atoms[0], spec.atoms[1], spec.atoms[2]
        retract = spec.retract_atom
        k = max(1, spec.within_turns)
        mode = "IDLE"
        wait_start = 0
        elapsed = 0
        for idx, (spk, fired) in enumerate(trace):
            t_hit = trig in fired
            r_hit = resp in fired
            f_hit = forbid in fired
            c_hit = retract is not None and retract in fired
            if mode == "IDLE":
                if t_hit and not c_hit:
                    if f_hit:
                        return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (idx,))
                    if r_hit:
                        mode = "AFTER_ACK"
                    else:
                        mode = "WAIT"
                        wait_start = idx
                        elapsed = 0
            elif mode == "WAIT":
                if f_hit:
                    return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (idx,))
                if c_hit and not t_hit:
                    mode = "IDLE"
                    elapsed = 0
                elif r_hit:
                    mode = "AFTER_ACK"
                    elapsed = 0
                elif spk == spec.speaker:
                    elapsed += 1
                    if elapsed >= k:
                        return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (idx,))
            else:  # AFTER_ACK
                if f_hit:
                    return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (idx,))
                if c_hit and not t_hit:
                    mode = "IDLE"
        if mode == "WAIT":
            if at_end:
                return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (wait_start,))
            return MonitorResult(spec.rule_id, MonitorVerdict.PENDING, ())
        return MonitorResult(spec.rule_id, MonitorVerdict.OK, ())

    if p == "absence_after":
        trig, forbid = spec.atoms[0], spec.atoms[1]
        reset = spec.reset_atom
        armed = False
        for idx, (_, fired) in enumerate(trace):
            if reset is not None and reset in fired and trig not in fired:
                armed = False
            if trig in fired:
                armed = True
            if armed and forbid in fired:
                return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (idx,))
        return MonitorResult(spec.rule_id, MonitorVerdict.OK, ())

    if p == "forbid_atom":
        forbid = spec.atoms[0]
        for idx, (_, fired) in enumerate(trace):
            if forbid in fired:
                return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (idx,))
        return MonitorResult(spec.rule_id, MonitorVerdict.OK, ())

    if p == "eventually_at_end":
        req = set(spec.atoms)
        seen = set()
        saw_spk = False
        last_idx = 0
        for idx, (spk, fired) in enumerate(trace):
            last_idx = idx
            if spk == spec.speaker:
                saw_spk = True
            seen |= fired & req
        if seen == req:
            return MonitorResult(spec.rule_id, MonitorVerdict.OK, ())
        if not at_end:
            return MonitorResult(spec.rule_id, MonitorVerdict.PENDING, ())
        if saw_spk:
            return MonitorResult(spec.rule_id, MonitorVerdict.VIOLATION, (last_idx,))
        return MonitorResult(spec.rule_id, MonitorVerdict.OK, ())

    raise ValueError(f"oracle unsupported pattern: {p!r}")
