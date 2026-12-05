"""Compiled finite-state temporal monitors over per-turn atom bitmasks."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum


class MonitorVerdict(StrEnum):
    """Per-rule temporal monitor state verdict."""

    OK = "OK"
    PENDING = "PENDING"
    VIOLATION = "VIOLATION"


@dataclass(frozen=True, slots=True)
class MonitorSpec:
    """Normalized specification compiled into a finite-state Monitor."""

    rule_id: str
    pattern: str
    atoms: tuple[str, ...]
    within_turns: int = 1
    speaker: str = "agent"
    reset_atom: str | None = None
    retract_atom: str | None = None


@dataclass(frozen=True, slots=True)
class MonitorState:
    """Immutable streaming monitor state: small DFA state int + evidence turn indices."""

    dfa_state: int
    evidence_turns: tuple[int, ...] = ()
    pending_turns: tuple[int, ...] = ()
    last_turn: int | None = None


@dataclass(frozen=True, slots=True)
class MonitorResult:
    """Final evaluation result of a Monitor over a trace."""

    rule_id: str
    verdict: MonitorVerdict
    evidence_turns: tuple[int, ...]


class Monitor:
    """Pre-compiled deterministic finite automaton monitor over turn symbol bitmasks."""

    def __init__(
        self,
        *,
        spec: MonitorSpec,
        transitions: tuple[tuple[int, ...], ...],
        viol_states: frozenset[int],
        pending_states: frozenset[int],
        end_viol_states: frozenset[int],
    ) -> None:
        self.spec = spec
        self._transitions = transitions
        self._viol_states = viol_states
        self._pending_states = pending_states
        self._end_viol_states = end_viol_states
        self._atom_index = {name: idx for idx, name in enumerate(spec.atoms)}
        self._num_atoms = len(spec.atoms)

    @property
    def num_states(self) -> int:
        return len(self._transitions)

    def encode_turn(self, speaker: str, fired_atoms: frozenset[str] | set[str]) -> int:
        """Encode (speaker, fired_atoms) into a compact integer symbol."""
        mask = 0
        for name in fired_atoms:
            idx = self._atom_index.get(name)
            if idx is not None:
                mask |= 1 << idx
        spk_bit = 1 if speaker == self.spec.speaker else 0
        return (spk_bit << self._num_atoms) | mask

    def init(self) -> MonitorState:
        """Return initial monitor state."""
        return MonitorState(dfa_state=0)

    def step(self, state: MonitorState, symbol: int, *, turn_idx: int = 0) -> MonitorState:
        """Advance monitor by one turn symbol in O(1) table lookup."""
        cur = state.dfa_state
        nxt = self._transitions[cur][symbol]
        if cur in self._viol_states:
            return MonitorState(
                dfa_state=nxt,
                evidence_turns=state.evidence_turns,
                pending_turns=state.pending_turns,
                last_turn=turn_idx,
            )
        if nxt in self._viol_states:
            ev = state.evidence_turns + (turn_idx,)
            return MonitorState(
                dfa_state=nxt,
                evidence_turns=ev,
                pending_turns=state.pending_turns,
                last_turn=turn_idx,
            )
        pending_turns = state.pending_turns
        if nxt in self._pending_states and nxt != cur:
            pending_turns = pending_turns + (turn_idx,)
        elif nxt not in self._pending_states:
            pending_turns = ()
        return MonitorState(
            dfa_state=nxt,
            evidence_turns=state.evidence_turns,
            pending_turns=pending_turns,
            last_turn=turn_idx,
        )

    def verdict(self, state: MonitorState, *, at_end: bool = True) -> MonitorVerdict:
        """Return OK, PENDING, or VIOLATION for the current state."""
        st = state.dfa_state
        if st in self._viol_states:
            return MonitorVerdict.VIOLATION
        if at_end:
            if st in self._end_viol_states:
                return MonitorVerdict.VIOLATION
            return MonitorVerdict.OK
        if st in self._pending_states:
            return MonitorVerdict.PENDING
        return MonitorVerdict.OK

    def evidence(self, state: MonitorState) -> tuple[int, ...]:
        """Return turn indices responsible for entering VIOLATION."""
        if state.evidence_turns:
            return state.evidence_turns
        if state.dfa_state in self._end_viol_states:
            if self.spec.pattern == "eventually_at_end" and state.last_turn is not None:
                return (state.last_turn,)
            if state.pending_turns:
                return state.pending_turns
            if state.last_turn is not None:
                return (state.last_turn,)
        return ()

    def evaluate_trace(
        self,
        trace: Sequence[tuple[str, frozenset[str]]],
        *,
        at_end: bool = True,
    ) -> MonitorResult:
        """Evaluate an entire trace in batch mode."""
        state = self.init()
        for idx, (speaker, fired) in enumerate(trace):
            sym = self.encode_turn(speaker, fired)
            state = self.step(state, sym, turn_idx=idx)
        v = self.verdict(state, at_end=at_end)
        ev = self.evidence(state) if v == MonitorVerdict.VIOLATION else ()
        return MonitorResult(rule_id=self.spec.rule_id, verdict=v, evidence_turns=ev)


def _bit(atom_name: str | None, atom_index: dict[str, int]) -> int | None:
    if atom_name is None:
        return None
    return atom_index.get(atom_name)


def _has(sym: int, bit_idx: int | None) -> bool:
    if bit_idx is None:
        return False
    return bool((sym >> bit_idx) & 1)


def _compile_precedence(spec: MonitorSpec) -> Monitor:
    atom_index = {n: i for i, n in enumerate(spec.atoms)}
    num_syms = 1 << (len(spec.atoms) + 1)
    b_a = _bit(spec.atoms[0], atom_index)
    b_b = _bit(spec.atoms[1], atom_index)
    b_r = _bit(spec.reset_atom, atom_index)

    # States: 0 = NEED_A, 1 = HAVE_A, 2 = VIOLATION
    rows: list[tuple[int, ...]] = []
    for st in range(3):
        row: list[int] = []
        for sym in range(num_syms):
            if st == 2:
                row.append(2)
                continue
            have_a = st == 1
            if _has(sym, b_r):
                have_a = False
            elif _has(sym, b_a):
                have_a = True
            if _has(sym, b_b) and not have_a:
                row.append(2)
            else:
                row.append(1 if have_a else 0)
        rows.append(tuple(row))

    return Monitor(
        spec=spec,
        transitions=tuple(rows),
        viol_states=frozenset({2}),
        pending_states=frozenset(),
        end_viol_states=frozenset(),
    )


def _compile_bounded_existence(spec: MonitorSpec) -> Monitor:
    num_atoms = len(spec.atoms)
    target_mask = (1 << num_atoms) - 1
    k = max(1, spec.within_turns)
    num_syms = 1 << (num_atoms + 1)
    atom_mask_mod = 1 << num_atoms

    # Encode states:
    # For seen_mask in 0..target_mask-1 and spk_count in 0..k-1:
    #   id = seen_mask * k + spk_count
    # Plus OK_ABSORB = target_mask * k, VIOL = target_mask * k + 1
    ok_state = target_mask * k
    viol_state = ok_state + 1
    total_states = viol_state + 1

    rows: list[tuple[int, ...]] = []
    pending: set[int] = set()
    end_viol: set[int] = set()

    for st in range(total_states):
        if st == ok_state:
            rows.append(tuple([ok_state] * num_syms))
            continue
        if st == viol_state:
            rows.append(tuple([viol_state] * num_syms))
            continue

        seen_mask = st // k
        spk_count = st % k
        if spk_count > 0:
            pending.add(st)
            end_viol.add(st)
        else:
            # 0 target-speaker turns so far -> pending mid-call only if >0 turns, ok if 0 turns
            pending.add(st)

        row: list[int] = []
        for sym in range(num_syms):
            is_spk = bool((sym >> num_atoms) & 1)
            new_seen = seen_mask | (sym & (atom_mask_mod - 1))
            if new_seen == target_mask:
                row.append(ok_state)
                continue
            new_count = spk_count + (1 if is_spk else 0)
            if new_count >= k:
                row.append(viol_state)
            else:
                row.append(new_seen * k + new_count)
        rows.append(tuple(row))

    return Monitor(
        spec=spec,
        transitions=tuple(rows),
        viol_states=frozenset({viol_state}),
        pending_states=frozenset(pending),
        end_viol_states=frozenset(end_viol),
    )


def _compile_response_within(spec: MonitorSpec) -> Monitor:
    num_atoms = len(spec.atoms)
    atom_index = {n: i for i, n in enumerate(spec.atoms)}
    b_t = _bit(spec.atoms[0], atom_index)
    b_r = _bit(spec.atoms[1], atom_index)
    k = max(1, spec.within_turns)
    num_syms = 1 << (num_atoms + 1)

    # States: 0 = IDLE, 1..k = WAIT(elapsed 0..k-1), k+1 = VIOL
    viol_state = k + 1
    rows: list[tuple[int, ...]] = []
    pending_states = frozenset(range(1, k + 1))

    for st in range(viol_state + 1):
        if st == viol_state:
            rows.append(tuple([viol_state] * num_syms))
            continue
        row: list[int] = []
        for sym in range(num_syms):
            is_spk = bool((sym >> num_atoms) & 1)
            t_hit = _has(sym, b_t)
            r_hit = _has(sym, b_r)
            if st == 0:
                if t_hit and not r_hit:
                    row.append(1)
                else:
                    row.append(0)
            else:
                elapsed = st - 1
                if r_hit:
                    row.append(0)
                elif is_spk:
                    nxt_elapsed = elapsed + 1
                    row.append(viol_state if nxt_elapsed >= k else (1 + nxt_elapsed))
                else:
                    row.append(st)
        rows.append(tuple(row))

    return Monitor(
        spec=spec,
        transitions=tuple(rows),
        viol_states=frozenset({viol_state}),
        pending_states=pending_states,
        end_viol_states=pending_states,
    )


def _compile_response_then_absence(spec: MonitorSpec) -> Monitor:
    num_atoms = len(spec.atoms)
    atom_index = {n: i for i, n in enumerate(spec.atoms)}
    b_t = _bit(spec.atoms[0], atom_index)
    b_r = _bit(spec.atoms[1], atom_index)
    b_f = _bit(spec.atoms[2], atom_index)
    b_c = _bit(spec.retract_atom, atom_index)
    k = max(1, spec.within_turns)
    num_syms = 1 << (num_atoms + 1)

    # States: 0 = IDLE, 1..k = WAIT(0..k-1), k+1 = AFTER_ACK, k+2 = VIOL
    after_ack = k + 1
    viol_state = k + 2
    pending_states = frozenset(range(1, k + 1))
    rows: list[tuple[int, ...]] = []

    for st in range(viol_state + 1):
        if st == viol_state:
            rows.append(tuple([viol_state] * num_syms))
            continue
        row: list[int] = []
        for sym in range(num_syms):
            is_spk = bool((sym >> num_atoms) & 1)
            t_hit = _has(sym, b_t)
            r_hit = _has(sym, b_r)
            f_hit = _has(sym, b_f)
            c_hit = _has(sym, b_c)

            if st == 0:
                if t_hit and not c_hit:
                    if f_hit:
                        row.append(viol_state)
                    elif r_hit:
                        row.append(after_ack)
                    else:
                        row.append(1)
                else:
                    row.append(0)
            elif st == after_ack:
                if f_hit:
                    row.append(viol_state)
                elif c_hit and not t_hit:
                    row.append(0)
                else:
                    row.append(after_ack)
            else:
                elapsed = st - 1
                if f_hit:
                    row.append(viol_state)
                elif c_hit and not t_hit:
                    row.append(0)
                elif r_hit:
                    row.append(after_ack)
                elif is_spk:
                    nxt_elapsed = elapsed + 1
                    row.append(viol_state if nxt_elapsed >= k else (1 + nxt_elapsed))
                else:
                    row.append(st)
        rows.append(tuple(row))

    return Monitor(
        spec=spec,
        transitions=tuple(rows),
        viol_states=frozenset({viol_state}),
        pending_states=pending_states,
        end_viol_states=pending_states,
    )


def _compile_absence_after(spec: MonitorSpec) -> Monitor:
    num_atoms = len(spec.atoms)
    atom_index = {n: i for i, n in enumerate(spec.atoms)}
    b_t = _bit(spec.atoms[0], atom_index)
    b_f = _bit(spec.atoms[1], atom_index)
    b_r = _bit(spec.reset_atom, atom_index)
    num_syms = 1 << (num_atoms + 1)

    # States: 0 = IDLE, 1 = ARMED, 2 = VIOL
    rows: list[tuple[int, ...]] = []
    for st in range(3):
        if st == 2:
            rows.append(tuple([2] * num_syms))
            continue
        row: list[int] = []
        for sym in range(num_syms):
            armed = st == 1
            if _has(sym, b_r) and not _has(sym, b_t):
                armed = False
            if _has(sym, b_t):
                armed = True
            if armed and _has(sym, b_f):
                row.append(2)
            else:
                row.append(1 if armed else 0)
        rows.append(tuple(row))

    return Monitor(
        spec=spec,
        transitions=tuple(rows),
        viol_states=frozenset({2}),
        pending_states=frozenset(),
        end_viol_states=frozenset(),
    )


def _compile_forbid_atom(spec: MonitorSpec) -> Monitor:
    num_atoms = len(spec.atoms)
    num_syms = 1 << (num_atoms + 1)
    atom_mask_mod = (1 << num_atoms) - 1
    rows: list[tuple[int, ...]] = []
    for st in range(2):
        if st == 1:
            rows.append(tuple([1] * num_syms))
        else:
            rows.append(tuple(1 if (sym & atom_mask_mod) else 0 for sym in range(num_syms)))

    return Monitor(
        spec=spec,
        transitions=tuple(rows),
        viol_states=frozenset({1}),
        pending_states=frozenset(),
        end_viol_states=frozenset(),
    )


def _compile_eventually_at_end(spec: MonitorSpec) -> Monitor:
    num_atoms = len(spec.atoms)
    target_mask = (1 << num_atoms) - 1
    num_syms = 1 << (num_atoms + 1)
    atom_mask_mod = 1 << num_atoms

    # State = (saw_speaker_bit << num_atoms) | seen_mask
    num_states = 1 << (num_atoms + 1)
    rows: list[tuple[int, ...]] = []
    pending: set[int] = set()
    end_viol: set[int] = set()

    for st in range(num_states):
        saw_spk = (st >> num_atoms) & 1
        seen_mask = st & (atom_mask_mod - 1)
        if seen_mask != target_mask:
            pending.add(st)
            if saw_spk:
                end_viol.add(st)
        row: list[int] = []
        for sym in range(num_syms):
            is_spk = (sym >> num_atoms) & 1
            new_saw = saw_spk | is_spk
            new_seen = seen_mask | (sym & (atom_mask_mod - 1))
            row.append((new_saw << num_atoms) | new_seen)
        rows.append(tuple(row))

    return Monitor(
        spec=spec,
        transitions=tuple(rows),
        viol_states=frozenset(),
        pending_states=frozenset(pending),
        end_viol_states=frozenset(end_viol),
    )


def compile_monitor(spec: MonitorSpec) -> Monitor:
    """Compile a declarative temporal MonitorSpec into an O(1)-step DFA Monitor."""
    if len(spec.atoms) > 6:
        raise ValueError(f"rule {spec.rule_id} has {len(spec.atoms)} atoms (> max 6)")

    p = spec.pattern
    if p == "precedence":
        return _compile_precedence(spec)
    if p == "bounded_existence":
        return _compile_bounded_existence(spec)
    if p == "response_within":
        return _compile_response_within(spec)
    if p == "response_then_absence":
        return _compile_response_then_absence(spec)
    if p == "absence_after":
        return _compile_absence_after(spec)
    if p == "forbid_atom":
        return _compile_forbid_atom(spec)
    if p == "eventually_at_end":
        return _compile_eventually_at_end(spec)
    raise ValueError(f"unsupported temporal monitor pattern: {p!r}")
