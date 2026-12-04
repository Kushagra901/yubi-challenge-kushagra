"""Subset construction DFA with alphabet equivalence classes and O(N) search."""

from __future__ import annotations

from bisect import bisect_right
from collections import deque
from dataclasses import dataclass

from aegis.automata.nfa import NFA, epsilon_closure, regex_to_nfa
from aegis.automata.regex_parser import ALL_CHARS_IV, MAX_CODEPOINT, parse_regex


@dataclass(frozen=True, slots=True)
class DFA:
    """Deterministic finite automaton with explicit dead sink and interval equivalence classes."""

    start: int
    dead: int
    accept: frozenset[int]
    bounds: tuple[int, ...]  # sorted start codepoints of equivalence classes
    transitions: tuple[tuple[int, ...], ...]  # state -> [class_id -> next_state]
    ascii_map: tuple[int, ...]  # 256-entry O(1) class lookup for ASCII/Latin-1 fast path

    @property
    def num_states(self) -> int:
        return len(self.transitions)

    @property
    def num_classes(self) -> int:
        return len(self.bounds)

    def char_class(self, ch: str) -> int:
        """Map a single character to its equivalence class ID."""
        cp = ord(ch)
        if cp < 256:
            return self.ascii_map[cp]
        return bisect_right(self.bounds, cp) - 1

    def fullmatch(self, text: str) -> bool:
        """Return True iff the entire string text is accepted in O(|text|)."""
        state = self.start
        dead = self.dead
        trans = self.transitions
        ascii_map = self.ascii_map
        bounds = self.bounds
        for ch in text:
            cp = ord(ch)
            cls_id = ascii_map[cp] if cp < 256 else bisect_right(bounds, cp) - 1
            state = trans[state][cls_id]
            if state == dead:
                return False
        return state in self.accept

    def search_match(self, text: str, *, anchored_end: bool) -> bool:
        """Linear-time O(|text|) containment check on a prefix-closure (.*) DFA."""
        state = self.start
        accept = self.accept
        trans = self.transitions
        ascii_map = self.ascii_map
        bounds = self.bounds
        if not anchored_end and state in accept:
            return True
        if text.isascii():
            for byte_val in text.encode("ascii"):
                state = trans[state][ascii_map[byte_val]]
                if not anchored_end and state in accept:
                    return True
        else:
            for ch in text:
                cp = ord(ch)
                cls_id = ascii_map[cp] if cp < 256 else bisect_right(bounds, cp) - 1
                state = trans[state][cls_id]
                if not anchored_end and state in accept:
                    return True
        return state in accept


def build_dfa_alphabet(
    nfa: NFA,
) -> tuple[tuple[int, ...], tuple[tuple[int, int], ...], tuple[int, ...]]:
    """Partition [0, MAX_CODEPOINT] into disjoint character equivalence intervals."""
    cuts: set[int] = {0, MAX_CODEPOINT + 1}
    for edges in nfa.transitions:
        for matcher, _ in edges:
            if matcher is not None:
                for lo, hi in matcher:
                    cuts.add(lo)
                    cuts.add(hi + 1)
    sorted_cuts = sorted(cuts)
    bounds: list[int] = []
    intervals: list[tuple[int, int]] = []
    for i in range(len(sorted_cuts) - 1):
        lo = sorted_cuts[i]
        hi = sorted_cuts[i + 1] - 1
        if lo <= hi and lo <= MAX_CODEPOINT:
            bounds.append(lo)
            intervals.append((lo, min(hi, MAX_CODEPOINT)))
    b_tuple = tuple(bounds)
    ascii_map = tuple(bisect_right(b_tuple, cp) - 1 for cp in range(256))
    return b_tuple, tuple(intervals), ascii_map


def _interval_matches(rep_cp: int, intervals: tuple[tuple[int, int], ...]) -> bool:
    for lo, hi in intervals:
        if rep_cp < lo:
            return False
        if rep_cp <= hi:
            return True
    return False


def nfa_to_dfa(nfa: NFA) -> DFA:
    """Determinize Thompson NFA into a complete DFA with explicit dead state."""
    bounds, class_intervals, ascii_map = build_dfa_alphabet(nfa)
    num_classes = len(class_intervals)
    reps = [lo for lo, _ in class_intervals]

    start_set = epsilon_closure(nfa, {nfa.start})
    subset_to_id: dict[frozenset[int], int] = {start_set: 0}
    queue: deque[frozenset[int]] = deque([start_set])
    rows: list[list[int]] = []
    accept_states: set[int] = set()
    nfa_trans = nfa.transitions

    # Pre-index per-state edge transitions by equivalence class to keep subset construction fast.
    state_cls_targets: list[list[list[int]]] = []
    for st in range(nfa.num_states):
        per_cls: list[list[int]] = [[] for _ in range(num_classes)]
        for matcher, dst in nfa_trans[st]:
            if matcher is None:
                continue
            for cid, rep in enumerate(reps):
                if _interval_matches(rep, matcher):
                    per_cls[cid].append(dst)
        state_cls_targets.append(per_cls)

    while queue:
        subset = queue.popleft()
        sid = subset_to_id[subset]
        while len(rows) <= sid:
            rows.append([0] * num_classes)
        if nfa.accept in subset:
            accept_states.add(sid)

        for cid in range(num_classes):
            raw_next: set[int] = set()
            for nfa_st in subset:
                raw_next.update(state_cls_targets[nfa_st][cid])
            next_subset = epsilon_closure(nfa, raw_next) if raw_next else frozenset()
            dst_id = subset_to_id.get(next_subset)
            if dst_id is None:
                dst_id = len(subset_to_id)
                subset_to_id[next_subset] = dst_id
                queue.append(next_subset)
            rows[sid][cid] = dst_id

    dead_id = subset_to_id.get(frozenset())
    if dead_id is None:
        dead_id = len(rows)
        rows.append([dead_id] * num_classes)

    return DFA(
        start=0,
        dead=dead_id,
        accept=frozenset(accept_states),
        bounds=bounds,
        transitions=tuple(tuple(r) for r in rows),
        ascii_map=ascii_map,
    )


def _nfa_with_unanchored_prefix(nfa: NFA) -> NFA:
    if nfa.anchored_start:
        return nfa
    # Add self-loop over all characters on a fresh start state -> NFA start (implements .*)
    new_start = nfa.num_states
    adj = list(nfa.transitions)
    adj.append(((ALL_CHARS_IV, new_start), (None, nfa.start)))
    return NFA(
        start=new_start,
        accept=nfa.accept,
        transitions=tuple(adj),
        anchored_start=True,
        anchored_end=nfa.anchored_end,
    )


@dataclass(frozen=True, slots=True)
class CompiledRegex:
    """Minimized fullmatch and O(N) search DFAs for a safe regex pattern."""

    pattern: str
    full_dfa: DFA
    search_dfa: DFA
    anchored_end: bool

    def fullmatch(self, text: str) -> bool:
        return self.full_dfa.fullmatch(text)

    def search(self, text: str) -> bool:
        return self.search_dfa.search_match(text, anchored_end=self.anchored_end)


def compile_regex(pattern: str) -> CompiledRegex:
    """Parse, convert via Thompson NFA -> DFA -> Hopcroft minimize into CompiledRegex."""
    from aegis.automata.minimize import minimize_dfa

    parsed = parse_regex(pattern)
    nfa = regex_to_nfa(parsed)
    full_dfa = minimize_dfa(nfa_to_dfa(nfa))
    search_nfa = _nfa_with_unanchored_prefix(nfa)
    search_dfa = minimize_dfa(nfa_to_dfa(search_nfa))
    return CompiledRegex(
        pattern=pattern,
        full_dfa=full_dfa,
        search_dfa=search_dfa,
        anchored_end=parsed.anchored_end,
    )
