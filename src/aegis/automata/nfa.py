"""Thompson NFA construction from safe regex AST plus reference simulate() oracle."""

from __future__ import annotations

from dataclasses import dataclass

from aegis.automata.regex_parser import (
    AltNode,
    CharSetNode,
    ConcatNode,
    EmptyNode,
    ParsedRegex,
    RegexNode,
    RepeatNode,
)


@dataclass(frozen=True, slots=True)
class NFA:
    """Thompson NFA with explicit epsilon edges (matcher is None for epsilon)."""

    start: int
    accept: int
    transitions: tuple[tuple[tuple[tuple[tuple[int, int], ...] | None, int], ...], ...]
    anchored_start: bool
    anchored_end: bool

    @property
    def num_states(self) -> int:
        return len(self.transitions)


def _char_in_intervals(cp: int, intervals: tuple[tuple[int, int], ...]) -> bool:
    for lo, hi in intervals:
        if cp < lo:
            return False
        if cp <= hi:
            return True
    return False


class _NFABuilder:
    def __init__(self) -> None:
        self._adj: list[list[tuple[tuple[tuple[int, int], ...] | None, int]]] = []

    def new_state(self) -> int:
        idx = len(self._adj)
        self._adj.append([])
        return idx

    def add_edge(
        self, src: int, matcher: tuple[tuple[int, int], ...] | None, dst: int
    ) -> None:
        self._adj[src].append((matcher, dst))

    def build_node(self, node: RegexNode) -> tuple[int, int]:
        if isinstance(node, EmptyNode):
            s = self.new_state()
            e = self.new_state()
            self.add_edge(s, None, e)
            return s, e

        if isinstance(node, CharSetNode):
            s = self.new_state()
            e = self.new_state()
            self.add_edge(s, node.intervals, e)
            return s, e

        if isinstance(node, ConcatNode):
            if not node.parts:
                return self.build_node(EmptyNode())
            s, cur_end = self.build_node(node.parts[0])
            for part in node.parts[1:]:
                ps, pe = self.build_node(part)
                self.add_edge(cur_end, None, ps)
                cur_end = pe
            return s, cur_end

        if isinstance(node, AltNode):
            s = self.new_state()
            e = self.new_state()
            for br in node.branches:
                bs, be = self.build_node(br)
                self.add_edge(s, None, bs)
                self.add_edge(be, None, e)
            return s, e

        if isinstance(node, RepeatNode):
            return self._build_repeat(node)

        raise TypeError(f"unsupported RegexNode: {type(node).__name__}")

    def _build_repeat(self, node: RepeatNode) -> tuple[int, int]:
        parts: list[tuple[int, int]] = []
        for _ in range(node.min_count):
            parts.append(self.build_node(node.node))

        if node.max_count is None:
            # Kleene star tail
            ks = self.new_state()
            ke = self.new_state()
            inner_s, inner_e = self.build_node(node.node)
            self.add_edge(ks, None, inner_s)
            self.add_edge(ks, None, ke)
            self.add_edge(inner_e, None, inner_s)
            self.add_edge(inner_e, None, ke)
            parts.append((ks, ke))
        else:
            for _ in range(node.max_count - node.min_count):
                os_ = self.new_state()
                oe = self.new_state()
                inner_s, inner_e = self.build_node(node.node)
                self.add_edge(os_, None, inner_s)
                self.add_edge(os_, None, oe)
                self.add_edge(inner_e, None, oe)
                parts.append((os_, oe))

        if not parts:
            return self.build_node(EmptyNode())
        s, cur_end = parts[0]
        for ps, pe in parts[1:]:
            self.add_edge(cur_end, None, ps)
            cur_end = pe
        return s, cur_end

    def freeze(self, start: int, accept: int, *, anchored_start: bool, anchored_end: bool) -> NFA:
        return NFA(
            start=start,
            accept=accept,
            transitions=tuple(tuple(edges) for edges in self._adj),
            anchored_start=anchored_start,
            anchored_end=anchored_end,
        )


def regex_to_nfa(parsed: ParsedRegex) -> NFA:
    """Compile a parsed safe regex AST into a Thompson NFA."""
    builder = _NFABuilder()
    start, accept = builder.build_node(parsed.root)
    return builder.freeze(
        start,
        accept,
        anchored_start=parsed.anchored_start,
        anchored_end=parsed.anchored_end,
    )


def epsilon_closure(nfa: NFA, states: set[int] | frozenset[int]) -> frozenset[int]:
    """Compute epsilon closure of a set of NFA states."""
    closure = set(states)
    stack = list(states)
    transitions = nfa.transitions
    while stack:
        st = stack.pop()
        for matcher, dst in transitions[st]:
            if matcher is None and dst not in closure:
                closure.add(dst)
                stack.append(dst)
    return frozenset(closure)


def simulate(nfa: NFA, text: str) -> bool:
    """Reference Thompson NFA simulator (fullmatch oracle for DFA verification)."""
    current = epsilon_closure(nfa, {nfa.start})
    transitions = nfa.transitions
    for ch in text:
        cp = ord(ch)
        nxt: set[int] = set()
        for st in current:
            for matcher, dst in transitions[st]:
                if matcher is not None and _char_in_intervals(cp, matcher):
                    nxt.add(dst)
        if not nxt:
            return False
        current = epsilon_closure(nfa, nxt)
    return nfa.accept in current
