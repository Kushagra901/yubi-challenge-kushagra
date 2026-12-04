"""Token-ID Aho-Corasick multi-pattern automaton with BFS failure and output links."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence


class AhoCorasick:
    """Single-pass multi-pattern matcher over interned integer token IDs."""

    def __init__(self) -> None:
        self._goto: list[dict[int, int]] = [{}]
        self._fail: list[int] = [0]
        self._out: list[list[tuple[str, int]]] = [[]]
        self._built = False

    def add_pattern(self, atom_id: str, token_ids: Sequence[int]) -> None:
        """Register a token-ID sequence for atom_id prior to calling build()."""
        if not token_ids:
            raise ValueError("AhoCorasick pattern cannot be empty")
        if self._built:
            raise RuntimeError("cannot add patterns after build()")
        state = 0
        for tid in token_ids:
            nxt = self._goto[state].get(tid)
            if nxt is None:
                nxt = len(self._goto)
                self._goto[state][tid] = nxt
                self._goto.append({})
                self._fail.append(0)
                self._out.append([])
            state = nxt
        self._out[state].append((atom_id, len(token_ids)))

    def build(self) -> None:
        """Construct failure links via BFS and merge dictionary output links."""
        if self._built:
            return
        q: deque[int] = deque()
        for tid, child in self._goto[0].items():
            self._fail[child] = 0
            q.append(child)
            _ = tid

        while q:
            state = q.popleft()
            for tid, child in self._goto[state].items():
                q.append(child)
                f = self._fail[state]
                while f != 0 and tid not in self._goto[f]:
                    f = self._fail[f]
                fail_target = self._goto[f].get(tid, 0)
                self._fail[child] = fail_target
                if self._out[fail_target]:
                    self._out[child].extend(self._out[fail_target])
        self._built = True

    def match(self, tok_ids: Sequence[int]) -> list[tuple[str, int, int]]:
        """Scan tok_ids in O(|tok_ids| + matches) and emit (atom_id, tok_start, tok_end)."""
        if not self._built:
            self.build()
        matches: list[tuple[str, int, int]] = []
        state = 0
        goto = self._goto
        fail = self._fail
        out = self._out
        for idx, tid in enumerate(tok_ids):
            while state != 0 and tid not in goto[state]:
                state = fail[state]
            state = goto[state].get(tid, 0)
            outputs = out[state]
            if outputs:
                end_pos = idx + 1
                for atom_id, plen in outputs:
                    matches.append((atom_id, end_pos - plen, end_pos))
        return matches
