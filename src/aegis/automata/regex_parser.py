"""Safe recursive-descent regex parser rejecting backtracking/lookaround/lazy constructs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

MAX_BOUNDED_REPEAT: Final[int] = 50
MAX_CODEPOINT: Final[int] = 0x10FFFF

_DIGITS_IV: Final[tuple[tuple[int, int], ...]] = ((ord("0"), ord("9")),)
_WORD_IV: Final[tuple[tuple[int, int], ...]] = (
    (ord("0"), ord("9")),
    (ord("A"), ord("Z")),
    (ord("_"), ord("_")),
    (ord("a"), ord("z")),
)
_SPACE_IV: Final[tuple[tuple[int, int], ...]] = ((9, 13), (32, 32))
_DOT_IV: Final[tuple[tuple[int, int], ...]] = ((0, 9), (11, MAX_CODEPOINT))
ALL_CHARS_IV: Final[tuple[tuple[int, int], ...]] = ((0, MAX_CODEPOINT),)


class PolicyError(Exception):
    """Policy compilation or regex syntax error with source column/line info."""

    def __init__(self, message: str, *, column: int = 0, line: int | None = None) -> None:
        self.message = message
        self.column = column
        self.line = line
        loc = f"line {line}, col {column}" if line is not None else f"col {column}"
        super().__init__(f"{message} ({loc})")


class RegexNode:
    """Base AST node for safe regular expressions."""


@dataclass(frozen=True, slots=True)
class EmptyNode(RegexNode):
    """Matches the empty string epsilon."""


@dataclass(frozen=True, slots=True)
class CharSetNode(RegexNode):
    """Matches any single character in normalized inclusive codepoint intervals."""

    intervals: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class ConcatNode(RegexNode):
    """Matches sequence of sub-expressions."""

    parts: tuple[RegexNode, ...]


@dataclass(frozen=True, slots=True)
class AltNode(RegexNode):
    """Matches any of the alternation branches."""

    branches: tuple[RegexNode, ...]


@dataclass(frozen=True, slots=True)
class RepeatNode(RegexNode):
    """Bounded or unbounded repetition of a sub-expression."""

    node: RegexNode
    min_count: int
    max_count: int | None


@dataclass(frozen=True, slots=True)
class ParsedRegex:
    """Top-level parsed AST plus start/end anchors."""

    pattern: str
    root: RegexNode
    anchored_start: bool
    anchored_end: bool


def normalize_intervals(intervals: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    """Sort and merge overlapping or adjacent inclusive codepoint intervals."""
    if not intervals:
        return ()
    ordered = sorted(intervals)
    merged: list[tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi + 1:
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))
    return tuple(merged)


def complement_intervals(intervals: tuple[tuple[int, int], ...]) -> tuple[tuple[int, int], ...]:
    """Return complement of normalized intervals over [0, MAX_CODEPOINT]."""
    if not intervals:
        return ALL_CHARS_IV
    out: list[tuple[int, int]] = []
    cursor = 0
    for lo, hi in intervals:
        if cursor < lo:
            out.append((cursor, lo - 1))
        cursor = hi + 1
    if cursor <= MAX_CODEPOINT:
        out.append((cursor, MAX_CODEPOINT))
    return tuple(out)


class _Parser:
    def __init__(self, pattern: str) -> None:
        self.pattern = pattern
        self.pos = 0
        self.length = len(pattern)

    def _peek(self) -> str | None:
        if self.pos >= self.length:
            return None
        return self.pattern[self.pos]

    def _consume(self) -> str:
        ch = self.pattern[self.pos]
        self.pos += 1
        return ch

    def parse(self) -> ParsedRegex:
        anchored_start = False
        anchored_end = False

        if self._peek() == "^":
            self.pos += 1
            anchored_start = True

        # Detect trailing unescaped '$' anchor.
        if self.length > self.pos and self.pattern.endswith("$"):
            # Count trailing backslashes before '$' to confirm it isn't escaped '\$'.
            bs = 0
            idx = self.length - 2
            while idx >= self.pos and self.pattern[idx] == "\\":
                bs += 1
                idx -= 1
            if bs % 2 == 0:
                anchored_end = True
                self.length -= 1

        root = self._parse_alt()
        if self.pos < self.length:
            raise PolicyError(f"unexpected character {self._peek()!r}", column=self.pos)
        return ParsedRegex(
            pattern=self.pattern,
            root=root,
            anchored_start=anchored_start,
            anchored_end=anchored_end,
        )

    def _parse_alt(self) -> RegexNode:
        branches: list[RegexNode] = [self._parse_concat()]
        while self._peek() == "|":
            self.pos += 1
            branches.append(self._parse_concat())
        if len(branches) == 1:
            return branches[0]
        return AltNode(tuple(branches))

    def _parse_concat(self) -> RegexNode:
        parts: list[RegexNode] = []
        while True:
            ch = self._peek()
            if ch is None or ch in ("|", ")"):
                break
            parts.append(self._parse_quantified())
        if not parts:
            return EmptyNode()
        if len(parts) == 1:
            return parts[0]
        return ConcatNode(tuple(parts))

    def _parse_quantified(self) -> RegexNode:
        atom = self._parse_atom()
        ch = self._peek()
        if ch in ("*", "+", "?"):
            q_col = self.pos
            self.pos += 1
            if self._peek() in ("?", "+"):
                raise PolicyError(
                    "lazy and possessive quantifiers are forbidden",
                    column=self.pos,
                )
            if ch == "*":
                return RepeatNode(atom, 0, None)
            if ch == "+":
                return RepeatNode(atom, 1, None)
            return RepeatNode(atom, 0, 1)
        if ch == "{":
            min_c, max_c = self._parse_brace_quantifier()
            if self._peek() in ("?", "+"):
                raise PolicyError(
                    "lazy and possessive quantifiers are forbidden",
                    column=self.pos,
                )
            if isinstance(atom, EmptyNode):
                raise PolicyError("nothing to repeat", column=self.pos)
            return RepeatNode(atom, min_c, max_c)
        if ch in ("*", "+", "?") or ch == "{":
            raise PolicyError("unexpected quantifier", column=q_col if ch else self.pos)
        return atom

    def _parse_brace_quantifier(self) -> tuple[int, int | None]:
        start_col = self.pos
        self.pos += 1  # consume '{'
        m_start = self.pos
        while self.pos < self.length and self.pattern[self.pos].isdigit():
            self.pos += 1
        if self.pos == m_start:
            raise PolicyError("invalid bounded quantifier", column=start_col)
        min_count = int(self.pattern[m_start : self.pos])
        if min_count > MAX_BOUNDED_REPEAT:
            raise PolicyError(
                f"bounded repeat {min_count} exceeds max {MAX_BOUNDED_REPEAT}",
                column=start_col,
            )

        max_count: int | None = min_count
        if self._peek() == ",":
            self.pos += 1
            if self._peek() == "}":
                max_count = None
            else:
                n_start = self.pos
                while self.pos < self.length and self.pattern[self.pos].isdigit():
                    self.pos += 1
                if self.pos == n_start:
                    raise PolicyError("invalid upper bound in quantifier", column=self.pos)
                max_count = int(self.pattern[n_start : self.pos])
                if max_count > MAX_BOUNDED_REPEAT:
                    raise PolicyError(
                        f"bounded repeat {max_count} exceeds max {MAX_BOUNDED_REPEAT}",
                        column=start_col,
                    )
                if max_count < min_count:
                    raise PolicyError(
                        f"quantifier min {min_count} > max {max_count}",
                        column=start_col,
                    )

        if self._peek() != "}":
            raise PolicyError("unterminated '{...}' quantifier", column=start_col)
        self.pos += 1
        return min_count, max_count

    def _parse_atom(self) -> RegexNode:
        col = self.pos
        ch = self._peek()
        if ch is None:
            raise PolicyError("unexpected end of regex", column=col)
        if ch in ("*", "+", "?", "{"):
            raise PolicyError(f"nothing to repeat before {ch!r}", column=col)
        if ch in ("^", "$"):
            raise PolicyError(f"unsupported mid-pattern anchor {ch!r}", column=col)
        if ch == ".":
            self.pos += 1
            return CharSetNode(_DOT_IV)
        if ch == "(":
            return self._parse_group()
        if ch == "[":
            return self._parse_char_class()
        if ch == "\\":
            return CharSetNode(self._parse_escape_intervals())
        self.pos += 1
        cp = ord(ch)
        return CharSetNode(((cp, cp),))

    def _parse_group(self) -> RegexNode:
        start_col = self.pos
        self.pos += 1  # consume '('
        if self._peek() == "?":
            if self.pos + 1 < self.length and self.pattern[self.pos + 1] == ":":
                self.pos += 2  # non-capturing (?:...)
            else:
                raise PolicyError(
                    "lookarounds and extended group assertions are forbidden",
                    column=start_col,
                )
        inner = self._parse_alt()
        if self._peek() != ")":
            raise PolicyError("unclosed group '('", column=start_col)
        self.pos += 1
        return inner

    def _parse_char_class(self) -> CharSetNode:
        start_col = self.pos
        self.pos += 1  # consume '['
        negated = False
        if self._peek() == "^":
            negated = True
            self.pos += 1

        intervals: list[tuple[int, int]] = []
        first = True
        while True:
            ch = self._peek()
            if ch is None:
                raise PolicyError("unclosed character class '['", column=start_col)
            if ch == "]" and not first:
                self.pos += 1
                break
            first = False

            if ch == "\\":
                esc_ivs = self._parse_escape_intervals()
                if len(esc_ivs) == 1 and esc_ivs[0][0] == esc_ivs[0][1] and self._peek() == "-":
                    lo = esc_ivs[0][0]
                    hi = self._consume_range_end(lo, start_col)
                    intervals.append((lo, hi))
                else:
                    intervals.extend(esc_ivs)
                continue

            lo = ord(self._consume())
            if (
                self._peek() == "-"
                and self.pos + 1 < self.length
                and self.pattern[self.pos + 1] != "]"
            ):
                hi = self._consume_range_end(lo, start_col)
                intervals.append((lo, hi))
            else:
                intervals.append((lo, lo))

        norm = normalize_intervals(intervals)
        if negated:
            norm = complement_intervals(norm)
        return CharSetNode(norm)

    def _consume_range_end(self, lo: int, class_col: int) -> int:
        self.pos += 1  # consume '-'
        ch = self._peek()
        if ch is None:
            raise PolicyError("unclosed character class range", column=class_col)
        if ch == "\\":
            ivs = self._parse_escape_intervals()
            if len(ivs) != 1 or ivs[0][0] != ivs[0][1]:
                raise PolicyError(
                    "character class range cannot end with shorthand class", column=self.pos
                )
            hi = ivs[0][0]
        else:
            hi = ord(self._consume())
        if hi < lo:
            raise PolicyError("character range out of order", column=self.pos)
        return hi

    def _parse_escape_intervals(self) -> tuple[tuple[int, int], ...]:
        col = self.pos
        self.pos += 1  # consume '\'
        ch = self._peek()
        if ch is None:
            raise PolicyError("trailing backslash in regex", column=col)
        self.pos += 1
        if ch.isdigit() or ch == "g":
            raise PolicyError("backreferences are forbidden", column=col)
        if ch == "d":
            return _DIGITS_IV
        if ch == "D":
            return complement_intervals(_DIGITS_IV)
        if ch == "w":
            return _WORD_IV
        if ch == "W":
            return complement_intervals(_WORD_IV)
        if ch == "s":
            return _SPACE_IV
        if ch == "S":
            return complement_intervals(_SPACE_IV)
        if ch == "n":
            return ((10, 10),)
        if ch == "r":
            return ((13, 13),)
        if ch == "t":
            return ((9, 9),)
        if ch in r".*+?()[]{}|\^$-/":
            return ((ord(ch), ord(ch)),)
        raise PolicyError(f"unsupported escape \\{ch}", column=col)


def parse_regex(pattern: str) -> ParsedRegex:
    """Parse safe regex subset into an AST; raise PolicyError with column on error."""
    if not isinstance(pattern, str):
        raise PolicyError("regex pattern must be a string", column=0)
    return _Parser(pattern).parse()
