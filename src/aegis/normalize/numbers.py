"""Finite-state spoken-number and Hinglish-digit converter with offset spans."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True, slots=True)
class PreToken:
    """Intermediate token prior to spoken-number collapsing."""

    text: str
    orig_start: int
    orig_end: int
    is_word: bool


@dataclass(frozen=True, slots=True)
class SpokenToken:
    """Post-number-conversion token with tag ('WORD', 'NUM', or 'PUNCT')."""

    text: str
    orig_start: int
    orig_end: int
    tag: str


UNAMBIGUOUS_SINGLE_DIGITS: Final[dict[str, str]] = {
    "zero": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
    "shunya": "0",
    "sunya": "0",
    "ek": "1",
    "paanch": "5",
    "panch": "5",
    "chhe": "6",
    "che": "6",
    "saat": "7",
    "sat": "7",
    "aath": "8",
    "ath": "8",
    "nau": "9",
}

# Ambiguous in English prose ('oh', 'o', 'do', 'teen', 'char'): only convert inside numeric runs.
AMBIGUOUS_SINGLE_DIGITS: Final[dict[str, str]] = {
    "oh": "0",
    "o": "0",
    "do": "2",
    "teen": "3",
    "char": "4",
}

ALL_SINGLE_DIGITS: Final[dict[str, str]] = {
    **UNAMBIGUOUS_SINGLE_DIGITS,
    **AMBIGUOUS_SINGLE_DIGITS,
}

TEENS: Final[dict[str, int]] = {
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "thirteen": 13,
    "fourteen": 14,
    "fifteen": 15,
    "sixteen": 16,
    "seventeen": 17,
    "eighteen": 18,
    "nineteen": 19,
}

TENS: Final[dict[str, int]] = {
    "twenty": 20,
    "thirty": 30,
    "forty": 40,
    "fifty": 50,
    "sixty": 60,
    "seventy": 70,
    "eighty": 80,
    "ninety": 90,
}

MULTIPLIERS: Final[dict[str, int]] = {"double": 2, "triple": 3}

_ENGLISH_UNITS: Final[dict[str, int]] = {
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
}


def _single_digit_val(tok: PreToken, *, allow_ambiguous: bool) -> str | None:
    if not tok.is_word:
        return None
    if tok.text in UNAMBIGUOUS_SINGLE_DIGITS:
        return UNAMBIGUOUS_SINGLE_DIGITS[tok.text]
    if allow_ambiguous and tok.text in AMBIGUOUS_SINGLE_DIGITS:
        return AMBIGUOUS_SINGLE_DIGITS[tok.text]
    if len(tok.text) == 1 and tok.text.isdigit():
        return tok.text
    return None


def _can_start_spoken_run(tokens: list[PreToken], idx: int) -> bool:
    """True when tokens[idx] begins a valid spoken-number sequence (never bare ambiguous words)."""
    t = tokens[idx]
    if not t.is_word:
        return False
    w = t.text
    if w in UNAMBIGUOUS_SINGLE_DIGITS or w in TEENS or w in TENS:
        return True
    if w in MULTIPLIERS and idx + 1 < len(tokens):
        return _single_digit_val(tokens[idx + 1], allow_ambiguous=True) is not None
    if w in AMBIGUOUS_SINGLE_DIGITS and idx + 1 < len(tokens):
        nxt = tokens[idx + 1]
        if not nxt.is_word:
            return False
        nw = nxt.text
        return (
            nw in ALL_SINGLE_DIGITS
            or nw in TEENS
            or nw in TENS
            or (nw in MULTIPLIERS and idx + 2 < len(tokens))
        )
    return False


def _consume_one_unit(
    tokens: list[PreToken], pos: int, *, in_run: bool
) -> tuple[str, int] | None:
    """Consume one spoken-number atom/compound starting at pos; return (digits, next_pos)."""
    if pos >= len(tokens) or not tokens[pos].is_word:
        return None
    w = tokens[pos].text

    # X hundred [and] [tens [unit] | teen | unit]
    if w in _ENGLISH_UNITS and pos + 1 < len(tokens) and tokens[pos + 1].text == "hundred":
        base = _ENGLISH_UNITS[w] * 100
        cur = pos + 2
        if cur < len(tokens) and tokens[cur].text == "and":
            cur += 1
        if cur < len(tokens) and tokens[cur].text in TENS:
            rem = TENS[tokens[cur].text]
            cur += 1
            if cur < len(tokens) and tokens[cur].text in _ENGLISH_UNITS:
                rem += _ENGLISH_UNITS[tokens[cur].text]
                cur += 1
            return str(base + rem), cur
        if cur < len(tokens) and tokens[cur].text in TEENS:
            return str(base + TEENS[tokens[cur].text]), cur + 1
        if cur < len(tokens) and tokens[cur].text in _ENGLISH_UNITS:
            return str(base + _ENGLISH_UNITS[tokens[cur].text]), cur + 1
        return str(base), pos + 2

    # double/triple + digit
    if w in MULTIPLIERS and pos + 1 < len(tokens):
        d = _single_digit_val(tokens[pos + 1], allow_ambiguous=True)
        if d is not None:
            return d * MULTIPLIERS[w], pos + 2

    # tens [unit]
    if w in TENS:
        val = TENS[w]
        if pos + 1 < len(tokens) and tokens[pos + 1].text in _ENGLISH_UNITS:
            val += _ENGLISH_UNITS[tokens[pos + 1].text]
            return str(val), pos + 2
        return str(val), pos + 1

    # teens
    if w in TEENS:
        return str(TEENS[w]), pos + 1

    # single digit
    d_single = _single_digit_val(tokens[pos], allow_ambiguous=in_run)
    if d_single is not None and (w in ALL_SINGLE_DIGITS):
        return d_single, pos + 1

    return None


def convert_spoken_numbers(tokens: list[PreToken]) -> list[SpokenToken]:
    """Convert contiguous English/Hinglish spoken-number runs into NUM tokens."""
    out: list[SpokenToken] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if _can_start_spoken_run(tokens, i):
            first = _consume_one_unit(tokens, i, in_run=True)
            if first is not None:
                digits_parts = [first[0]]
                end_pos = first[1]
                while end_pos < n:
                    nxt = _consume_one_unit(tokens, end_pos, in_run=True)
                    if nxt is None:
                        break
                    digits_parts.append(nxt[0])
                    end_pos = nxt[1]
                out.append(
                    SpokenToken(
                        text="".join(digits_parts),
                        orig_start=tok.orig_start,
                        orig_end=tokens[end_pos - 1].orig_end,
                        tag="NUM",
                    )
                )
                i = end_pos
                continue

        if tok.is_word and tok.text.isdigit():
            tag = "NUM"
        elif tok.is_word:
            tag = "WORD"
        else:
            tag = "PUNCT"
        out.append(
            SpokenToken(
                text=tok.text,
                orig_start=tok.orig_start,
                orig_end=tok.orig_end,
                tag=tag,
            )
        )
        i += 1
    return out
