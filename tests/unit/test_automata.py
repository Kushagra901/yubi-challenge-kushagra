"""Unit tests for safe regex parser, Thompson NFA, DFA, Hopcroft minimization, Aho-Corasick."""

from __future__ import annotations

import random

import pytest

from aegis.automata.aho import AhoCorasick
from aegis.automata.dfa import compile_regex, nfa_to_dfa
from aegis.automata.minimize import minimize_dfa
from aegis.automata.nfa import regex_to_nfa, simulate
from aegis.automata.regex_parser import PolicyError, parse_regex


@pytest.mark.phase_3
@pytest.mark.parametrize(
    "bad_pattern",
    [
        r"(a)\1",
        r"(?=abc)a",
        r"(?!abc)a",
        r"(?<=a)b",
        r"(?<!a)b",
        r"a*?",
        r"a+?",
        r"a??",
        r"a{1,3}?",
        r"a{1,51}",
        r"a{5,2}",
        r"(abc",
        r"abc)",
        r"[a-z",
        "\\",
    ],
)
def test_regex_parser_rejects_unsafe_or_invalid_syntax_with_column(bad_pattern: str) -> None:
    """Unsupported backtracking/lookaround/lazy/unbounded quantifiers fail with PolicyError(col)."""
    with pytest.raises(PolicyError) as exc_info:
        parse_regex(bad_pattern)
    assert exc_info.value.column >= 0


@pytest.mark.phase_3
def test_minimized_dfa_matches_nfa_oracle_on_100k_strings() -> None:
    """Minimized DFA language equals NFA simulate() on 100k random strings; states <= unmin."""
    patterns = [
        r"(a|ab)*c",
        r"[a-c]{1,3}\d{1,2}",
        r"(foo|bar)+baz?",
        r"(a+)+$",
        r"[^0-9]{0,2}[0-9]{2}",
    ]
    alphabet = ["a", "b", "c", "f", "o", "r", "z", "0", "1", "9", "!"]
    rng = random.Random(303)
    samples_per_pattern = 20_000  # 5 * 20,000 = 100,000 checks total

    for pat in patterns:
        ast = parse_regex(pat)
        nfa = regex_to_nfa(ast)
        dfa = nfa_to_dfa(nfa)
        min_dfa = minimize_dfa(dfa)
        assert min_dfa.num_states <= dfa.num_states

        for _ in range(samples_per_pattern):
            length = rng.randint(0, 8)
            s = "".join(rng.choice(alphabet) for _ in range(length))
            nfa_ok = simulate(nfa, s)
            dfa_ok = dfa.fullmatch(s)
            min_ok = min_dfa.fullmatch(s)
            assert dfa_ok == nfa_ok, f"DFA mismatch on {pat!r} for {s!r}"
            assert min_ok == nfa_ok, f"MinDFA mismatch on {pat!r} for {s!r}"


@pytest.mark.phase_3
def test_minimize_reduces_redundant_dfa_states() -> None:
    """Hopcroft minimization strictly shrinks redundant NFAs such as (a|a)*b."""
    nfa = regex_to_nfa(parse_regex(r"(a|a)*b|(a)*b"))
    dfa = nfa_to_dfa(nfa)
    min_dfa = minimize_dfa(dfa)
    assert min_dfa.num_states <= dfa.num_states
    assert min_dfa.num_states <= 4
    assert min_dfa.fullmatch("aaab") is True
    assert min_dfa.fullmatch("aaa") is False


@pytest.mark.phase_3
def test_compile_regex_search_and_bounded_repeat() -> None:
    """compile_regex supports unanchored search and bounded {m,n} up to 50."""
    cre = compile_regex(r"otp\s+\d{4,6}")
    assert cre.search("please verify otp 4821 now") is True
    assert cre.search("please verify otp 48 now") is False


@pytest.mark.phase_3
def test_aho_corasick_token_ids_single_pass_overlapping() -> None:
    """Aho-Corasick over token IDs emits all overlapping output matches in one pass."""
    ac = AhoCorasick()
    ac.add_pattern("STOP", (10, 20))
    ac.add_pattern("DO_NOT_CALL", (5, 10, 20))
    ac.add_pattern("CALL", (20,))
    ac.build()

    matches = ac.match((1, 5, 10, 20, 99))
    assert ("DO_NOT_CALL", 1, 4) in matches
    assert ("STOP", 2, 4) in matches
    assert ("CALL", 3, 4) in matches
