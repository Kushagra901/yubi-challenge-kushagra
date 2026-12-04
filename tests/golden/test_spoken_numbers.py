"""Golden spoken-number and Hinglish digit conversion suite (60+ cases, E09)."""

from __future__ import annotations

import pytest

from aegis.normalize.normalizer import Normalizer

GOLDEN_SPOKEN_CASES: list[tuple[str, str]] = [
    ("zero", "0"),
    ("one", "1"),
    ("two", "2"),
    ("three", "3"),
    ("four", "4"),
    ("five", "5"),
    ("six", "6"),
    ("seven", "7"),
    ("eight", "8"),
    ("nine", "9"),
    ("ten", "10"),
    ("eleven", "11"),
    ("twelve", "12"),
    ("thirteen", "13"),
    ("fourteen", "14"),
    ("fifteen", "15"),
    ("sixteen", "16"),
    ("seventeen", "17"),
    ("eighteen", "18"),
    ("nineteen", "19"),
    ("twenty", "20"),
    ("twenty one", "21"),
    ("thirty four", "34"),
    ("forty two", "42"),
    ("fifty six", "56"),
    ("sixty eight", "68"),
    ("seventy nine", "79"),
    ("eighty three", "83"),
    ("ninety nine", "99"),
    ("one hundred", "100"),
    ("five hundred", "500"),
    ("five hundred twenty", "520"),
    ("double five", "55"),
    ("double zero", "00"),
    ("double oh", "00"),
    ("triple nine", "999"),
    ("triple zero", "000"),
    ("double five triple nine", "55999"),
    ("four two four two", "4242"),
    ("four oh two", "402"),
    ("nine o eight", "908"),
    ("one double two three", "1223"),
    ("triple four double five", "44455"),
    ("shunya", "0"),
    ("ek", "1"),
    ("paanch", "5"),
    ("panch", "5"),
    ("chhe", "6"),
    ("saat", "7"),
    ("aath", "8"),
    ("nau", "9"),
    ("ek do teen char", "1234"),
    ("do teen char paanch", "2345"),
    ("chhe saat aath nau", "6789"),
    ("double paanch", "55"),
    ("triple saat", "777"),
    ("shunya ek do teen", "0123"),
    ("char paanch chhe", "456"),
    ("devanagari \u0967\u0968\u0969\u096a", "devanagari 1234"),
    ("arabic \u0664\u0665\u0666\u0667", "arabic 4567"),
    ("fullwidth \uff19\uff18\uff17\uff16", "fullwidth 9876"),
]


@pytest.mark.golden
@pytest.mark.edge("E09")
@pytest.mark.phase_2
@pytest.mark.parametrize(("raw", "expected"), GOLDEN_SPOKEN_CASES)
def test_golden_spoken_numbers(raw: str, expected: str) -> None:
    """Verify 60+ English, Hinglish, and Unicode digit conversions."""
    norm = Normalizer().normalize(raw)
    assert norm.text == expected
    assert "NUM" in norm.tok_tags


@pytest.mark.golden
@pytest.mark.edge("E09")
@pytest.mark.phase_2
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("oh okay i understand", "oh okay i understand"),
        ("please do not call me", "please do not call me"),
        ("no thank you", "no thank you"),
        ("o really", "o really"),
        ("my teen daughter", "my teen daughter"),
        ("char data type", "char data type"),
    ],
)
def test_spoken_number_ambiguous_words_do_not_false_convert(raw: str, expected: str) -> None:
    """Ambiguous English/Hinglish words ('do', 'oh', 'teen', 'char') stay words standalone."""
    norm = Normalizer().normalize(raw)
    assert norm.text == expected
    assert "NUM" not in norm.tok_tags
