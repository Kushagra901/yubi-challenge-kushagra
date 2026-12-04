"""Invariant I-08: Offset-map monotonicity and evidence span round-trip verification."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aegis.normalize.normalizer import Normalizer
from aegis.normalize.redact import EvidenceSpan, PIIEngine, verify_span
from aegis.schema import CallRecord, Turn

_NASTY_ALPHABET = (
    list("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,-:/'\"")
    + [
        "\u200b",  # ZWSP
        "\u200c",  # ZWNJ
        "\u200d",  # ZWJ
        "\u2060",  # word joiner
        "\ufeff",  # BOM
        "\u00ad",  # soft hyphen
        "\u202e",  # RLO
        "\u2066",  # LRI
        "\u2069",  # PDI
        "\u0301",  # combining acute
        "\u0308",  # combining diaeresis
        "\u0430",  # Cyrillic a
        "\u043e",  # Cyrillic o
        "\u0435",  # Cyrillic e
        "\u0440",  # Cyrillic p
        "\u03bf",  # Greek omicron
        "\uff11",  # full-width 1
        "\uff15",  # full-width 5
        "\ufb01",  # fi ligature
        "\u2105",  # c/o ligature
        "\u0915",  # Devanagari ka
        "\u093e",  # Devanagari aa matra
        "\u0967",  # Devanagari 1
        "\U0001f600",  # emoji
    ]
)


@pytest.mark.invariant
@pytest.mark.property
@pytest.mark.phase_2
@given(text=st.text(alphabet=st.sampled_from(_NASTY_ALPHABET), min_size=0, max_size=120))
@settings(max_examples=200, deadline=None, database=None)
def test_i08_normalizer_omap_and_spans_monotone_in_bounds(text: str) -> None:
    """Every token span and char offset map must stay within bounds and monotone."""
    norm = Normalizer().normalize(text)

    assert norm.original == text
    assert len(norm.omap) == len(norm.text)
    assert len(norm.tokens) == len(norm.tok_ids) == len(norm.spans) == len(norm.tok_tags)

    for i, orig_idx in enumerate(norm.omap):
        assert 0 <= orig_idx < len(text)
        if i > 0:
            assert norm.omap[i - 1] <= orig_idx

    for k, (start, end) in enumerate(norm.spans):
        assert 0 <= start < end <= len(text)
        if k > 0:
            prev_start, prev_end = norm.spans[k - 1]
            assert prev_start <= start
            assert prev_end <= end


@pytest.mark.invariant
@pytest.mark.phase_2
def test_i08_verify_span_roundtrip_and_rejection() -> None:
    """verify_span validates real redacted spans and rejects forged or out-of-range spans."""
    text = "Agent verified card 4532 0155 8234 9012 and mentioned delay."
    record = CallRecord(
        call_id="span-check-1",
        agent_version="v1",
        start_utc=datetime(2026, 12, 4, 10, 0, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        customer_ref_hash="cust-hash",
        turns=(
            Turn(
                idx=0,
                speaker="agent",
                text=text,
                start_ms=0,
                end_ms=1000,
                asr_conf=0.95,
            ),
        ),
    )
    engine = PIIEngine(run_salt=b"unit-test-salt-32-bytes-00000001")
    redacted = engine.redact_call(record)

    # Non-PII span ("mentioned")
    m_start = text.index("mentioned")
    m_end = m_start + len("mentioned")
    good_ev = EvidenceSpan(
        turn_idx=0,
        orig_start=m_start,
        orig_end=m_end,
        redacted_excerpt="mentioned",
        rule_id="TEST",
        explanation="token match",
    )
    assert verify_span(record, good_ev, redacted_call=redacted, engine=engine) is True

    # Span containing PII must match the redacted placeholder excerpt, never raw digits
    c_start = text.index("4532")
    c_end = text.index("9012") + 4
    redacted_ev = EvidenceSpan(
        turn_idx=0,
        orig_start=c_start,
        orig_end=c_end,
        redacted_excerpt="[CARD_1]",
        rule_id="P11",
        explanation="card detected",
    )
    assert verify_span(record, redacted_ev, redacted_call=redacted, engine=engine) is True

    raw_leak_ev = EvidenceSpan(
        turn_idx=0,
        orig_start=c_start,
        orig_end=c_end,
        redacted_excerpt="4532 0155 8234 9012",
        rule_id="P11",
        explanation="unredacted",
    )
    assert verify_span(record, raw_leak_ev, redacted_call=redacted, engine=engine) is False

    bad_bounds = EvidenceSpan(
        turn_idx=0,
        orig_start=0,
        orig_end=len(text) + 10,
        redacted_excerpt="oops",
        rule_id="TEST",
        explanation="oob",
    )
    assert verify_span(record, bad_bounds, redacted_call=redacted, engine=engine) is False

    empty_span = EvidenceSpan(
        turn_idx=0,
        orig_start=5,
        orig_end=5,
        redacted_excerpt="",
        rule_id="TEST",
        explanation="empty",
    )
    assert verify_span(record, empty_span, redacted_call=redacted, engine=engine) is False
