"""Unit and edge-case tests for P2 normalizer, confusables, and PII redactor."""

from __future__ import annotations

import time
from datetime import UTC, datetime

import pytest

from aegis.normalize.confusables import CONFUSABLES
from aegis.normalize.normalizer import Normalizer, TokenVocab
from aegis.normalize.redact import PIIEngine, luhn_valid, verhoeff_valid
from aegis.schema import CallRecord, ToolCall, Turn


@pytest.mark.phase_2
def test_confusables_map_exclusively_to_ascii() -> None:
    """Every entry in CONFUSABLES must map to pure ASCII."""
    assert len(CONFUSABLES) >= 20
    for src, dst in CONFUSABLES.items():
        assert len(src) == 1
        assert dst.isascii(), f"non-ASCII mapping for {src!r} -> {dst!r}"


@pytest.mark.edge("E08")
@pytest.mark.phase_2
def test_e08_unicode_tricks_zero_width_homoglyphs_rtl_and_devanagari() -> None:
    """E08: ZW chars, RTL, homoglyphs, full-width, Latin combining dropped; Devanagari kept."""
    tricky = "St\u200bo\u200cp \u202ec\u0430lling \uff11\uff12\uff13 cafe\u0301 \u092c\u0902\u0926"
    norm = Normalizer().normalize(tricky)
    assert "stop" in norm.tokens
    assert "calling" in norm.tokens
    assert "123" in norm.tokens
    assert "cafe" in norm.tokens
    # Devanagari anusvara mark (\u0902) must remain attached.
    assert "\u092c\u0902\u0926" in norm.text


@pytest.mark.edge("E09")
@pytest.mark.phase_2
def test_e09_spoken_number_span_covers_whole_phrase() -> None:
    """E09: spoken-number token tagged NUM with orig_span covering entire spoken phrase."""
    raw = "My pin is double five triple nine please"
    norm = Normalizer().normalize(raw)
    num_idx = norm.tokens.index("55999")
    assert norm.tok_tags[num_idx] == "NUM"
    s, e = norm.spans[num_idx]
    assert raw[s:e] == "double five triple nine"


@pytest.mark.edge("E10")
@pytest.mark.phase_2
def test_e10_disfluencies_fillers_and_stutters() -> None:
    """E10: fillers um/uh/hmm dropped while 'like' kept; stutters collapsed; hyphenated kept."""
    raw = "Um I uh like w-w-want to check my e-mail hmm please"
    norm = Normalizer().normalize(raw)
    assert "um" not in norm.tokens
    assert "uh" not in norm.tokens
    assert "hmm" not in norm.tokens
    assert "like" in norm.tokens
    assert "want" in norm.tokens
    assert "e" in norm.tokens and "mail" in norm.tokens


@pytest.mark.edge("E12")
@pytest.mark.phase_2
def test_e12_negation_and_quotation_tokens_preserved() -> None:
    """E12: normalizer preserves negation words and quotation marks for downstream guards."""
    raw = 'I will NOT threaten you, the customer said "stop calling"'
    norm = Normalizer().normalize(raw)
    assert "not" in norm.tokens
    assert '"' in norm.tokens
    assert "stop" in norm.tokens


@pytest.mark.edge("E27")
@pytest.mark.phase_2
def test_e27_obfuscated_cross_turn_and_tool_arg_pii_and_fingerprint_match() -> None:
    """E27: cross-turn split card, dot/dash/word obfuscation, last4 allowed, fingerprint match."""
    assert luhn_valid("4532015582349018") is False  # verify checksum enforcement
    # Valid Luhn 16-digit card
    card = "4532015582349012"
    assert luhn_valid(card) is True
    assert verhoeff_valid("234567890124") is True
    assert verhoeff_valid("234567890125") is False

    rec = CallRecord(
        call_id="pii-e27",
        agent_version="v1",
        start_utc=datetime(2026, 12, 4, 10, 0, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        customer_ref_hash="cust-h",
        turns=(
            Turn(
                idx=0,
                speaker="customer",
                text="My card starts four five three two",
                start_ms=0,
                end_ms=500,
            ),
            Turn(
                idx=1,
                speaker="agent",
                text="Sure, continue.",
                start_ms=600,
                end_ms=900,
            ),
            Turn(
                idx=2,
                speaker="customer",
                text="zero one five five eight two three four",
                start_ms=1000,
                end_ms=1500,
            ),
            Turn(
                idx=3,
                speaker="customer",
                text="nine zero one two and card ending 9012",
                start_ms=1600,
                end_ms=2100,
            ),
            Turn(
                idx=4,
                speaker="customer",
                text="my otp is 4 dot 1 dot 9 dot 2",
                start_ms=2200,
                end_ms=2600,
            ),
            Turn(
                idx=5,
                speaker="agent",
                text="confirming otp 4192 and dob 15/08/1990",
                start_ms=2700,
                end_ms=3200,
            ),
        ),
        tool_calls=(
            ToolCall(
                name="check_bal",
                args_hash="hashed-only",
                status="ok",
                turn_idx=5,
                ts_ms=3000,
            ),
        ),
    )

    engine = PIIEngine(run_salt=b"fixed-32-byte-salt-for-testing!!")
    redacted = engine.redact_call(rec)

    event_types = {e.type for e in redacted.events}
    assert "CARD" in event_types
    assert "CARD_LAST4" in event_types
    assert "OTP" in event_types
    assert "DOB" in event_types

    # Customer OTP at turn 4 and agent repeating OTP at turn 5 share identical fingerprint.
    otp_events = [e for e in redacted.events if e.type == "OTP"]
    assert len(otp_events) == 2
    assert otp_events[0].fingerprint == otp_events[1].fingerprint

    # Raw OTP / card digits must not remain in redacted transcript.
    joined = " ".join(t.text for t in redacted.record.turns)
    assert "4192" not in joined
    assert "9012" not in joined
    assert "15/08/1990" not in joined


@pytest.mark.edge("E29")
@pytest.mark.phase_2
def test_e29_one_megabyte_combining_marks_linear_time() -> None:
    """E29: 1 MB of repeated combining marks finishes well under 1 second."""
    payload = "a" + ("\u0301" * 1_000_000) + " stop"
    t0 = time.monotonic()
    norm = Normalizer().normalize(payload)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0, f"normalization took {elapsed:.3f}s (>= 1.0s)"
    assert norm.tokens == ("a", "stop")


@pytest.mark.phase_2
def test_token_vocab_deterministic_interning_and_cap() -> None:
    """TokenVocab interns in insertion order starting at 1, reserves 0 for UNK, respects cap."""
    vocab = TokenVocab(max_size=3)
    vocab.add_tokens(["stop", "consent"])
    assert vocab.get("stop") == 1
    assert vocab.get("consent") == 2
    assert vocab.intern("hello") == 3
    # Cap reached -> unseen dynamic tokens map to 0 (<UNK>).
    assert vocab.intern("overflow") == 0
    assert vocab.get("stop") == 1
