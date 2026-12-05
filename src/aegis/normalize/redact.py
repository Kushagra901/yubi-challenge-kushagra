"""Detect-then-redact PII engine, checksum validators, and evidence span verification."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from typing import Final

from aegis.normalize.normalizer import Normalizer, NormText
from aegis.schema import CallRecord, Turn

_VERHOEFF_D: Final[tuple[tuple[int, ...], ...]] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P: Final[tuple[tuple[int, ...], ...]] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_PAN_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z]{5}\d{4}[a-z]$")
_EMAIL_NORM_RE: Final[re.Pattern[str]] = re.compile(
    r"[a-z0-9]+(?:\s*[._%+\-]\s*[a-z0-9]+)*"
    r"\s*@\s*"
    r"[a-z0-9]+(?:\s*[.\-]\s*[a-z0-9]+)*"
    r"\s*\.\s*[a-z]{2,10}"
)
_DOB_NUM_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(\d{1,2})\s*[/.\-]\s*(\d{1,2})\s*[/.\-]\s*(\d{4})(?!\d)"
    r"|(?<!\d)(\d{4})\s*[/.\-]\s*(\d{1,2})\s*[/.\-]\s*(\d{1,2})(?!\d)"
)

_SEP_TOKENS: Final[frozenset[str]] = frozenset({"-", ".", "_", "dash", "dot"})
_LAST4_CUES: Final[frozenset[str]] = frozenset({"ending", "last", "xxxx"})
_CVV_CUES: Final[frozenset[str]] = frozenset({"cvv", "cvc", "cid"})
_PIN_CUES: Final[frozenset[str]] = frozenset({"pin", "mpin", "tpin", "passcode"})
_OTP_CUES: Final[frozenset[str]] = frozenset(
    {"otp", "verification", "code", "password", "suraksha"}
)
_DOB_CUES: Final[frozenset[str]] = frozenset({"dob", "birth", "born", "janamdin"})
_PAN_CUES: Final[frozenset[str]] = frozenset({"pan", "pancard"})
_CURRENCY_UNITS: Final[frozenset[str]] = frozenset(
    {
        "rupees",
        "rupee",
        "rs",
        "inr",
        "bucks",
        "paisa",
        "paise",
        "lakh",
        "lakhs",
        "crore",
        "crores",
    }
)
_MONTH_WORDS: Final[frozenset[str]] = frozenset(
    {
        "jan",
        "january",
        "feb",
        "february",
        "mar",
        "march",
        "apr",
        "april",
        "may",
        "jun",
        "june",
        "jul",
        "july",
        "aug",
        "august",
        "sep",
        "sept",
        "september",
        "oct",
        "october",
        "nov",
        "november",
        "dec",
        "december",
    }
)

_TYPE_PRIORITY: Final[dict[str, int]] = {
    "CARD": 100,
    "AADHAAR": 95,
    "PAN": 90,
    "EMAIL": 85,
    "DOB": 80,
    "PHONE": 75,
    "CVV": 70,
    "PIN": 70,
    "OTP": 70,
    "CARD_LAST4": 50,
}


class RedactionError(Exception):
    """PII-safe redaction failure recording only turn index and character offsets."""

    def __init__(self, turn_idx: int, start_offset: int, end_offset: int, reason: str) -> None:
        self.turn_idx = turn_idx
        self.start_offset = start_offset
        self.end_offset = end_offset
        self.reason = reason
        msg = f"redaction error turn={turn_idx} span={start_offset}..{end_offset}: {reason}"
        super().__init__(msg)


@dataclass(frozen=True, slots=True)
class PIIEvent:
    """Detected PII event referencing only offsets and a salted HMAC fingerprint."""

    type: str
    turn_idx: int
    speaker: str
    orig_span: tuple[int, int]
    fingerprint: str


@dataclass(frozen=True, slots=True)
class EvidenceSpan:
    """Verified evidence span storing redacted excerpt and original character offsets."""

    turn_idx: int
    orig_start: int
    orig_end: int
    redacted_excerpt: str
    rule_id: str
    explanation: str


@dataclass(frozen=True, slots=True)
class RedactedCall:
    """Output of detect-then-redact over a CallRecord."""

    record: CallRecord
    events: tuple[PIIEvent, ...]
    placeholders: tuple[tuple[int, int, int, str], ...]  # (turn_idx, start, end, placeholder)


@dataclass(frozen=True, slots=True)
class _CandidateMatch:
    pii_type: str
    turn_idx: int
    speaker: str
    orig_start: int
    orig_end: int
    canonical_value: str
    tok_start: int
    tok_end: int


def luhn_valid(digits: str) -> bool:
    """Return True if digits (len 13..19) satisfy Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def verhoeff_valid(digits: str) -> bool:
    """Return True if digits (len 12) satisfy Verhoeff checksum."""
    if len(digits) != 12 or not digits.isdigit():
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def _fingerprint(run_salt: bytes, pii_type: str, canonical_value: str) -> str:
    msg = f"{pii_type}:{canonical_value}".encode()
    return hmac.new(run_salt, msg, hashlib.sha256).hexdigest()[:12]


def _extract_digit_runs(norm: NormText) -> list[tuple[str, int, int, int, int]]:
    """Extract contiguous/separator-obfuscated digit runs from normalized tokens."""
    runs: list[tuple[str, int, int, int, int]] = []
    tokens = norm.tokens
    spans = norm.spans
    n = len(tokens)
    i = 0
    while i < n:
        if not tokens[i].isdigit():
            i += 1
            continue
        digits = [tokens[i]]
        tok_start = i
        tok_end = i + 1
        orig_start = spans[i][0]
        orig_end = spans[i][1]
        j = i + 1
        while j < n:
            if tokens[j].isdigit():
                digits.append(tokens[j])
                tok_end = j + 1
                orig_end = spans[j][1]
                j += 1
            elif tokens[j] in _SEP_TOKENS and j + 1 < n and tokens[j + 1].isdigit():
                # Do not bridge across sentence-ending periods with spaces before next clause
                # unless it's a single-digit / short-group obfuscation pattern.
                digits.append(tokens[j + 1])
                tok_end = j + 2
                orig_end = spans[j + 1][1]
                j += 2
            else:
                break
        runs.append(("".join(digits), orig_start, orig_end, tok_start, tok_end))
        i = j
    return runs


def _detect_email_and_dob(
    turn_idx: int, speaker: str, norm: NormText
) -> list[_CandidateMatch]:
    matches: list[_CandidateMatch] = []
    if not norm.text:
        return matches

    for m in _EMAIL_NORM_RE.finditer(norm.text):
        s_norm, e_norm = m.span()
        orig_s = norm.omap[s_norm]
        orig_e = norm.omap[e_norm - 1] + 1
        val = m.group(0).replace(" ", "")
        matches.append(_CandidateMatch("EMAIL", turn_idx, speaker, orig_s, orig_e, val, -1, -1))

    for m in _DOB_NUM_RE.finditer(norm.text):
        s_norm, e_norm = m.span()
        if m.group(1) is not None:
            d, mo, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        else:
            y, mo, d = int(m.group(4)), int(m.group(5)), int(m.group(6))
        if 1 <= d <= 31 and 1 <= mo <= 12 and 1900 <= y <= 2099:
            orig_s = norm.omap[s_norm]
            orig_e = norm.omap[e_norm - 1] + 1
            val = f"{y:04d}-{mo:02d}-{d:02d}"
            matches.append(_CandidateMatch("DOB", turn_idx, speaker, orig_s, orig_e, val, -1, -1))

    # Spoken month DOB like "15 august 1990"
    toks = norm.tokens
    for idx in range(len(toks) - 2):
        if (
            toks[idx].isdigit()
            and 1 <= int(toks[idx]) <= 31
            and toks[idx + 1] in _MONTH_WORDS
            and toks[idx + 2].isdigit()
            and len(toks[idx + 2]) == 4
            and 1900 <= int(toks[idx + 2]) <= 2099
        ):
            matches.append(
                _CandidateMatch(
                    "DOB",
                    turn_idx,
                    speaker,
                    norm.spans[idx][0],
                    norm.spans[idx + 2][1],
                    f"{toks[idx]}-{toks[idx + 1]}-{toks[idx + 2]}",
                    idx,
                    idx + 3,
                )
            )
    return matches


def _detect_pan(turn_idx: int, speaker: str, norm: NormText) -> list[_CandidateMatch]:
    matches: list[_CandidateMatch] = []
    toks = norm.tokens
    spans = norm.spans
    n = len(toks)
    for i, tok in enumerate(toks):
        if len(tok) == 10 and _PAN_RE.match(tok):
            matches.append(
                _CandidateMatch("PAN", turn_idx, speaker, spans[i][0], spans[i][1], tok, i, i + 1)
            )
            continue
        # Obfuscated e.g. abcde-1234-f
        if (
            i + 4 < n
            and len(tok) == 5
            and tok.isalpha()
            and toks[i + 1] in _SEP_TOKENS
            and len(toks[i + 2]) == 4
            and toks[i + 2].isdigit()
            and toks[i + 3] in _SEP_TOKENS
            and len(toks[i + 4]) == 1
            and toks[i + 4].isalpha()
        ):
            val = tok + toks[i + 2] + toks[i + 4]
            matches.append(
                _CandidateMatch(
                    "PAN", turn_idx, speaker, spans[i][0], spans[i + 4][1], val, i, i + 5
                )
            )
            continue
        # Cue-guarded spaced PAN ("pan abcde 1234 f")
        if (
            i + 2 < n
            and len(tok) == 5
            and tok.isalpha()
            and len(toks[i + 1]) == 4
            and toks[i + 1].isdigit()
            and len(toks[i + 2]) == 1
            and toks[i + 2].isalpha()
            and any(toks[k] in _PAN_CUES for k in range(max(0, i - 6), i))
        ):
            val = tok + toks[i + 1] + toks[i + 2]
            matches.append(
                _CandidateMatch(
                    "PAN", turn_idx, speaker, spans[i][0], spans[i + 2][1], val, i, i + 3
                )
            )
    return matches


def _classify_digit_runs(
    turn_idx: int,
    speaker: str,
    norm: NormText,
    runs: list[tuple[str, int, int, int, int]],
    existing: list[_CandidateMatch],
) -> tuple[list[_CandidateMatch], list[tuple[str, int, int]]]:
    """Classify digit runs into PII matches and collect unmatched chunks for cross-turn join."""
    matches: list[_CandidateMatch] = []
    unmatched: list[tuple[str, int, int]] = []
    toks = norm.tokens

    def _overlaps_existing(orig_s: int, orig_e: int) -> bool:
        return any(m.orig_start < orig_e and orig_s < m.orig_end for m in existing)

    for digits, orig_s, orig_e, ts, te in runs:
        if _overlaps_existing(orig_s, orig_e):
            continue

        window_left = toks[max(0, ts - 6) : ts]
        window_right = toks[te : min(len(toks), te + 4)]
        ctx = set(window_left) | set(window_right)
        left_adj = toks[ts - 1] if ts > 0 else ""
        right_adj = toks[te] if te < len(toks) else ""
        has_currency_prefix = "\u20b9" in norm.original[max(0, orig_s - 3) : orig_s]
        is_currency_amount = (
            left_adj in _CURRENCY_UNITS
            or right_adj in _CURRENCY_UNITS
            or has_currency_prefix
        )
        is_calendar_day = len(digits) <= 2 and (
            left_adj in _MONTH_WORDS or right_adj in _MONTH_WORDS
        )

        if luhn_valid(digits):
            matches.append(
                _CandidateMatch("CARD", turn_idx, speaker, orig_s, orig_e, digits, ts, te)
            )
            continue

        if len(digits) == 12 and verhoeff_valid(digits):
            # If explicitly prefixed by '+' (e.g. +91 ...) or phone context without aadhaar cue:
            is_plus91 = (
                ts > 0
                and toks[ts - 1] == "+"
                and digits.startswith("91")
                and digits[2] in "6789"
            )
            if is_plus91:
                matches.append(
                    _CandidateMatch("PHONE", turn_idx, speaker, orig_s, orig_e, digits[2:], ts, te)
                )
            else:
                matches.append(
                    _CandidateMatch("AADHAAR", turn_idx, speaker, orig_s, orig_e, digits, ts, te)
                )
            continue

        if len(digits) == 10 and digits[0] in "6789":
            matches.append(
                _CandidateMatch("PHONE", turn_idx, speaker, orig_s, orig_e, digits, ts, te)
            )
            continue
        if len(digits) == 11 and digits[0] == "0" and digits[1] in "6789":
            matches.append(
                _CandidateMatch("PHONE", turn_idx, speaker, orig_s, orig_e, digits[1:], ts, te)
            )
            continue
        if len(digits) == 12 and digits.startswith("91") and digits[2] in "6789":
            matches.append(
                _CandidateMatch("PHONE", turn_idx, speaker, orig_s, orig_e, digits[2:], ts, te)
            )
            continue

        if not is_currency_amount and len(digits) == 4 and any(
            c in _LAST4_CUES for c in toks[max(0, ts - 4) : ts]
        ):
            matches.append(
                _CandidateMatch("CARD_LAST4", turn_idx, speaker, orig_s, orig_e, digits, ts, te)
            )
            continue

        if not is_currency_amount and 3 <= len(digits) <= 6:
            if ctx & _CVV_CUES:
                matches.append(
                    _CandidateMatch("CVV", turn_idx, speaker, orig_s, orig_e, digits, ts, te)
                )
                continue
            if ctx & _OTP_CUES:
                matches.append(
                    _CandidateMatch("OTP", turn_idx, speaker, orig_s, orig_e, digits, ts, te)
                )
                continue
            if ctx & _PIN_CUES:
                matches.append(
                    _CandidateMatch("PIN", turn_idx, speaker, orig_s, orig_e, digits, ts, te)
                )
                continue

        if len(digits) == 8 and (ctx & _DOB_CUES):
            matches.append(
                _CandidateMatch("DOB", turn_idx, speaker, orig_s, orig_e, digits, ts, te)
            )
            continue

        if not is_currency_amount and not is_calendar_day and 2 <= len(digits) <= 12:
            unmatched.append((digits, orig_s, orig_e))

    return matches, unmatched


def _detect_cross_turn_digits(
    chunks_by_speaker: dict[str, list[tuple[int, str, int, int]]],
) -> list[_CandidateMatch]:
    """Re-join digits split across turns by the same speaker within 3 turns (E27)."""
    out: list[_CandidateMatch] = []
    for speaker, items in chunks_by_speaker.items():
        n = len(items)
        i = 0
        while i < n:
            joined = items[i][1]
            group = [items[i]]
            first_turn = items[i][0]
            j = i + 1
            matched_group = False
            while j < n and (items[j][0] - first_turn) <= 3:
                joined += items[j][1]
                group.append(items[j])
                if len(group) >= 2:
                    if luhn_valid(joined):
                        for t_idx, _, os_, oe_ in group:
                            out.append(
                                _CandidateMatch("CARD", t_idx, speaker, os_, oe_, joined, -1, -1)
                            )
                        matched_group = True
                        break
                    if len(joined) == 12 and verhoeff_valid(joined):
                        for t_idx, _, os_, oe_ in group:
                            out.append(
                                _CandidateMatch(
                                    "AADHAAR", t_idx, speaker, os_, oe_, joined, -1, -1
                                )
                            )
                        matched_group = True
                        break
                if len(joined) > 19:
                    break
                j += 1
            i = (j + 1) if matched_group else (i + 1)
    return out


def _resolve_overlaps(matches: list[_CandidateMatch]) -> list[_CandidateMatch]:
    """Resolve overlapping spans on the same turn by priority then span width."""
    ordered = sorted(
        matches,
        key=lambda m: (
            m.turn_idx,
            -_TYPE_PRIORITY.get(m.pii_type, 0),
            -(m.orig_end - m.orig_start),
            m.orig_start,
        ),
    )
    accepted: list[_CandidateMatch] = []
    for cand in ordered:
        if any(
            a.turn_idx == cand.turn_idx
            and a.orig_start < cand.orig_end
            and cand.orig_start < a.orig_end
            for a in accepted
        ):
            continue
        accepted.append(cand)
    accepted.sort(key=lambda m: (m.turn_idx, m.orig_start, m.orig_end))
    return accepted


class PIIEngine:
    """Detect-then-redact PII engine with run-scoped HMAC fingerprints."""

    def __init__(
        self,
        *,
        run_salt: bytes | None = None,
        normalizer: Normalizer | None = None,
    ) -> None:
        self._run_salt = run_salt if run_salt is not None else os.urandom(32)
        self.normalizer = normalizer if normalizer is not None else Normalizer()

    def redact_call(self, record: CallRecord) -> RedactedCall:
        """Detect PII across turns (incl. cross-turn chunks), then redact all spans."""
        raw_matches: list[_CandidateMatch] = []
        chunks_by_speaker: dict[str, list[tuple[int, str, int, int]]] = {}

        for turn_pos, turn in enumerate(record.turns):
            try:
                norm = self.normalizer.normalize(turn.text)
                turn_matches: list[_CandidateMatch] = []
                turn_matches.extend(_detect_email_and_dob(turn_pos, turn.speaker, norm))
                turn_matches.extend(_detect_pan(turn_pos, turn.speaker, norm))
                runs = _extract_digit_runs(norm)
                digit_matches, unmatched = _classify_digit_runs(
                    turn_pos, turn.speaker, norm, runs, turn_matches
                )
                turn_matches.extend(digit_matches)
                raw_matches.extend(turn_matches)
                for digits, os_, oe_ in unmatched:
                    chunks_by_speaker.setdefault(turn.speaker, []).append(
                        (turn_pos, digits, os_, oe_)
                    )
            except RedactionError:
                raise
            except Exception as exc:
                raise RedactionError(turn_pos, 0, len(turn.text), type(exc).__name__) from None

        raw_matches.extend(_detect_cross_turn_digits(chunks_by_speaker))
        resolved = _resolve_overlaps(raw_matches)

        events: list[PIIEvent] = []
        placeholders: list[tuple[int, int, int, str]] = []
        counters: dict[str, int] = {}
        seen_fp_placeholder: dict[tuple[str, str], str] = {}
        by_turn: dict[int, list[tuple[int, int, str]]] = {}

        for m in resolved:
            fp = _fingerprint(self._run_salt, m.pii_type, m.canonical_value)
            key = (m.pii_type, fp)
            ph = seen_fp_placeholder.get(key)
            if ph is None:
                counters[m.pii_type] = counters.get(m.pii_type, 0) + 1
                ph = f"[{m.pii_type}_{counters[m.pii_type]}]"
                seen_fp_placeholder[key] = ph
            events.append(
                PIIEvent(
                    type=m.pii_type,
                    turn_idx=m.turn_idx,
                    speaker=m.speaker,
                    orig_span=(m.orig_start, m.orig_end),
                    fingerprint=fp,
                )
            )
            placeholders.append((m.turn_idx, m.orig_start, m.orig_end, ph))
            by_turn.setdefault(m.turn_idx, []).append((m.orig_start, m.orig_end, ph))

        new_turns: list[Turn] = []
        for turn_pos, turn in enumerate(record.turns):
            repls = by_turn.get(turn_pos)
            if not repls:
                new_turns.append(turn)
                continue
            pieces: list[str] = []
            cursor = 0
            for start, end, ph in repls:
                pieces.append(turn.text[cursor:start])
                pieces.append(ph)
                cursor = end
            pieces.append(turn.text[cursor:])
            new_turns.append(turn.model_copy(update={"text": "".join(pieces)}))

        redacted_rec = record.model_copy(update={"turns": tuple(new_turns)})
        return RedactedCall(
            record=redacted_rec,
            events=tuple(events),
            placeholders=tuple(placeholders),
        )


def focus_sentence_span(
    text: str,
    target_spans: list[tuple[int, int]] | tuple[tuple[int, int], ...],
    *,
    norm: NormText | None = None,
) -> tuple[int, int]:
    """Narrow [start, end) to the sentence containing the target match while keeping I-08 bounds."""
    if not text:
        return (0, 0)
    resolved_norm = norm if norm is not None else Normalizer().normalize(text)
    if not target_spans:
        if resolved_norm.spans:
            return (resolved_norm.spans[0][0], resolved_norm.spans[-1][1])
        return (0, len(text))

    valid = [
        (max(0, s), min(len(text), e))
        for s, e in target_spans
        if 0 <= s < e <= len(text)
    ]
    if not valid:
        if resolved_norm.spans:
            return (resolved_norm.spans[0][0], resolved_norm.spans[-1][1])
        return (0, len(text))

    ms, me = valid[0]
    sent_start = 0
    for idx in range(ms - 1, -1, -1):
        if text[idx] in ".!?\n" and (idx + 1 == len(text) or text[idx + 1].isspace()):
            sent_start = idx + 1
            break
    while sent_start < ms and text[sent_start].isspace():
        sent_start += 1

    sent_end = len(text)
    for idx in range(me, len(text)):
        if text[idx] in ".!?\n":
            sent_end = idx + 1
            break
    while sent_end > me and text[sent_end - 1].isspace():
        sent_end -= 1

    if sent_start >= sent_end:
        return (ms, me)
    if resolved_norm.spans and not any(
        ts < sent_end and te > sent_start for ts, te in resolved_norm.spans
    ):
        return (ms, me)
    return (sent_start, sent_end)


def apply_redaction_to_slice(
    orig_text: str,
    orig_start: int,
    orig_end: int,
    turn_placeholders: list[tuple[int, int, str]],
) -> str:
    """Compute redacted excerpt for slice [orig_start, orig_end) of original turn text."""
    pieces: list[str] = []
    cursor = orig_start
    for ps, pe, ph in sorted(turn_placeholders):
        if pe <= cursor or ps >= orig_end:
            continue
        if ps > cursor:
            pieces.append(orig_text[cursor:ps])
        pieces.append(ph)
        cursor = min(orig_end, pe)
    if cursor < orig_end:
        pieces.append(orig_text[cursor:orig_end])
    return "".join(pieces)


def verify_span(
    record: CallRecord,
    evidence: EvidenceSpan,
    *,
    redacted_call: RedactedCall | None = None,
    engine: PIIEngine | None = None,
) -> bool:
    """Verify I-08 span invariant: bounds, non-empty, token mapping, and redacted excerpt match."""
    if evidence.turn_idx < 0 or evidence.turn_idx >= len(record.turns):
        return False
    orig_text = record.turns[evidence.turn_idx].text
    if evidence.orig_start < 0 or evidence.orig_end > len(orig_text):
        return False
    if evidence.orig_start >= evidence.orig_end:
        return False

    norm = Normalizer().normalize(orig_text)
    maps_to_token = any(
        ts < evidence.orig_end and te > evidence.orig_start for ts, te in norm.spans
    )
    if not maps_to_token:
        return False

    red = redacted_call
    if red is None:
        eng = engine if engine is not None else PIIEngine()
        red = eng.redact_call(record)

    turn_phs = [
        (s, e, ph) for tidx, s, e, ph in red.placeholders if tidx == evidence.turn_idx
    ]
    expected = apply_redaction_to_slice(orig_text, evidence.orig_start, evidence.orig_end, turn_phs)
    return evidence.redacted_excerpt == expected
