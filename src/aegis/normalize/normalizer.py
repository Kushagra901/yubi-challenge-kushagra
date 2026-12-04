"""Offset-preserving 7-stage text normalizer and deterministic token vocabulary."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from aegis.normalize.confusables import CONFUSABLES, DIGIT_FOLD, ZERO_WIDTH_AND_BIDI
from aegis.normalize.numbers import (
    ALL_SINGLE_DIGITS,
    MULTIPLIERS,
    TEENS,
    TENS,
    PreToken,
    SpokenToken,
    convert_spoken_numbers,
)

_FILLERS: Final[frozenset[str]] = frozenset(
    {"um", "uh", "erm", "hmm", "hm", "uhh", "umm", "ah", "ahh", "er"}
)
_SPOKEN_TRIGGERS: Final[frozenset[str]] = frozenset(
    set(ALL_SINGLE_DIGITS) | set(TEENS) | set(TENS) | set(MULTIPLIERS)
)

_STUTTER_SINGLE_RE: Final[re.Pattern[str]] = re.compile(r"^([a-z])-\1([a-z]{2,})$")
_STUTTER_MULTI_RE: Final[re.Pattern[str]] = re.compile(r"^([a-z]{1,2})(?:-\1)+-(\1[a-z]+)$")
_ASCII_SUBTOK_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9_]+|[^a-z0-9_\s]")


def _is_word_char(ch: str) -> bool:
    """Return True for alphanumeric, underscore, and Devanagari/Indic combining marks."""
    if ch == "_" or ch.isalnum():
        return True
    return unicodedata.category(ch) in ("Mn", "Mc")


class TokenVocab:
    """Deterministic token-to-int interning table (0 reserved for <UNK>)."""

    def __init__(self, *, max_size: int = 100_000) -> None:
        if max_size <= 0:
            raise ValueError("max_size must be >= 1")
        self.max_size = max_size
        self._tok_to_id: dict[str, int] = {"<UNK>": 0}
        self._id_to_tok: list[str] = ["<UNK>"]

    def add_tokens(self, tokens: Iterable[str]) -> None:
        """Pre-seed deterministic vocabulary entries (for example, policy lexicons)."""
        for tok in tokens:
            self.intern(tok)

    def intern(self, token: str) -> int:
        """Return integer ID for token, assigning monotonically up to max_size (else 0)."""
        existing = self._tok_to_id.get(token)
        if existing is not None:
            return existing
        if len(self._id_to_tok) - 1 >= self.max_size:
            return 0
        new_id = len(self._id_to_tok)
        self._tok_to_id[token] = new_id
        self._id_to_tok.append(token)
        return new_id

    def get(self, token: str) -> int:
        """Look up token ID without mutating the vocabulary (returns 0 if unseen)."""
        return self._tok_to_id.get(token, 0)

    def __len__(self) -> int:
        return len(self._id_to_tok)


@dataclass(frozen=True, slots=True)
class NormText:
    """Normalized text plus exact token spans and char offset map back to original."""

    original: str
    text: str
    tokens: tuple[str, ...]
    tok_ids: tuple[int, ...]
    tok_tags: tuple[str, ...]
    spans: tuple[tuple[int, int], ...]
    omap: tuple[int, ...]


def _is_latin_extended(cp: int) -> bool:
    return (0x00C0 <= cp <= 0x024F) or (0x1E00 <= cp <= 0x1EFF)


def _collapse_stutter(word: str) -> str | None:
    m_multi = _STUTTER_MULTI_RE.match(word)
    if m_multi is not None:
        return m_multi.group(2)
    m_single = _STUTTER_SINGLE_RE.match(word)
    if m_single is not None:
        return m_single.group(1) + m_single.group(2)
    return None


def _chars_to_pretokens(chars: list[str], orig_idxs: list[int]) -> list[PreToken]:
    """Split char stream on spaces, collapse stutters, and emit word/punct PreTokens."""
    pretokens: list[PreToken] = []
    n = len(chars)
    i = 0
    while i < n:
        if chars[i] == " ":
            i += 1
            continue
        run_start = i
        while i < n and chars[i] != " ":
            i += 1
        chunk_str = "".join(chars[run_start:i])
        chunk_idxs = orig_idxs[run_start:i]

        collapsed = _collapse_stutter(chunk_str)
        if collapsed is not None:
            if collapsed not in _FILLERS:
                pretokens.append(
                    PreToken(
                        text=collapsed,
                        orig_start=chunk_idxs[0],
                        orig_end=chunk_idxs[-1] + 1,
                        is_word=True,
                    )
                )
            continue

        pos = 0
        m_len = len(chunk_str)
        while pos < m_len:
            if _is_word_char(chunk_str[pos]):
                s_off = pos
                while pos < m_len and _is_word_char(chunk_str[pos]):
                    pos += 1
                tok = chunk_str[s_off:pos]
                if tok not in _FILLERS:
                    pretokens.append(
                        PreToken(
                            text=tok,
                            orig_start=chunk_idxs[s_off],
                            orig_end=chunk_idxs[pos - 1] + 1,
                            is_word=True,
                        )
                    )
            else:
                tok = chunk_str[pos]
                pretokens.append(
                    PreToken(
                        text=tok,
                        orig_start=chunk_idxs[pos],
                        orig_end=chunk_idxs[pos] + 1,
                        is_word=False,
                    )
                )
                pos += 1
    return pretokens


def _build_norm_output(
    original: str, spoken_tokens: list[SpokenToken], vocab: TokenVocab
) -> NormText:
    out_chars: list[str] = []
    out_omap: list[int] = []
    tokens: list[str] = []
    tok_ids: list[int] = []
    tok_tags: list[str] = []
    spans: list[tuple[int, int]] = []

    for idx, tok in enumerate(spoken_tokens):
        if idx > 0 and out_omap:
            out_chars.append(" ")
            out_omap.append(out_omap[-1])
        tlen = len(tok.text)
        span_len = max(1, tok.orig_end - tok.orig_start)
        for char_pos, ch in enumerate(tok.text):
            out_chars.append(ch)
            # Distribute char offsets monotonically inside [orig_start, orig_end).
            mapped = tok.orig_start + min(span_len - 1, (char_pos * span_len) // max(1, tlen))
            if out_omap and mapped < out_omap[-1]:
                mapped = out_omap[-1]
            out_omap.append(mapped)
        tokens.append(tok.text)
        tok_ids.append(vocab.intern(tok.text))
        tok_tags.append(tok.tag)
        spans.append((tok.orig_start, tok.orig_end))

    return NormText(
        original=original,
        text="".join(out_chars),
        tokens=tuple(tokens),
        tok_ids=tuple(tok_ids),
        tok_tags=tuple(tok_tags),
        spans=tuple(spans),
        omap=tuple(out_omap),
    )


class Normalizer:
    """Deterministic 7-stage offset-preserving text normalizer."""

    def __init__(self, vocab: TokenVocab | None = None) -> None:
        self.vocab = vocab if vocab is not None else TokenVocab()

    def _normalize_ascii_fast(
        self, text: str, *, include_omap: bool = True, read_only_vocab: bool = False
    ) -> NormText:
        """O(N) C-accelerated fast path for pure ASCII text without hyphens."""
        lowered = text.lower()
        fillers = _FILLERS
        triggers = _SPOKEN_TRIGGERS
        tok_lookup = self.vocab.get if read_only_vocab else self.vocab.intern

        if not include_omap:
            raw_tokens: list[str] = []
            raw_spans: list[tuple[int, int]] = []
            raw_is_word: list[bool] = []
            has_spoken = False
            for match in _ASCII_SUBTOK_RE.finditer(lowered):
                tok = match.group(0)
                c0 = tok[0]
                is_word = c0.isalnum() or c0 == "_"
                if is_word:
                    if tok in fillers:
                        continue
                    if tok in triggers:
                        has_spoken = True
                raw_tokens.append(tok)
                raw_spans.append(match.span())
                raw_is_word.append(is_word)

            if not has_spoken:
                tids = tuple(tok_lookup(t) for t in raw_tokens)
                return NormText(
                    original=text,
                    text="",
                    tokens=tuple(raw_tokens),
                    tok_ids=tids,
                    tok_tags=(),
                    spans=tuple(raw_spans),
                    omap=(),
                )
            pretokens = [
                PreToken(t, s, e, w)
                for t, (s, e), w in zip(raw_tokens, raw_spans, raw_is_word, strict=True)
            ]
            spoken = convert_spoken_numbers(pretokens)
            tokens = tuple(t.text for t in spoken)
            return NormText(
                original=text,
                text=" ".join(tokens),
                tokens=tokens,
                tok_ids=tuple(tok_lookup(t) for t in tokens),
                tok_tags=tuple(t.tag for t in spoken),
                spans=tuple((t.orig_start, t.orig_end) for t in spoken),
                omap=(),
            )

        pretokens_full: list[PreToken] = []
        has_spoken = False
        for match in _ASCII_SUBTOK_RE.finditer(lowered):
            tok = match.group(0)
            s_off, e_off = match.span()
            c0 = tok[0]
            is_word = c0.isalnum() or c0 == "_"
            if is_word:
                if tok in fillers:
                    continue
                if tok in triggers:
                    has_spoken = True
            pretokens_full.append(PreToken(tok, s_off, e_off, is_word))

        if has_spoken:
            spoken_full = convert_spoken_numbers(pretokens_full)
        else:
            spoken_full = [
                SpokenToken(
                    t.text,
                    t.orig_start,
                    t.orig_end,
                    "NUM"
                    if (t.is_word and t.text.isdigit())
                    else ("WORD" if t.is_word else "PUNCT"),
                )
                for t in pretokens_full
            ]
        return _build_norm_output(text, spoken_full, self.vocab)

    def normalize_tokens_fast(self, text: str) -> tuple[list[str], list[int]] | None:
        """Ultra-fast C-regex token+id extraction for plain ASCII turns without fillers/numbers.

        Returns None when full normalization (Unicode, hyphens, fillers, spoken numbers) is needed.
        """
        if not text:
            return [], []
        if not text.isascii() or "-" in text:
            return None
        words = _ASCII_SUBTOK_RE.findall(text.lower())
        fillers = _FILLERS
        triggers = _SPOKEN_TRIGGERS
        tok_map = self.vocab._tok_to_id
        tids: list[int] = []
        for w in words:
            if w in fillers or w in triggers:
                return None
            tids.append(tok_map.get(w, 0))
        return words, tids

    def normalize(
        self, text: str, *, include_omap: bool = True, read_only_vocab: bool = False
    ) -> NormText:
        """Run stages 1..7 on original text and return NormText with exact offsets."""
        if not text:
            return NormText(
                original="",
                text="",
                tokens=(),
                tok_ids=(),
                tok_tags=(),
                spans=(),
                omap=(),
            )
        if text.isascii() and "-" not in text:
            return self._normalize_ascii_fast(
                text, include_omap=include_omap, read_only_vocab=read_only_vocab
            )

        chars: list[str] = []
        orig_idxs: list[int] = []
        prev_was_space = True
        zw_bidi = ZERO_WIDTH_AND_BIDI
        digit_fold = DIGIT_FOLD
        confusables = CONFUSABLES
        uc_norm = unicodedata.normalize
        uc_cat = unicodedata.category
        append_ch = chars.append
        append_idx = orig_idxs.append

        # Stages 1..4 in single linear pass over input characters.
        for orig_idx, raw_ch in enumerate(text):
            if raw_ch < "\x80":
                if raw_ch.isspace():
                    if not prev_was_space:
                        append_ch(" ")
                        append_idx(orig_idx)
                        prev_was_space = True
                else:
                    append_ch(raw_ch.lower())
                    append_idx(orig_idx)
                    prev_was_space = False
                continue

            if raw_ch in zw_bidi:
                continue

            cp = ord(raw_ch)
            if 0x0900 <= cp <= 0x097F:
                digit = digit_fold.get(raw_ch)
                expanded = digit if digit is not None else raw_ch
            elif raw_ch in digit_fold:
                expanded = digit_fold[raw_ch]
            elif uc_cat(raw_ch) in ("Mn", "Me"):
                continue
            else:
                nfkc = uc_norm("NFKC", raw_ch)
                buf: list[str] = []
                for c in nfkc:
                    if uc_cat(c) in ("Mn", "Me"):
                        continue
                    c_fold = digit_fold.get(c, c)
                    ccp = ord(c_fold)
                    if _is_latin_extended(ccp):
                        for dc in uc_norm("NFKD", c_fold):
                            if uc_cat(dc) not in ("Mn", "Me"):
                                buf.append(dc)
                    else:
                        buf.append(c_fold)
                expanded = "".join(buf)

            for ch in expanded:
                mapped = confusables.get(ch, ch)
                for folded in mapped.casefold():
                    if folded.isspace():
                        if not prev_was_space:
                            append_ch(" ")
                            append_idx(orig_idx)
                            prev_was_space = True
                    else:
                        append_ch(folded)
                        append_idx(orig_idx)
                        prev_was_space = False

        if chars and chars[-1] == " ":
            chars.pop()
            orig_idxs.pop()

        pretokens = _chars_to_pretokens(chars, orig_idxs)
        spoken = convert_spoken_numbers(pretokens)
        return _build_norm_output(text, spoken, self.vocab)
