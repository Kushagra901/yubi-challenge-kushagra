"""Deterministic hashed word/char n-gram feature extractor over redacted normalized text."""

from __future__ import annotations

import math
import zlib
from typing import Final

from aegis.normalize.normalizer import Normalizer
from aegis.normalize.redact import PIIEngine
from aegis.schema import CallRecord

NUM_BUCKETS: Final[int] = 1 << 18  # 2**18 = 262,144
_BUCKET_MASK: Final[int] = NUM_BUCKETS - 1


def _hash_feature(key: str) -> int:
    return zlib.crc32(key.encode("utf-8")) & _BUCKET_MASK


def extract_features(
    record: CallRecord,
    *,
    normalizer: Normalizer | None = None,
    redactor: PIIEngine | None = None,
) -> dict[int, float]:
    """Extract L2-normalized sparse hashed word 1-3 grams and char 3-5 grams."""
    norm_engine = normalizer if normalizer is not None else Normalizer()
    pii = redactor if redactor is not None else PIIEngine(normalizer=norm_engine)
    redacted = pii.redact_call(record).record

    counts: dict[int, float] = {}
    for turn in redacted.turns:
        norm = norm_engine.normalize(turn.text, include_omap=False)
        toks = norm.tokens
        if not toks:
            continue
        spk = turn.speaker
        n_toks = len(toks)
        # Word 1..3-grams tagged by speaker
        for i in range(n_toks):
            b1 = _hash_feature(f"w1:{spk}:{toks[i]}")
            counts[b1] = counts.get(b1, 0.0) + 1.0
            if i + 1 < n_toks:
                b2 = _hash_feature(f"w2:{spk}:{toks[i]}_{toks[i + 1]}")
                counts[b2] = counts.get(b2, 0.0) + 1.0
            if i + 2 < n_toks:
                b3 = _hash_feature(f"w3:{spk}:{toks[i]}_{toks[i + 1]}_{toks[i + 2]}")
                counts[b3] = counts.get(b3, 0.0) + 1.0

        # Char 3..5-grams over normalized text
        joined = " ".join(toks)
        jlen = len(joined)
        for g in (3, 4, 5):
            if jlen < g:
                continue
            for pos in range(jlen - g + 1):
                bc = _hash_feature(f"c{g}:{spk}:{joined[pos : pos + g]}")
                counts[bc] = counts.get(bc, 0.0) + 0.5

    # Tool-call status indicators (no raw args)
    for tc in redacted.tool_calls:
        bt = _hash_feature(f"tool:{tc.name}:{tc.status}")
        counts[bt] = counts.get(bt, 0.0) + 1.0

    if not counts:
        return {}

    # Sublinear TF + unit L2 normalization
    sq_sum = 0.0
    for idx, raw_cnt in counts.items():
        val = 1.0 + math.log(raw_cnt)
        counts[idx] = val
        sq_sum += val * val
    inv_norm = 1.0 / math.sqrt(sq_sum) if sq_sum > 0.0 else 1.0
    for idx in counts:
        counts[idx] *= inv_norm
    return counts
