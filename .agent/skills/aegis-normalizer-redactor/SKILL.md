---
name: aegis-normalizer-redactor
description: Phase P2 of AegisTrace. Builds the text normalizer with exact offset mapping back to original text, spoken-number and Hinglish-digit conversion, homoglyph and zero-width defence, tokenizer with interned token ids, and the detect-then-redact PII engine (Luhn, Verhoeff, PAN, phone, email, OTP, DOB). Use whenever work involves Unicode tricks, ASR noise, offsets or evidence spans, PII redaction, spoken digits, Hinglish, or invariants I-08 and I-10.
---

# P2: Normalization and redaction

## Normalizer (`src/aegis/normalize/normalizer.py`)
Input: original turn text. Output: `NormText(text, tokens, tok_ids, spans, omap)` where `omap[i]` = original char index for normalized char i, and `spans[k]=(orig_start, orig_end)` for token k.
Pipeline, each stage preserving the offset map (build char by char; when a stage maps one original char to several or none, assign all produced chars to that original index; deletions simply skip):
1. Strip zero-width (U+200B..U+200D, U+2060, U+FEFF), bidi controls (U+202A..U+202E, U+2066..U+2069), soft hyphen (E08).
2. NFKC per character (handles full-width digits, ligatures), then drop combining marks AFTER decomposition only for Latin text; keep Devanagari marks.
3. Homoglyph fold using a small curated confusables table (Cyrillic/Greek lookalikes to Latin, e.g. U+0430->a, U+043E->o, U+0435->e, U+03BF->o). Implement with stdlib only; keep table in `normalize/confusables.py` with a test that each entry maps to ASCII.
4. Casefold, collapse whitespace.
5. Disfluency strip: fillers (um, uh, hmm, like-as-filler is NOT stripped), stutter collapse `w-w-want` -> `want` (E10).
6. Spoken numbers (`numbers.py`): finite-state converter producing digit strings with spans: digit words (zero/oh/o, one..nine), `double X`, `triple X`, tens ("forty two"), Hinglish words (shunya, ek, do, teen, char, paanch, chhe, saat, aath, nau; also Devanagari digits and Eastern Arabic digits). Output tokens tagged `NUM` with the digit string while the span covers the whole spoken phrase (E09).
7. Tokenize on `\w+` plus punctuation classes; intern tokens to ints with a deterministic dict (insertion order = first seen in the policy lexicon build, then dynamic with a cap; unknown tokens map to id 0).

## PII engine (`redact.py`), detect THEN redact
Detectors operate on the digit-converted normalized text and produce `PIIEvent(type, turn_idx, speaker, orig_span, fingerprint)`:
- CARD: 13-19 digits (allowing spaces, dashes, dots, spoken form) AND Luhn valid. Also detect partial (last-4) as CARD_LAST4 which is allowed.
- CVV/PIN/OTP: 3-6 digit runs within 6 tokens of cue words (cvv, pin, otp, one time password, verification code), in either language (E09, E27).
- AADHAAR-like: 12 digits with Verhoeff valid. PAN: `[a-z]{5}\d{4}[a-z]` after case fold. Phone: 10-digit starting 6-9 (+91 optional). Email. DOB: dd/mm/yyyy variants and spoken dates.
- Obfuscation tolerance: separators (space, dot, dash, underscore, 'dash', 'dot'), digits split over several turns by the same speaker within 3 turns are re-joined (E27).
- `fingerprint = HMAC_SHA256(run_salt, value)[:12]`, salt random per run and never stored with text. Used only to detect agent repeating a customer's value within the call (P11).
Redaction replaces value with `[CARD_1]`-style placeholders in all persisted text. PIIEvents are the ONLY input monitors use for P11/P07-type rules; raw digits never leave this module's in-memory scope. Exceptions raised here must not include the matched text (I-10): catch and re-raise with offsets only.

## Evidence spans
Evidence always stores `(turn_idx, orig_start, orig_end)` plus `redacted_excerpt` computed from the redacted text. Provide `verify_span(record, evidence)` used by I-08: span in range, non-empty, maps to a token in the normalized text, excerpt equals redacted original slice.

## Tests (first)
- Property (hypothesis): for random strings drawn from a nasty alphabet (ZW chars, homoglyphs, full-width, RTL, combining, emoji), every token span lies inside original bounds, is monotone non-decreasing, and `omap` is monotone (I-08).
- Golden: 60+ spoken-number cases incl. Hinglish and "double five triple nine".
- Canary corpus: 200 fake PANs/cards/Aadhaar/OTP strings in obfuscated forms; run full pipeline, then grep every file under `out/` and the log stream for canaries (I-10).
- E08-E10, E12 (negation handled later at monitor level, here just ensure tokens preserved), E27, E29 (1 MB of repeated combining marks finishes < 1 s, linear time).

## Gate
`make test-phase P=2` green; commit `P2: normalizer redactor`.
