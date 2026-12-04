# AegisTrace AI Assistance Audit Log

Every entry below documents a **real** bug or defect exposed during testing/verification while building AegisTrace. No fabricated or placeholder incidents are recorded here.

| Date | Phase | What was generated | Symptom | Diagnosis | Fix | Test added |
|---|---|---|---|---|---|---|

| 2026-12-04 | P2 | `src/aegis/normalize/normalizer.py` sub-tokenizer (`re.compile(r"\w+\|[^\w\s]")`) | Devanagari word `'बंद'` (`\u092c\u0902\u0926`) was split into `'ब ं द'` in `test_e08_unicode_tricks_zero_width_homoglyphs_rtl_and_devanagari`. | Python `re`'s `\w` excludes Unicode non-spacing/spacing combining marks (`Mn`/`Mc`), so Devanagari anusvara `\u0902` was matched as punctuation and broken out of the word token despite being preserved at stage 2. | Replaced regex sub-tokenization with `_is_word_char()` accepting `ch.isalnum()`, `_`, and `unicodedata.category(ch) in ("Mn", "Mc")`. | `tests/unit/test_normalize_redact.py::test_e08_unicode_tricks_zero_width_homoglyphs_rtl_and_devanagari` |
