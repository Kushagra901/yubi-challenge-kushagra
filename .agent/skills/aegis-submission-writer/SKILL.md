---
name: aegis-submission-writer
description: Phase P9 of AegisTrace. Writes README.md and the SUBMISSION.md technical report in the exact Yubi schema (header block plus 8 sections, hard limit 800 words), pulling numbers only from measured output, and prepares the AI assistance audit log from real incidents. Use when the user asks for the write-up, SUBMISSION.md, README, word count, the AI audit log, or what to put in the submission form.
---

# P9: README and SUBMISSION.md

## Inputs (read, do not guess)
`out/metrics.json`, `docs/bench_run_*.json`, `AI_LOG.md`, `BUILD_STATUS.md`, `git rev-parse HEAD`, `references/spec.md`. Ask the user for: full name, college name, roll number, GitHub repo URL, assigned reviewer handles. Never invent them; leave `[TO FILL]` markers and list them at the end.

## SUBMISSION.md layout (hard limit 800 words, check with `make wordcount`)
Header block exactly: `Submission Header: Problem 4 - AI Voice Agent Safety & Invariant Verification`, Candidate Name, Institution & Roll Identifier, GitHub Repository Link, Target Commit Hash (7 to 40 hex; fill at freeze).
Sections 1..8 with the Yubi titles. Word budgets: S1 60, S2 110, S3 40, S4 150, S5 120, S6 100, S7 90, S8 100 (total about 770).
- S1: two kinds of rules (crisp temporal vs semantic), asymmetric cost, fail-closed.
- S2: UC1 (daily audit) and UC3 (new policy backtest) as numbered user steps; two trade-offs with rationale (offline default judge vs LLM; DFA monitors vs prompts).
- S3: CLI and static report.
- S4: cascade, DFA lowering with per-turn bitmask symbols, Aho-Corasick over token ids, conformal formula k = floor(alpha(n+1)).
- S5: invariants I-01..I-15 in one compact sentence plus the 8 sharpest edge cases and where tested.
- S6: ONE compact table from metrics.json, with environment line and the statement that data is synthetic.
- S7: trade-offs (SQLite vs Postgres, offline judge vs model quality) and 10x bottlenecks (single-writer ledger per partition, SQLite write contention, judge cost, cap-store contention) with remediation (Kafka partitions by call_id, Postgres, Merkle segment roots, judge budget caps, Redis or partitioned cap store).
- S8: tools used (list real ones: Antigravity with the model it used, any others) + ONE real flawed-AI incident from AI_LOG.md with diagnosis and fix. If AI_LOG.md has no real incident, STOP and tell the user; do not fabricate.

## README.md
Top: the single command (`make run`), expected output and runtime. Then architecture flow diagram (ASCII), module map, CLI reference, how to run tests, repo layout, assumptions, reproducibility notes (digest-pinned image, hash-locked requirements, no network).

## Style rules
Plain, concrete, no marketing language, no claims without a number or a test name behind them. Every number matches `out/metrics.json` exactly (copy via script, not by hand). Keep `scripts/wordcount.py` passing.

## Gate
`make wordcount` passes; list of `[TO FILL]` items shown to the user.
