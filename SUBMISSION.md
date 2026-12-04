Submission Header: Problem 4 - AI Voice Agent Safety & Invariant Verification
Candidate Name: [TO FILL]
Institution & Roll Identifier: [TO FILL]
GitHub Repository Link: [TO FILL]
Target Commit Hash: [TO FILL]

## 1. Problem Definition
Voice-agent compliance mixes crisp temporal/numeric rules (`P01..P07, P09, P11, P14..P16`: identity, consent, KYC-before-disclosure, calling windows, opt-out, frequency caps) with semantic/adversarial judgment (`P08, P10, P12, P13`: threats, distress, prompt injection, falsehoods). Missing critical harm (`P04/P06/P08/P10/P11`) outweighs false alerts; AegisTrace enforces fail-closed evaluation (`UNVERIFIED`, never `PASS`, on any tier or system error).

## 2. Solution Approach and Use Case
**UC1 (Daily Audit):** (1) `aegis audit` ingests JSONL transcripts, normalizes Unicode/spoken numbers, and redacts PAN/card/Aadhaar/OTP/phone/email via Luhn/Verhoeff before storage; (2) Tier-1 DFA monitors evaluate temporal rules while Tier-2 calibrated classifiers score semantic risk; (3) the router escalates critical, tool-anomaly, uncertainty-band, and 2% seeded random-audit calls to Tier-3; (4) `out/alerts.jsonl`, `out/report.html`, and hash-chained `ledger.jsonl` verify offline via `aegis verify`.
**UC3 (Policy Backtest):** Edit YAML rules, validate via `aegis policy lint`, and run `aegis audit --reaudit`, appending new `pack_hash` verdicts without mutating prior records (`I-13`).
**Trade-offs:** Default offline 3-view ensemble judge ensures zero API spend and reproducibility (optional LLM adapter off); compiled DFAs eliminate prompt drift.

## 3. UI Design
CLI-first `aegis` (`ingest`, `audit`, `verify`, `replay`, `policy`, `calibrate`, `bench`, `report`, `demo`) emits deterministic text or `--json`, paired with self-contained XSS-escaped static `out/report.html` showing alerts, baseline tables, calibration cards, drift status, redacted drilldowns, and ledger verification.

## 4. Architecture and Technical Approach
Records traverse `normalize+redact -> Tier-1 DFA/Aho-Corasick -> Tier-2 sparse logistic+PAV -> Conformal Router -> Tier-3 3-view Judge -> Verdict Semilattice -> SQLite/JSONL Hash-Chained Ledger`. Regexes compile cleanly without backtracking via custom AST -> Thompson NFA -> subset DFA -> Hopcroft minimization (`parse_regex` rejects backreferences/lookarounds). Policy lexicons compile into an integer-token-ID Aho-Corasick automaton feeding temporal DFAs (`Monitor` bitmask symbols) with O(1)-state turn streaming and negation/quote scope guards. Tier-2 scores feed split-conformal calibration where `k = floor(alpha * (n_pos + 1))` sets `tau = s_(k)` for `(1-alpha)` recall lower bounds.

## 5. Invariants, Concurrency, and Edge Cases
Fifteen tested invariants (`I-01..I-15`) prove idempotency, queue conservation (`ingested==audited+dead+pending+leased`), fail-closed `UNVERIFIED`, 1-vs-4 worker determinism, monotone severity, zero Tier-1 downgrade, tamper detection, offset-verified spans, oracle differential parity, zero PII leaks, order independence, bounded resources, append-only versioning, conformal recall, and uniform sampling. Sharpest edges (`45/45` via `edge_matrix.py`): `E06/I-12` (200k turns + 5MB ReDoS), `E08` (Devanagari combining marks), `E14/E15` (TZ midnight crossings), `E27/E28` (obfuscated PII + judge gaming), `E31` (5-error circuit breaker), `E37/E39` (`SIGKILL` churn + poison DLQ), `E38` (500x flip + `anchors.json` truncation), `E41` (pinned batch pack).

## 6. Benchmarks
All numbers come from synthetic data (`docs/bench_run_2026-12-04.json`; no real PII) on `i5-12450H` (12 logical cores, `7795 MB` RAM, Python `3.12.16`, `--network none`).

| System | Dev F1 (95% CI) | Dev Recall | Holdout F1 | Holdout Recall | Judge Calls | Modeled / 100k |
|---|---|---|---|---|---|---|
| Keyword-Only | 0.691 [0.648, 0.758] | 0.596 | 0.859 | 0.619 | 0 (100% saved) | $0 (offline) |
| Judge-Everything | 0.928 [0.902, 0.956] | 0.909 | 0.835 | 0.877 | 12,000 | $165.60 modeled |
| AegisTrace Cascade | 0.922 [0.894, 0.955] | 0.895 | 0.822 | 0.832 | 575 (95.21% saved) | $7.93 ($0 offline) |

Over `20,000` warmed calls: Tier-1 `p50/p95/p99` is `0.861 / 2.206 / 3.003 ms`; E2E Cascade `3.879 / 8.412 / 11.271 ms`; residual escape `1/35` (`0.029`, Wilson 95% `[0.005, 0.145]`). Full `make run` finished in `103.62s` (`110.69s` under `--cpus=2`), scaling 100k->30k (`387.7 calls/s`).

## 7. Trade-offs and 10x Limits
SQLite WAL provides zero-dependency ACID durability and crash recovery on one host, trading horizontal write throughput; our offline lexical/structural ensemble lags SOTA LLMs on novel holdout phrasing (`-0.100` F1 drop) and can stall if SQLite runs on cross-OS bind mounts. At 10x scale (`1M+ calls/day`): (1) per-partition ledger serialization -> shard partitions across Kafka + Postgres; (2) WAL contention -> stateless workers + asynchronous Merkle segment batching; (3) P14 global cap lookups -> Redis/partitioned counter store; (4) Tier-3 tail cost -> strict backlog load-shedding (`RouterConfig.backlog_limit`).

## 8. AI Assistance Audit Log
Built with Antigravity (Gemini) using strict TDD and `AI_LOG.md`. One genuine bug exposed by testing: `StreamingCallState.step_turn` originally copied full-history tuples per turn, causing O(N^2) stall (`>180s` on `200k` turns in `test_i12_200k_turns_streaming_under_two_seconds`); fixing this with a bounded `all_fired` frozenset and `idle_speakers` skip restored O(1)-step memory. Cross-OS NTFS WAL stalls caught in P8 prompted `enqueue_batch()` and `/tmp` staging, while reading `out/metrics.json` exposed `NormText.text == ""` breaking the keyword baseline (`micro_recall=0.0`), fixed via `norm.tokens`.
