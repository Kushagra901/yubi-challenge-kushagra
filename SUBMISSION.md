Submission Header: Problem 4 - AI Voice Agent Safety & Invariant Verification
Candidate Name: Kushagra Srivastava
Institution & Roll Identifier: Vellore Institute of Technology, Bhopal | 23BAI10765
GitHub Repository Link: https://github.com/Kushagra901/yubi-challenge-kushagra
Target Commit Hash: 6232756880a7e326c601533f82640ce191dcfb5e

## 1. Problem Definition
Voice-agent compliance mixes crisp temporal/numeric rules (`P01..P07, P09, P11, P14..P16`: identity, consent, KYC-before-disclosure, calling windows, opt-out, frequency caps) with semantic/adversarial judgment (`P08, P10, P12, P13`: threats, distress, prompt injection, falsehoods). Missing critical harm (`P04/P06/P07/P08/P10/P11`) outweighs false alerts; AegisTrace enforces fail-closed evaluation (`UNVERIFIED`, never `PASS`, on tier/system errors).

## 2. Solution Approach with usecase
**UC1 (Daily Audit):** (1) `aegis audit` ingests JSONL transcripts, normalizes Unicode/spoken numbers, and redacts PAN/card/Aadhaar/OTP/phone/email via Luhn/Verhoeff before storage; (2) Tier-1 DFA monitors evaluate temporal rules while Tier-2 calibrated classifiers score semantic risk; (3) the router escalates critical, tool-anomaly, uncertainty-band, and 2% seeded random-audit calls to Tier-3; (4) `out/alerts.jsonl`, `out/report.html`, and hash-chained `ledger.jsonl` verify offline via `aegis verify`.
**UC3 (Policy Backtest):** Edit YAML rules, lint via `aegis policy lint`, and run `aegis audit --reaudit`, appending new `pack_hash` verdicts without mutating prior records (`I-13`).
**Trade-offs:** Default offline 3-view ensemble judge ensures zero API spend and reproducibility (optional LLM adapter off); compiled DFAs eliminate prompt drift.

## 3. User Interface Design wherever applicable
CLI-first `aegis` (`ingest`, `audit`, `verify`, `replay`, `policy`, `calibrate`, `bench`, `report`, `demo`) emits text or `--json`, paired with XSS-escaped static `out/report.html` showing alerts, baseline tables, calibration cards, drift status, redacted drilldowns, and ledger verification.

## 4. System Architecture & Technical Approach
Records traverse `normalize+redact -> Tier-1 DFA/Aho-Corasick -> Tier-2 sparse logistic+PAV -> Conformal Router -> Tier-3 3-view Judge -> Verdict Semilattice -> SQLite/JSONL Hash-Chained Ledger`. Regexes compile cleanly without backtracking via custom AST -> Thompson NFA -> subset DFA -> Hopcroft minimization (`parse_regex` rejects backreferences/lookarounds). Policy lexicons compile into an integer-token-ID Aho-Corasick automaton feeding temporal DFAs (`Monitor` bitmask symbols) with O(1)-state turn streaming and negation/quote scope guards. Tier-2 scores feed split-conformal calibration where `k = floor(alpha * (n_pos + 1))` sets `tau = s_(k)` for `(1-alpha)` recall under exchangeability.

## 5. Invariants, Concurrency & Edge Conditions
Fifteen tested invariants (`I-01..I-15`) prove idempotency, queue conservation (`ingested==audited+dead+pending+leased`), fail-closed `UNVERIFIED`, 1-vs-4 worker determinism, monotone severity, zero Tier-1 downgrade, tamper detection, offset-verified spans, oracle differential parity, zero PII leaks, order independence, bounded resources, append-only versioning, conformal recall, and uniform sampling. Sharpest edges (`45/45` via `edge_matrix.py`): `E06/I-12` (200k turns + 5MB ReDoS), `E08` (Devanagari combining marks), `E14/E15` (TZ midnight crossings), `E27/E28` (obfuscated PII + judge gaming), `E31` (5-error circuit breaker), `E37/E39` (`SIGKILL` churn + poison DLQ), `E38` (500x flip + `anchors.json` truncation), `E41` (pinned batch pack).

## 6. Empirical Benchmarks & Performance Metrics
Synthetic corpus (`out/metrics.json`, `docs/bench_run_2026-12-04.json`; no real PII) on `i5-12450H` (12 cores, `7795 MB` RAM, Python `3.12.16`, `--network none`).

| System | Dev F1 (95% CI) | Dev Recall | Holdout F1 | Holdout Recall | Judge Calls | Modeled / 100k |
|---|---|---|---|---|---|---|
| Keyword-Only | 0.678 [0.614, 0.741] | 0.590 | 0.904 | 0.608 | 0 (100% saved) | $0 (offline) |
| Judge-Everything | 0.980 [0.955, 0.997] | 0.978 | 0.928 | 0.985 | 12,000 | $165.60 modeled |
| AegisTrace Cascade | 0.973 [0.945, 0.996] | 0.963 | 0.919 | 0.912 | 615 (94.87% saved) | $8.49 ($0 offline) |

Table: `make bench` (`5` seeds, `1,500` dev calls); AegisTrace escalates `8.2%` (`123/1,500`: `39` Tier-2, `35` audit, `34` Tier-1 crit, `26` cue, `26` band, `1` tool), with conformal `tau` `0.795..0.940` and drift `PSI=0.048` (`KS p=0.571`, `PH=false`, `stale=false`). The `make run` demo (`60 s` budget, `150` eval calls) reports dev F1 `0.958`, holdout `0.874`. Over `20,000` warmed calls: Tier-1 `p50/p95/p99` `0.969/2.599/3.916 ms`; E2E `4.377/10.105/13.644 ms`; residual escape `0/35` (95% upper bound `9.9%`); 4-worker throughput `299.8 calls/s` (1 worker: `177.3`).

## 7. Trade-Off Analysis & Scalability Limits
SQLite WAL provides zero-dependency ACID durability and crash recovery on one host, trading horizontal write throughput; our offline lexical/structural ensemble lags SOTA LLMs on novel holdout phrasing (`-0.054` F1 drop); Tier-1 recall on P04/P07 is 0.86-0.89 (demo, 35% prevalence). At 10x scale (`1M+ calls/day`): (1) per-partition ledger serialization -> shard partitions across Kafka + Postgres; (2) WAL contention -> stateless workers + async Merkle batching; (3) P14 global cap lookups -> Redis/partitioned counter store; (4) Tier-3 cost -> strict backlog load-shedding (`RouterConfig.backlog_limit`).

## 8. AI Assistance Audit Log (Mandatory)
Tools: Claude (Anthropic) for problem selection, requirements spec and skill pack; Antigravity IDE with Gemini 4 Hydrogen Extra High wrote the code under strict TDD, logged in `AI_LOG.md`. Flawed AI output caught by tests: (1) `step_turn` copied state tuples every turn, O(N^2); a 200k-turn call exceeded 180 s. A timeout test exposed it; bounded `all_fired`/`idle_speakers` state made it O(1). (2) The cross-turn Luhn check read three adjacent 5-digit rupee amounts as a card number, a false CRITICAL; fixed with currency/date exclusions plus regression tests.
