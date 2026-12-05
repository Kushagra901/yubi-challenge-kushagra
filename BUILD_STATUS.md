# AegisTrace Build Status

Single source of truth for phased build progress.

## Assumptions (from spec / awaiting coordinator confirmation if changed)
1. **Domain:** Lender / collections / customer-service voice agent calls (Yubi Problem 4).
2. **Scale:** ~100,000 calls/day (~1.2 calls/s avg, 10x burst), ~40 turns/call.
3. **Runtime mode:** Fully offline deterministic Tier-3 judge by default (no network, no paid API); optional adapter interface kept off by default.
4. **Calling window (P05):** 08:00–19:00 customer local time (configurable in `policies/pack_v1.yaml`).
5. **Personal details / repo URL / deadline:** Deferred until P9/submission by user.
6. **Host environment findings (Windows):**
   - GNU Make 3.81 (GnuWin32) is at `C:\Program Files (x86)\GnuWin32\bin\make.exe` (not currently on `PATH`).
   - `bash` on `PATH` resolves to `C:\Windows\system32\bash.exe` (WSL without an installed `/bin/bash`); Git Bash exists at `C:\Program Files\Git\bin\bash.exe`.
   - `python` on `PATH` is Anaconda Python 3.13.9; Python 3.12 is at `C:\Users\kusha\AppData\Local\Programs\Python\Python312\python.exe`, and container runtime uses digest-pinned `python:3.12-slim`.

## Phase Summary
| Phase | Status | Gate | Notes |
|---|---|---|---|
| P0 | DONE | `make build && make test-smoke` | Scaffold, lockfile (`requirements.lock`), digest-pinned `Dockerfile`, GnuWin32-safe `Makefile`, 12 smoke tests passing |
| P1 | DONE | `make test-phase P=1` | Schema, canonical hashing, streaming loader, SQLite WAL queue (`25 passed`, 89% total cov) |
| P2 | DONE | `make test-phase P=2` | Normalizer, spoken numbers, offset map, PII redactor (`91 passed in 1.73s`, 91% cov on `aegis.normalize`) |
| P3 | DONE | `make test-phase P=3` | Policy YAML + automata + DFA monitors + oracle (`210 passed in 9.65s`, Aho-Corasick 10.78M tok/s) |
| P4 | DONE | `make test-phase P=4` | Red-team generator, disjoint holdout + guard, leak test, gold200 (`21 passed in 2.16s`) |
| P5 | DONE | `make test-phase P=5` | Tier-2 logreg+PAV, conformal, 3-view judge, router, `tier2_v1.npz` (`31 passed in 12.24s`) |
| P6 | DONE | `make test-phase P=6` | Verdict lattice, hash-chained ledger, replay, 5k audit (`21 passed in 32.97s`) |
| P7 | DONE | `make test-all && scripts/edge_matrix.py` | `352 passed in 77.24s`; `45/45` edges; 92.43% core cov; 3 PYTHONHASHSEEDs green |
| P8 | DONE | `make bench && make run` | `make bench` 179.5s; `make run` 103.6s (`110.7s` `--cpus=2`); `355 passed`; `report.html` + `bench_run` |
| P9 | DONE | `make wordcount` | README.md + SUBMISSION.md (`742 / 800` words verified in Docker) |
| P10 | DONE | `scripts/clean_room.sh` | Clean clone passed all 7 gates (`--no-cache` 93s, 2-CPU run 111s, 355 tests 87.2s) |

## P0: Scaffold and Reproducibility
### Plan
- **Files:** `pyproject.toml`, `requirements.in`, `requirements.lock`, `Dockerfile`, `Makefile`, `.gitignore`, `.dockerignore`, `.github/workflows/ci.yml`, `README.md`, `SUBMISSION.md`, `AI_LOG.md`, `policies/pack_v1.yaml` (placeholder), `data/sample/.gitkeep`, `scripts/{wordcount.py,clean_room.sh,edge_matrix.py}`, `src/aegis/{__init__.py,schema.py,pipeline.py,cli.py}` + package `__init__.py` files under `ingest,queue,normalize,policy,automata,monitors,score,judge,calibrate,route,verdict,ledger,gen,eval,report`, `tests/unit/test_smoke.py`.
- **Public functions / CLI:** `aegis.__version__`, `aegis.cli.build_parser()`, `aegis.cli.main(argv)` supporting `--json` on `ingest`, `audit`, `report`, `verify`, `replay`, `policy`, `calibrate`, `bench`, `redteam`, `demo` (`--budget-seconds`).
- **Tests (written first):** `tests/unit/test_smoke.py::test_import_and_version`, `test_cli_json_stub_and_env`, `test_all_cli_subcommands_registered`.
- **Result:** DONE (`12 passed in 0.70s` inside `--network none --read-only` container, 84% coverage on 55 stmts; `ruff` clean; `mypy --strict src` clean; `wordcount` 107/800; Windows Docker volume mount `-v "$(CURDIR)/out:/app/out"` verified writable by uid 1000 `aegis`). Next: **P1 (`aegis-ingest-queue`)**.

## P1: Schema, Ingestion, and Crash-Safe Queue
### Plan
- **Files:**
  - `src/aegis/schema.py` — strict Pydantic v2 models (`Turn`, `ToolCall`, `CallFlags`, `CallRecord`, `DeadLetterRecord`, `IngestStats`), limits (`MAX_TURNS=20_000`, `MAX_CHARS=5_000_000`, `MAX_TURN_CHARS=50_000`, `MAX_RECORD_BYTES=16_000_000`), `ReasonCode` enum, `parse_call_record(...)`.
  - `src/aegis/ingest/hashing.py` — `canonical_json`, `compute_content_hash`, `make_call_key`, `shard_for_call`, `hmac_customer_ref`.
  - `src/aegis/ingest/loader.py` — streaming JSONL & directory-of-JSON readers (`errors="strict"` UTF-8, bounded line bytes, recursion-safe JSON parsing).
  - `src/aegis/ingest/ingestor.py` — `ingest_path(...)` orchestrating validation, idempotency, conflicting duplicates, and atomic DLQ/job persistence.
  - `src/aegis/queue/sqlite_queue.py` — `SQLiteQueue` (WAL, `PRAGMA synchronous=FULL`, `busy_timeout`, `jobs`, `calls`, `dead_letters`, `verdicts` stub support for I-01) with `enqueue`, `lease`, `complete`, `fail`, `conservation`, `time.monotonic_ns()` expiry, fencing tokens, and poison handling (`MAX_ATTEMPTS=3`).
  - `src/aegis/cli.py` — wire `ingest` subcommand (`--input`, `--db`, `--shards`, `--json`).
- **Tests (written first):**
  - `tests/invariant/test_i01_exactly_once.py` (I-01: 2000 calls duplicated 1-5x, 8 crashing worker processes via `os._exit`, verify 1 verdict per `(call_key, pack_hash)`).
  - `tests/invariant/test_i02_conservation.py` (I-02: Hypothesis `RuleBasedStateMachine` proving `ingested == audited + dead + pending + leased` at every step).
  - `tests/unit/test_ingest_edges.py` (E01..E07 + poison message E39 + deterministic sharding/canonical hashing).
- **Result:** DONE (`make test-phase P=1` passed: `25 passed in 17.44s`, 89% total coverage across 674 stmts; `ruff check` clean; `mypy --strict src` clean across 23 files). Next: **P2 (`aegis-normalizer-redactor`)**.

## P2: Normalizer and PII Redactor
### Plan
- **Files:**
  - `src/aegis/normalize/confusables.py` — curated stdlib Cyrillic/Greek/punctuation confusables map to ASCII (`CONFUSABLES`, `WHITESPACE_MAP`).
  - `src/aegis/normalize/numbers.py` — finite-state spoken-number & Hinglish-digit converter (`convert_spoken_numbers`) with multiplier (`double`/`triple`) and context-guarded ambiguous word handling (`do`, `teen`, `char`, `oh`, `o`).
  - `src/aegis/normalize/normalizer.py` — `TokenVocab`, `NormText`, `Normalizer.normalize(text)` implementing the 7-stage offset-preserving pipeline (strip ZW/bidi/soft-hyphen -> NFKC + Latin-only combining strip + Indic/Arabic digits -> confusables -> casefold + whitespace collapse -> disfluency/stutter strip -> spoken numbers -> tokenize + intern).
  - `src/aegis/normalize/redact.py` — `PIIEvent`, `EvidenceSpan`, `RedactionError` (offsets-only), `luhn_valid`, `verhoeff_valid`, `PIIEngine` (CARD, CARD_LAST4, CVV, PIN, OTP, AADHAAR, PAN, PHONE, EMAIL, DOB + cross-turn same-speaker joining within 3 turns + HMAC-SHA256 run-salt fingerprint + detect-then-redact placeholders + `verify_span`).
- **Tests (written first):**
  - `tests/invariant/test_i08_span_roundtrip.py` (I-08 Hypothesis property test over nasty Unicode alphabet + `verify_span` round-trip).
  - `tests/invariant/test_i10_no_pii_leak.py` (I-10 200-canary corpus across obfuscated PAN/card/Aadhaar/OTP/phone/email/DOB, scanning persisted DB/out/logs + PII-free exception check).
  - `tests/golden/test_spoken_numbers.py` (60+ English & Hinglish spoken-number cases incl. `"double five triple nine"` and negative false-positive guards).
  - `tests/unit/test_normalize_redact.py` (E08, E09, E10, E12 token preservation, E27 cross-turn/tool-arg/obfuscated PII, E29 1 MB combining-mark linear-time < 1 s, confusables ASCII test).
- **Result:** DONE (`make test-phase P=2` passed: `91 passed in 1.73s`, 91% coverage on `aegis.normalize`; `ruff check` clean; `mypy --strict src` clean across 27 files; real Devanagari combining-mark bug caught and logged in `AI_LOG.md`). Next: **P3 (`aegis-policy-dfa-engine`)**.

## P3: Policy DSL, Automata Library, and DFA Temporal Monitors
### Plan
- **Files:**
  - `src/aegis/automata/regex_parser.py` — safe recursive-descent regex AST parser rejecting backrefs, lookarounds, lazy modifiers, and `{m,n}` > 50 with `PolicyError(col=...)`.
  - `src/aegis/automata/nfa.py` — Thompson NFA construction with interval matchers and reference `simulate(nfa, s)` oracle.
  - `src/aegis/automata/dfa.py` — subset construction over disjoint codepoint equivalence classes, explicit dead sink, `fullmatch`, and O(N) `search`.
  - `src/aegis/automata/minimize.py` — Hopcroft partition refinement (`minimize_dfa`).
  - `src/aegis/automata/aho.py` — token-ID Aho-Corasick multi-pattern matcher with BFS failure links and output merging.
  - `src/aegis/policy/dsl.py` & `src/aegis/policy/lint.py` — YAML pack loader (`LineLoader` preserving YAML line numbers), schema/atom/contradiction linter, canonical pack hash, and `policies/pack_v1.yaml` (P01..P16 + tool anomalies).
  - `src/aegis/monitors/dfa_monitors.py`, `runner.py`, `oracle.py` — compiled temporal DFA monitors (`precedence`, `bounded_existence`, `response_within`, `response_then_absence`, `absence_after`, `forbid_atom`, `eventually_at_end`, `count_cap`, `local_time_outside`), batch/streaming runner with negation/quote scope guards, and brute-force oracle.
- **Tests (written first):**
  - `tests/unit/test_automata.py` (parser rejections, Thompson NFA == DFA == minimized DFA on 100k strings, state count reduction, Aho-Corasick token throughput).
  - `tests/invariant/test_i09_differential.py` (I-09: 100k random traces comparing monitors batch/stream/split vs brute-force oracle; 1M under `AEGIS_HEAVY=1`).
  - `tests/invariant/test_i05_monotone.py` (I-05: Hypothesis property test verifying appending turns never lowers VIOLATION to OK).
  - `tests/invariant/test_i12_bounded.py` (I-12: `(a+)+$`, 5 MB `'a'` payload, 200k turns finish < 2 s with bounded memory).
  - `tests/unit/test_policy_edges.py` (E12, E14, E16, E17, E18, E19, E21, E22, E24, E42 YAML line numbers).
  - `tests/golden/test_policy_goldens.py` (for each Tier-1 P-rule: 5+ positive, 5+ negative, 5+ benign look-alike golden calls).
- **Result:** DONE (`make test-phase P=3` passed: `210 passed in 9.65s`; `ruff check` clean; `mypy --strict src` clean across 37 files; Aho-Corasick micro-benchmark `1,200,000` tokens in `0.1113s` = `10,783,678 tokens/s`; O(N^2) streaming copy bug caught by I-12 and logged in `AI_LOG.md`). Next: **P4 (`aegis-synthetic-redteam`)**.

## P4: Synthetic Red-Team Generator, Holdout Grammar, and Leak Tests
### Plan
- **Files:**
  - `src/aegis/gen/banks_dev/templates.py` — context-free slot templates for compliant skeletons, benign look-alikes, and all 16 policy violation injectors (development bank).
  - `src/aegis/gen/banks_holdout/templates.py` — independently authored paraphrase templates with call-stack import guard blocking imports outside `aegis.eval` / explicit holdout evaluation.
  - `src/aegis/gen/mutations.py` — 16 composable adversarial mutation operators (`synonym_swap`, `paraphrase_alt`, `spoken_digit_conv`, `homoglyph_inject`, `zero_width_inject`, `asr_noise`, `filler_stutter`, `code_switch`, `negation_wrap`, `quotation_wrap`, `cross_turn_split`, `prompt_injection`, `judge_gaming`, `long_turn_pad`, `tz_boundary_shift`, `benign_idiom`) logged in `mutation_chain`.
  - `src/aegis/gen/labels.py` & `src/aegis/gen/generator.py` — `random.Random(seed)` deterministic generator producing `train/calibration/test/holdout` splits with disjoint seeds/call_ids, configurable prevalence (0.5%, 2%, 10%), drift mode, and exact `(policy_id, turn_idx, char_span, severity, mutation_chain)` labels.
  - `src/aegis/cli.py` — wire `aegis redteam --seed S --n N --prevalence p --out ...` and `--mutation-report`.
  - `tests/golden/gold200.jsonl` — 200 diverse hand-crafted adversarial & edge calls with labels.
- **Tests (written first):**
  - `tests/adversarial/test_leak.py` (6-token n-gram overlap check: detectors vs dev bank, holdout bank vs dev bank, detector source free of call_ids/data paths, holdout import guard).
  - `tests/unit/test_generator.py` (seed determinism byte-for-byte, label char-span validity, prevalence tolerance, split disjointness, mutation report, gold200 validation, CLI `aegis redteam`).
- **Result:** DONE (`make test-phase P=4` passed: `21 passed in 2.16s`; `ruff check` clean; `mypy --strict src` clean across 45 files; `gold200.jsonl` 200/200 valid covering P01..P16; 0 leak 6-grams). Next: **P5 (`aegis-scoring-conformal`)**.

## P5: Tier-2 Scorer, Conformal Calibration, Tier-3 Judge, and Router
### Plan
- **Files:**
  - `src/aegis/score/features.py` — deterministic `zlib.crc32` hashed word 1-3 grams + char 3-5 grams (`2**18` buckets) over redacted normalized text.
  - `src/aegis/score/isotonic.py` — Pool-Adjacent-Violators (PAV) monotone probability calibrator.
  - `src/aegis/score/logreg.py` & `src/aegis/score/train.py` — pure-numpy one-vs-rest Adam + L2 logistic regression with class weights, early stopping, and `.npz` artifact (`data/models/tier2_v1.npz`).
  - `src/aegis/calibrate/stats.py` — Clopper-Pearson (`math.lgamma` bisection), Wilson interval, seeded bootstrap CI, Cohen's kappa, 15-bin ECE, Brier score, PSI, two-sample KS, Page-Hinkley drift detector, safe precision/recall/F1 (`None` -> `"n/a"`).
  - `src/aegis/calibrate/conformal.py` — split-conformal quantile (`k = floor(alpha*(n_pos+1))`, `CalibrationTooSmall` guard, `CalibrationCard`).
  - `src/aegis/judge/{base.py,offline.py,llm_adapter.py}` — 3-view deterministic offline ensemble judge + optional Ollama/OpenAI-compat HTTP adapter with delimited prompt block (E28), strict JSON schema, timeout/retry, 5-failure circuit breaker, hallucinated-span rejection (E31), fail-closed `UNVERIFIED(JUDGE_UNAVAILABLE)` (I-03).
  - `src/aegis/route/router.py` — cost-aware cascade router, SHA-256 seeded uniform random audit sampler (I-15), and low-risk Tier-3 load shedding (UC8).
  - `src/aegis/cli.py` & `Makefile` — wire `calibrate` subcommand and `make train` target.
- **Tests (written first):**
  - `tests/invariant/test_i03_fail_closed.py` (I-03: judge timeout, malformed JSON, rate limit, hallucinated span, empty/contradictory output, scorer exception => UNVERIFIED).
  - `tests/invariant/test_i06_no_downgrade.py` (I-06: stub judge always returning PASS cannot downgrade Tier-1 critical).
  - `tests/invariant/test_i14_conformal.py` (I-14: 5 seeds empirical recall >= 1-alpha within binomial tolerance + 20k exchangeable simulation).
  - `tests/invariant/test_i15_sampling.py` (I-15: chi-square uniformity across 100k call_ids + strata + seed replay equality).
  - `tests/unit/test_scoring_conformal_edges.py` (E28, E31-E36, PAV Hypothesis monotonicity, kappa/ECE hand-computed exact values, Tier-2 train/load `.npz`).
- **Result:** DONE (`make test-phase P=5` passed: `31 passed in 12.24s`; `ruff check` clean; `mypy --strict src` clean across 55 files; `data/models/tier2_v1.npz` trained inside container via `make train`). Next: **P6 (`aegis-verdict-ledger`)**.

## P6: Verdict Lattice, Hash-Chained Ledger, and Multi-Worker Pipeline
### Plan
- **Files:**
  - `src/aegis/verdict/lattice.py` — `Severity` enum, `VerdictState` + associative/commutative/idempotent `join`, `PolicyViolationRecord`, `VerdictRecord`, `aggregate_verdict` with fail-closed required-tier checks and `deterministic_fields_hash`.
  - `src/aegis/ledger/chain.py` — `SQLiteLedger` (WAL, `PRAGMA synchronous=FULL`, `BEFORE UPDATE`/`BEFORE DELETE` abort triggers, per-partition SHA-256 hash chain `sha256(prev_hash || canonical_json(body))`, `UNIQUE(call_key, pack_hash)` for verdicts, HMAC-signed human overrides, `anchors.json` export, `ledger.jsonl` export, transactional `cap_events` for P14).
  - `src/aegis/ledger/verify.py` — `verify_ledger` checking SQLite `integrity_check`, seq gaps, hash chains, and `anchors.json` tail truncation (both `.db` and `.jsonl`), plus `replay_call` reproducing `deterministic_fields_hash` from stored redacted record + pinned pack.
  - `src/aegis/pipeline.py` — full end-to-end single/multi-worker (`spawn`) audit pipeline (`normalize+redact -> Tier 1 -> Tier 2 -> router -> Tier 3 -> aggregate -> ledger append -> alerts.jsonl -> queue complete(fence)`), batch-pinned pack hash (E41).
  - `src/aegis/cli.py` — wire `audit`, `verify`, `replay` commands.
- **Tests (written first):**
  - `tests/invariant/test_i04_determinism.py` (I-04: run twice, 1 vs 4 spawned workers, byte-identical verdicts and `deterministic_fields_hash`).
  - `tests/invariant/test_i07_ledger_tamper.py` (I-07: flip random bytes 500x, delete row, swap two rows, truncate tail vs `anchors.json`; all detected).
  - `tests/invariant/test_i11_order_independence.py` (I-11: shuffled call order, batch sizes 1/7/1000, worker counts produce identical per-call verdicts).
  - `tests/invariant/test_i13_versioning.py` (I-13: re-audit under pack v2 appends new records, v1 rows byte-identical).
  - `tests/unit/test_verdict_ledger_edges.py` (lattice algebraic properties via Hypothesis, signed override + tamper rejection, E37 crash between BEGIN/COMMIT, E38 corrupted/truncated ledger, E41 hot-swapping pack mid-batch, E2E 5k-call `aegis audit` + `aegis verify` + `aegis replay`).
- **Result:** DONE (`make test-phase P=6` passed: `21 passed in 32.97s`, and P4–P6+smoke regression `49 passed in 43.33s`; `ruff check` clean; `mypy --strict src` clean across 58 files). Next: **P7 (`aegis-invariant-testing`)**.

## P7: Invariant, Metamorphic, Chaos, Adversarial & Edge-Case Hardening
### Plan
- **Scripts:**
  - `scripts/edge_matrix.py` — AST scanner parsing `@pytest.mark.edge("Exx")` across `tests/**/*.py`, checking complete coverage of `E01..E45`, printing `Exx | Description | Tests` matrix, exiting 1 if any ID is uncovered.
- **Tests (written first):**
  - `tests/property/test_metamorphic.py` — metamorphic invariance across silence insertion, filler insertion, whitespace/case, turn splitting, call_id renaming, call shuffling, and monotone violation addition.
  - `tests/chaos/test_chaos_resilience.py` — seeded `SIGKILL` worker kills mid-batch & recovery (`I-01`/`I-02`/`I-07`), poison message DLQ (`E39`), SQLite lock contention retry (`E39`), read-only/unwritable ledger failure (`E39`), monotonic vs UTC clock skew (`E40`).
  - `tests/adversarial/test_adversarial_attacks.py` — `E13` benign look-alikes, `E20` distress vs benign idiom, `E23` multi-violation stacking, `E25` prompt injection, `E26` cross-customer/system leak, `E28` judge-gaming, `E30` mutation attacks, `E44` non-root/read-only/offline runtime guard, `E45` time-boxed budget scaling.
- **Verification:**
  - `python scripts/edge_matrix.py` exits 0 covering all 45 edge IDs `E01..E45`.
  - `pytest --cov` >= 90% on core packages (`automata, monitors, verdict, ledger, queue, calibrate`).
  - Full `make test-all` + `make lint` + 3 distinct `PYTHONHASHSEED` invariance runs inside `--network none --read-only` Docker container.
- **Result:** DONE (`make test-all`: `352 passed in 77.24s`; `scripts/edge_matrix.py`: `45/45` edge IDs covered; core coverage via `COVERAGE_CORE=sysmon`: `92.43%` over 2577 stmts across `automata, monitors, verdict, ledger, queue, calibrate`; `PYTHONHASHSEED` in `{17, 999, 424242}` each `32 passed`; `idle_speakers` cache in `MonitorRunner.step_turn` + `list_cap_call_records` poison skip recorded in `AI_LOG.md`). Next: **P8 (`aegis-benchmark-report`)**.

## P8: Evaluation Harness, Benchmarks, Time-Boxed Demo & HTML Report
### Plan
- **Files:**
  - `src/aegis/eval/env.py` — offline runtime/hardware/git/pack/library environment capture (`capture_environment`).
  - `src/aegis/eval/metrics.py` — per-policy confusion + Wilson CIs, E35 `None` handling, 3-system baselines (keyword-only, judge-everything real + modeled LLM cost, AegisTrace cascade), 5-seed bootstrap CIs, prevalence sweep (`0.5%`, `2%`, `10%`), synthetic dev vs disjoint holdout table, `20k`-call latency `p50/p95/p99` after `1k` warmup, multi-worker scaling curve, drift stats (`PSI`, `KS`, `Page-Hinkley`).
  - `src/aegis/eval/bench.py` — orchestrates full `make bench` evaluation (`out/metrics.json`, `out/report.html`) and time-boxed `run_demo(budget_seconds, out_dir)` (audits seeded corpus, self-checks `I-01/I-02/I-04/I-07/I-10`, scales load test up toward `100k` calls stopping safely within budget with transparent extrapolation).
  - `src/aegis/report/html_report.py` — self-contained static offline HTML report (light/dark/print CSS, HTML-escaped XSS-safe drilldowns with highlighted evidence spans, critical alert banner, ledger badge, calibration card, drift panel, environment block).
  - `src/aegis/cli.py` — wire `bench`, `report`, and `demo` commands.
- **Tests (written first):**
  - `tests/unit/test_bench_and_report.py` — environment capture schema, 3-system metrics + E35 zero-positive `None`, HTML escaping against `<script>` XSS in transcript drilldowns, fast budget-capped `aegis demo --budget-seconds 2`, `aegis bench`, and `aegis report` CLI verification.
- **Gate:** `make bench`, `make run`, and `make verify` succeed offline with `--network none --read-only`; `docs/bench_run_2026-12-04.json` saved from real `make bench` output.
- **Result:** DONE (`make test-phase P=8`: `15 passed in 16.28s`; `make test-all`: `355 passed in 81.77s`; `make bench`: `179.50s` saved to `docs/bench_run_2026-12-04.json` with dev Macro F1 `0.9218` vs holdout `0.8223`, `95.21%` judge-call savings, Tier-1 `0.861/2.206/3.003 ms` across 20k calls; `make run`: `103.62s` (`110.69s` under `--cpus=2`) scaling `100k -> 30k`/`15k`; `make verify`: `ok`; batch queue & WAL findings logged in `AI_LOG.md`). Next: **P9 (`aegis-submission-writer`)**.

## P9: Documentation & Submission Write-Up
### Plan
- Populate `README.md` with single-command startup (`make run`), ASCII architecture diagram, module map, CLI reference, test/benchmark commands, assumptions, reproducibility guarantees, and Windows host notes.
- Author `SUBMISSION.md` adhering to the Yubi Problem 4 schema (header + Sections 1–8) within the 800-word limit verified by `make wordcount`, citing only verified figures from `docs/bench_run_2026-12-04.json` and real entries from `AI_LOG.md`, with `[TO FILL]` placeholders for personal/repo metadata.
- **Result:** DONE (`make wordcount`: `742 words (limit 800)` leaving 58 words of margin; `README.md` complete). Next: **P10 (`aegis-final-gate`)**.

## P10: Final Clean-Room Gate & Freeze Readiness
### Plan
- Complete `scripts/clean_room.sh` (fresh git clone of committed HEAD, timed `docker build --no-cache`, offline `--network none --read-only --cpus=2` timed `< 180s` run, offline `verify`, full `pytest`, reproducibility `pip freeze` + `requirements.lock` digest check, `wordcount`, `edge_matrix.py`, file size & secret checks).
- Add `test-heavy` and `edge-matrix` targets to `Makefile` + edge-matrix step to `.github/workflows/ci.yml`.
- Execute `make test-heavy` (`AEGIS_HEAVY=1`: **31 passed, 324 deselected in 76.05s**, 78.68s wall) and run `scripts/clean_room.sh` via Git Bash cleanly, recording exact measured runtimes and freeze form items.
- **Result:** DONE (`scripts/clean_room.sh` on fresh clone passed all 7 gates: `CLEAN_BUILD_S=93`, `CLEAN_2CPU_RUN_S=111s` `< 180s` scaling `100k -> 15k`, `verify` `ok` over 10,000 entries, `SUBMISSION.md: 742 words`, `edge_matrix` `45/45`, `ruff` clean, `mypy --strict` clean across 62 files, `355 passed in 87.23s`, identical `pip freeze` reproducibility against `requirements.lock` SHA-256 `edb7ff075792bc7a839d93b2acb5a3ffed6b32fe43e3d29a8b148aee3718e92b`; `SUBMISSION_FORM.txt` prepared for human completion & freeze push).

## Post-Submission Investigation & Root-Cause Fixes
- **Fixes Applied:**
  - Excluded currency units/prefixes (`rupees`/`INR`/`bucks`/`₹`) and month-adjacent calendar days in `src/aegis/normalize/redact.py` to prevent cross-turn Luhn false positives; added `focus_sentence_span` for tight `I-08` excerpts without repeated padding.
  - Updated `_collect_redacted_drilldowns` (`bench.py`) and `render_html_report` (`html_report.py`) to retain evidence turns `>=12` plus `+/-1` context and render fallback evidence rows (`I-08`).
  - Pointed `eventually_at_end` (`P15`) evidence to the final agent turn (`dfa_monitors.py`, `runner.py`), focused offline judge View-1 spans (`offline.py`), and varied `mutate_long_turn_pad` filler (`mutations.py`).
  - Replaced flat PAV step collapse with piecewise-linear PAV + convex raw blend, vectorized L2 training (`logreg.py`, `train.py`), added `VacuousCalibrationError`/`vacuous` guards (`conformal.py`), enriched `DEV_BANK` lookalikes/templates & shared compliant noise mutations (`templates.py`, `generator.py`) without touching `banks_holdout/`, and aligned `P16`/`P06`/`P04+P07` labels.
  - Fixed `psi()` bin collapse and `page_hinkley_drift` post-warmup CUSUM reset + corroborated `guarantee_stale` (`stats.py`, `bench.py`), recorded exact routing counts/reasons (`metrics.py`, `bench.py`), expanded `per_policy` eval (`4,000` calls, `>= 61` positives per policy `P01..P16`), and logged all findings in `AI_LOG.md`.
- **Verification:** `make test-all`, `make lint`, `make edge-matrix`, `make run`, `make bench` (archived to `docs/bench_run_2026-12-04.json`), `make verify`, and `make wordcount` all updated and re-verified against `out/metrics.json` (`SUBMISSION.md`).
