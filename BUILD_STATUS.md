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
| P2 | PENDING | `make test-phase P=2` | Normalizer + offset map + redactor |
| P3 | PENDING | `make test-phase P=3` | Policy YAML + DFA compiler + oracle |
| P4 | PENDING | `make test-phase P=4` | Red-team generator + holdout + leak test |
| P5 | PENDING | `make test-phase P=5` | Tier-2 scorer + conformal + judge + router |
| P6 | PENDING | `make test-phase P=6` | Verdict lattice + hash-chained ledger + replay |
| P7 | PENDING | `make test-phase P=7` | I-01..I-15 + E01..E45 + chaos |
| P8 | PENDING | `make bench` | Benchmark + HTML report + drift |
| P9 | PENDING | `make wordcount` | SUBMISSION.md <= 800 words |
| P10 | PENDING | `clean_room.sh` | Fresh clone + clean-room run |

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
