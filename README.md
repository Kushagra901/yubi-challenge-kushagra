# AegisTrace

**Yubi Engineering Campus Challenge | Problem 4: AI Voice Agent Safety & Invariant Verification**

Offline, deterministic, fail-closed safety compliance verification and tamper-evident audit ledger for AI voice agents.

## One-Command Run

```sh
make run
```

Runs `aegis demo --budget-seconds 60` inside a digest-pinned, non-root (`aegis`, UID 1000) Docker container (`--network none --read-only --tmpfs /tmp`), writing audited artifacts to `out/`:
- Measured wall time (`60s` budget): **47.92s** (`Scaled workload from 100,000 to 5,000 calls (5.0% of target; 20.0x reduction) to fit 60s budget`, measured `317.3 calls/s`).
- Outputs in `out/`: `aegis.db`, `ledger.jsonl`, `anchors.json`, `alerts.jsonl`, `metrics.json`, and self-contained `report.html`.
- Verify immediately: `make verify` (`status=ok`, verifying hash chains, canonical formatting, and `anchors.json` tail integrity).

## Architecture Flow

```text
call source -> [Ingest + validate + idempotency] -> SQLite WAL queue (leases, fences, DLQ)
                                                           |
   [Normalizer + PII redactor] -> [Tier 1: Aho-Corasick + DFA monitors] -> [Tier 2: LogReg + PAV]
                                          |                                         |
                                          +---------------> [Conformal Router] <----+
                                                                   |
                                             [Tier 3: 3-view Offline Judge (or gated LLM)]
                                                                   |
        [Fail-Closed Verdict Semilattice] -> [Hash-Chained Ledger (triggers + anchors.json)]
                                                                   |
                                       alerts.jsonl | report.html | metrics.json | replay
```

## Module Map

| Package | Responsibility |
|---|---|
| `src/aegis/schema.py` | Strict Pydantic v2 models (`CallRecord`, `Turn`, `ToolCall`), limits, `ReasonCode` |
| `src/aegis/ingest/` | Canonical JSON, SHA-256 `call_key`, HMAC customer hash, streaming loader, batch ingestor |
| `src/aegis/queue/` | Crash-safe SQLite WAL lease queue, monotonic TTL, fencing tokens, conservation & poison DLQ |
| `src/aegis/normalize/` | Offset-preserving 7-stage Unicode/confusables/spoken-number normalizer & Luhn/Verhoeff PII redactor |
| `src/aegis/automata/` | Safe regex AST, Thompson NFA, subset DFA, Hopcroft minimization, token-ID Aho-Corasick |
| `src/aegis/policy/` | Line-numbered YAML DSL loader, contradiction/regex linter (`policies/pack_v1.yaml`: `P01..P16`) |
| `src/aegis/monitors/` | Compiled temporal DFA monitors (`precedence`, `response_within`, etc.), O(1)-step streaming runner, oracle |
| `src/aegis/score/` & `calibrate/` | `zlib.crc32` hashed n-gram logistic regression + PAV, Clopper-Pearson/Wilson/bootstrap/PSI/KS/conformal |
| `src/aegis/judge/` & `route/` | Offline 3-view ensemble judge, circuit-breaker LLM adapter, cost-aware conformal router |
| `src/aegis/verdict/` & `ledger/` | Fail-closed semilattice aggregation, append-only triggers, HMAC overrides, `.db`/`.jsonl` verify, deterministic `replay` |
| `src/aegis/eval/` & `report/` | Synthetic dev + disjoint holdout evaluator, environment snapshot, XSS-safe static `report.html`, time-boxed `demo` |
| `src/aegis/gen/` | 16-mutation red-team generator (`banks_dev` + `banks_holdout` import-guarded split) |

## CLI Reference

- `aegis ingest --input <path> --db out/aegis.db [--shards 4] [--json]`
- `aegis audit --input <path> --out out [--workers 4] [--batch-size 100] [--seed 42] [--json]`
- `aegis audit --reaudit --db out/aegis.db --pack policies/pack_v2.yaml --out out`
- `aegis verify --ledger out/ledger.jsonl [--anchors out/anchors.json] [--json]`
- `aegis replay <call_id> --db out/aegis.db --pack <pack_hash> [--json]`
- `aegis policy lint --pack policies/pack_v1.yaml [--json]`
- `aegis redteam --seed 42 --n 1000 --prevalence 0.10 --out data/generated`
- `aegis calibrate --run --alpha 0.05 [--seed 2026]`
- `aegis bench --out out [--budget-seconds 150] [--json]`
- `aegis report --metrics out/metrics.json --out out/report.html [--json]`
- `aegis demo --budget-seconds 60 [--out out] [--json]`

## Tests, Linting & Reproducibility

```sh
make build-dev     # Build dev Docker stage (ruff, mypy, types-PyYAML, pip-tools -> aegis:dev)
make lint          # ruff check + mypy --strict in dev stage (62 source files)
make test-smoke    # P0 container & CLI smoke tests (--network none --read-only)
make test-all      # Full 359-test suite: invariants I-01..I-15, chaos SIGKILL, adversarial, goldens
make bench         # Full 5-seed dev vs holdout benchmark -> out/metrics.json & out/report.html
make wordcount     # Check SUBMISSION.md <= 800 words
make clean-room    # (via scripts/clean_room.sh) Fresh git clone reproducible build & verification
```

Core packages maintain >90% line coverage (`92.43%` measured over 2,577 statements), and all `E01..E45` edge cases pass AST verification via `python scripts/edge_matrix.py` (`45/45`). Runtime and test dependencies (`numpy`, `pydantic`, `pyyaml`, `pytest`, `pytest-cov`, `hypothesis`) are hash-locked in `requirements.lock` for the default `runtime` image (`aegis:latest`), while lint, type-check, and lockfile tools (`ruff`, `mypy`, `types-PyYAML`, `pip-tools`) live in `requirements-dev.lock` and the `dev` Docker stage (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`, `PYTHONHASHSEED=0`, `TZ=UTC`).

## Assumptions & Environment Notes

- **Domain & Defaults:** Lender/collections voice-agent domain; `P05` calling window defaults to `08:00–19:00` customer local time; offline 3-view judge runs by default with zero external network required (`--network none`). All reported benchmark figures evaluate a synthetic corpus (`docs/bench_run_2026-12-04.json`).
- **Windows Host Notes:** Tested on Windows with Docker 29.1.3 and GnuWin32 GNU Make 3.81 (`C:\Program Files (x86)\GnuWin32\bin\make.exe` — invoke from PowerShell/CMD rather than Git Bash so MSYS does not rewrite Docker `-v` volume paths; stock Windows `bash.exe` resolves to WSL without an installed distro, whereas Git Bash is at `C:\Program Files\Git\bin\bash.exe`).
