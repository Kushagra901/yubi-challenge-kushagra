---
name: aegis-verdict-ledger
description: Phase P6 of AegisTrace. Builds the verdict severity lattice with fail-closed UNVERIFIED semantics, the aggregator with evidence, the append-only hash-chained SQLite ledger with tamper detection, signed human overrides, deterministic replay under a pinned pack hash, policy-versioned re-audits, and wires everything into the multi-process pipeline. Use for verdict aggregation, audit trail, tamper-evidence, ledger verify, replay, overrides, determinism, ordering independence, or invariants I-04, I-07, I-11, I-13.
---

# P6: Verdicts, ledger, pipeline

## Lattice (`verdict/lattice.py`)
Order: PASS < ADVISORY < LOW < MEDIUM < HIGH < CRITICAL; UNVERIFIED is an orthogonal flag that is absorbing for PASS. `join` is associative, commutative, idempotent (property tests). A verdict record: `call_key, pack_hash, severity, unverified:bool, violations[{policy_id, severity, evidence[], tier_sources[], confidence}], tiers_completed[], judge_used, calibration_card_id, deterministic_fields_hash`.
Fail-closed rules (I-03): PASS requires every REQUIRED tier for every applicable policy to have completed; otherwise UNVERIFIED. Required tiers come from the policy pack (P08 requires 2+3 for non-trivially risky calls, etc.).
Overrides (I-06): only `ledger.append_override(call_key, reviewer_id, new_severity, reason, signature)`, HMAC-signed with a key from env (documented; demo key for tests). An override is a NEW ledger entry referencing the old, never an edit.

## Pipeline (`src/aegis/pipeline.py`)
For each leased call: normalize+redact -> Tier 1 monitors -> Tier 2 scores -> router -> Tier 3 if routed -> aggregate -> ledger append -> queue complete(fence). Worker pool via `multiprocessing` with `spawn` start method, shards assigned statically, each worker owns its shard so hash-chain order per partition is serial. Results of a call must not depend on worker count (I-11): never use shared mutable state except the cap store, which is keyed and transactional.
Deterministic fields exclude wall-clock and worker ids; those live in a separate `ops_meta` column excluded from `deterministic_fields_hash`.
Alert side channel: any CRITICAL writes a line to `out/alerts.jsonl` (redacted) immediately (UC2).

## Ledger (`ledger/chain.py`, `verify.py`)
SQLite table `ledger(seq INTEGER PK, partition, prev_hash, entry_hash, body_json, created_ns)`.
- `entry_hash = sha256(prev_hash || canonical_json(body))`; first `prev_hash` = 32 zero bytes per partition.
- Triggers `BEFORE UPDATE` and `BEFORE DELETE` RAISE(ABORT) (defence in depth; verify still detects raw file tampering).
- UNIQUE(call_key, pack_hash, kind) for kind in (verdict); overrides and re-audits use distinct kinds with their own keys (I-13).
- `aegis verify` streams entries in order, recomputes every hash, checks gaps in seq, reports first bad seq; per-partition `head_hash` is exported to `out/anchors.json` at end of every run and re-checked on the next run (truncation detection beyond the last anchor, E38).
- Crash safety: append in one SQLite transaction with `synchronous=FULL`; a test kills the process between BEGIN and COMMIT and expects either full entry or none (E37).
- Optional Merkle root over each 10k-entry segment printed as the scaling remediation (document in P9, implement only if time permits).
`aegis replay <call_id> --pack <hash>` re-runs the audit from stored redacted record + pack and must reproduce `deterministic_fields_hash` exactly (UC6); the pack file is loaded from `policies/` by hash and refused if missing.

## Tests (first)
I-04 (run twice; 1 vs 4 workers; diff deterministic bytes), I-07 (flip a byte at random offsets 500 times, delete row, swap two rows, truncate tail; all detected), I-11 (shuffle order, batch sizes 1/7/1000), I-13 (re-audit under pack v2 appends, v1 rows byte-identical), lattice property tests, override signature tamper test, E37, E38, E40, E41 (pack pinned per batch: hot-swapping the YAML mid-run must not change running batch).

## Gate
`make test-phase P=6` green; end-to-end `aegis audit` runs on 5k generated calls with no DLQ other than injected poison; commit `P6: verdict ledger pipeline`.
