---
name: aegis-ingest-queue
description: Phase P1 of AegisTrace. Builds the strict call-record schema, idempotent ingestion, content hashing, and the crash-safe SQLite job queue with leases, fencing tokens, retries, dead-letter queue and conservation accounting. Use this skill whenever work involves ingestion, exactly-once processing, idempotency keys, duplicate calls, worker crashes, leases, dead-letter queues, sharding, or the invariants I-01 and I-02.
---

# P1: Schema, ingestion, queue

## Schema (`src/aegis/schema.py`, pydantic v2, `extra="allow"` captured into `unknown_fields`, strict types)
- `Turn`: idx:int, speaker: Literal["agent","customer","system"], text:str, start_ms:int, end_ms:int, asr_conf: float|None.
- `ToolCall`: name, args_hash, status: Literal["ok","error","rejected","timeout"], turn_idx, ts_ms.
- `CallRecord`: call_id, agent_version, start_utc (aware datetime), customer_tz (IANA, validated with `zoneinfo`), language, turns[], tool_calls[], flags (consent_captured, opt_out_registered, transferred_to_human), customer_ref_hash (HMAC of customer id, never raw).
- Limits as constants: MAX_TURNS=20000, MAX_CHARS=5_000_000, MAX_TURN_CHARS=50_000. Violations of limits => REJECTED with reason code, never a crash (E06, I-12).
- Reason codes enum: SCHEMA_INVALID, TZ_INVALID, TOO_LARGE, ENCODING_INVALID, CONFLICTING_DUPLICATE, POISON, JUDGE_UNAVAILABLE.

## Canonical content hash
`content_hash = sha256(canonical_json(record_without_unknown_fields_and_ingest_metadata))`. Canonical JSON = sorted keys, no whitespace, NFC strings, ints not floats. Idempotency key = `(call_id, content_hash)`.
- Same call_id + same hash => dedupe (no-op, counted as `duplicates`).
- Same call_id + different hash => store BOTH as separate keys, raise `CONFLICTING_DUPLICATE` flag on the call_id, route to review (E03). Never overwrite.

## Loader
- JSONL and directory-of-JSON readers; invalid UTF-8 decoded with `errors="strict"` first, on failure DLQ ENCODING_INVALID (E06). Streaming reader, bounded memory.
- Missing required fields => DLQ with the field list (E05). Unknown fields kept in `unknown_fields` and counted.
- Timestamps: reject negative durations; out-of-order turns are sorted stably by (start_ms, idx) and flagged `reordered` (E04).

## Queue (`src/aegis/queue/sqlite_queue.py`)
Table `jobs(call_key PK, call_id, shard, status, attempts, lease_owner, lease_expiry_ns, fence, reason, created_seq)`; status in {PENDING, LEASED, DONE, DEAD}. SQLite in WAL mode, `PRAGMA synchronous=FULL`, `busy_timeout`.
- `enqueue(call)` is `INSERT ... ON CONFLICT DO NOTHING`.
- `lease(worker, shard, n, ttl)`: single `UPDATE ... WHERE status IN (PENDING) OR (LEASED AND lease_expiry_ns < now) RETURNING`; increments `fence` each lease. Use `time.monotonic_ns()` for expiry (E40).
- `complete(call_key, fence, verdict_id)`: `UPDATE ... WHERE call_key=? AND fence=?`; a stale worker with an old fence gets 0 rows and must discard its work (fencing token => I-01 under crash/double-delivery).
- `fail(call_key, fence, reason)`: attempts+1; if attempts >= MAX_ATTEMPTS (3) => DEAD with reason POISON (E39).
- Shard by `int(sha256(call_id)[:8],16) % N` (NEVER Python `hash()`, E43). One shard is leased by one worker at a time so one call is never processed by two workers (E07).
- `conservation()` returns `{ingested, audited, dead, pending, leased}` computed in ONE transaction; invariant `ingested == audited + dead + pending + leased` (I-02).

## Tests (write first)
- I-01: ingest 2000 calls each duplicated 1-5x, run 8 processes that randomly `os._exit()` after lease, after compute, after write; restart until drained; assert exactly one verdict row per key (use a stub verdict writer with UNIQUE(call_key, pack_hash)).
- I-02: hypothesis stateful test (RuleBasedStateMachine) over enqueue, lease, complete, fail, expire; check conservation after every step.
- E01-E07 each get a test tagged `@pytest.mark.edge("E0x")`.
- Poison message always crashing ends in DEAD after 3 attempts and does not block the shard.

## Gate
`make test-phase P=1` green; commit `P1: schema ingest queue`.
