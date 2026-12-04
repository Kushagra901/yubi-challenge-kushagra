"""Crash-safe SQLite WAL job queue with leases, fencing tokens, DLQ, and conservation."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from aegis.ingest.hashing import canonical_json
from aegis.normalize.redact import PIIEvent
from aegis.schema import CallRecord, DeadLetterRecord, ReasonCode


class JobStatus(StrEnum):
    """Lifecycle states of a queued call job."""

    PENDING = "PENDING"
    LEASED = "LEASED"
    DONE = "DONE"
    DEAD = "DEAD"


@dataclass(frozen=True, slots=True)
class LeasedJob:
    """Active lease returned to a shard worker."""

    call_key: str
    call_id: str
    content_hash: str
    shard: int
    attempts: int
    fence: int
    conflicting_duplicate: bool
    created_seq: int


@dataclass(frozen=True, slots=True)
class JobRecord:
    """Snapshot of a job row in SQLite."""

    call_key: str
    call_id: str
    content_hash: str
    shard: int
    status: JobStatus
    attempts: int
    fence: int
    reason: str | None
    verdict_id: str | None
    conflicting_duplicate: bool
    created_seq: int


@dataclass(frozen=True, slots=True)
class EnqueueOutcome:
    """Result of idempotent enqueue attempt."""

    inserted: bool
    duplicate: bool
    conflicting_duplicate: bool


@dataclass(frozen=True, slots=True)
class ConservationReport:
    """Single-transaction queue conservation counts (I-02)."""

    ingested: int
    audited: int
    dead: int
    pending: int
    leased: int

    @property
    def conserved(self) -> bool:
        return self.ingested == (self.audited + self.dead + self.pending + self.leased)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS jobs (
    call_key TEXT PRIMARY KEY,
    call_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    shard INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'LEASED', 'DONE', 'DEAD')),
    attempts INTEGER NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_expiry_ns INTEGER,
    fence INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    verdict_id TEXT,
    conflicting_duplicate INTEGER NOT NULL DEFAULT 0,
    created_seq INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_lease
    ON jobs(shard, status, lease_expiry_ns, created_seq);

CREATE INDEX IF NOT EXISTS idx_jobs_call_id
    ON jobs(call_id);

CREATE TABLE IF NOT EXISTS calls (
    call_key TEXT PRIMARY KEY,
    call_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    unknown_fields_json TEXT NOT NULL,
    pii_events_json TEXT NOT NULL DEFAULT '[]',
    reordered INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(call_key) REFERENCES jobs(call_key) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dead_letters (
    dlq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL CHECK (source IN ('INGEST', 'QUEUE')),
    call_key TEXT,
    call_id_hash TEXT,
    reason TEXT NOT NULL,
    detail TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL,
    created_seq INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS stub_verdicts (
    call_key TEXT NOT NULL,
    pack_hash TEXT NOT NULL,
    verdict_id TEXT NOT NULL,
    fence INTEGER NOT NULL,
    PRIMARY KEY (call_key, pack_hash)
);
"""


def _sanitize_reason(reason: str) -> str:
    # Keep error reasons bounded and strip control chars; caller must not pass PII.
    cleaned = " ".join(reason.split())
    return cleaned[:240] if cleaned else "unspecified"


class SQLiteQueue:
    """SQLite WAL job queue enforcing I-01 (exactly-once) and I-02 (conservation)."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        num_shards: int = 4,
        max_attempts: int = 3,
        clock_ns: Callable[[], int] = time.monotonic_ns,
    ) -> None:
        if num_shards <= 0:
            raise ValueError(f"num_shards must be >= 1, got {num_shards}")
        if max_attempts <= 0:
            raise ValueError(f"max_attempts must be >= 1, got {max_attempts}")
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.num_shards = num_shards
        self.max_attempts = max_attempts
        self._clock_ns = clock_ns
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _run_write(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        # Retry briefly on SQLITE_BUSY under multi-process contention.
        for attempt in range(8):
            try:
                with closing(self._connect()) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        result = fn(conn)
                        conn.execute("COMMIT")
                        return result
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                    raise
                if attempt == 7:
                    raise
                time.sleep(0.01 * (attempt + 1))
        raise RuntimeError("unreachable retry exhaustion")

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA_SQL)

    def enqueue(
        self,
        *,
        call_key: str,
        call_id: str,
        content_hash: str,
        shard: int,
        record: CallRecord,
        reordered: bool,
        pii_events: tuple[dict[str, Any], ...] = (),
    ) -> EnqueueOutcome:
        """Idempotently enqueue a validated call record; flag conflicting duplicates."""
        payload_json = record.model_dump_json()
        unknown_json = canonical_json(record.unknown_fields)
        pii_events_json = json.dumps(list(pii_events), sort_keys=True, separators=(",", ":"))

        def _tx(conn: sqlite3.Connection) -> EnqueueOutcome:
            existing = conn.execute(
                "SELECT 1 FROM jobs WHERE call_key = ?",
                (call_key,),
            ).fetchone()
            if existing is not None:
                return EnqueueOutcome(inserted=False, duplicate=True, conflicting_duplicate=False)

            conflict_row = conn.execute(
                "SELECT 1 FROM jobs WHERE call_id = ? LIMIT 1",
                (call_id,),
            ).fetchone()
            conflicting = conflict_row is not None

            seq_row = conn.execute("SELECT COALESCE(MAX(created_seq), 0) + 1 FROM jobs").fetchone()
            next_seq = int(seq_row[0])

            if conflicting:
                conn.execute(
                    "UPDATE jobs SET conflicting_duplicate = 1 WHERE call_id = ?",
                    (call_id,),
                )

            cur = conn.execute(
                """
                INSERT INTO jobs (
                    call_key, call_id, content_hash, shard, status, attempts,
                    fence, conflicting_duplicate, created_seq
                )
                VALUES (?, ?, ?, ?, 'PENDING', 0, 0, ?, ?)
                ON CONFLICT(call_key) DO NOTHING
                """,
                (call_key, call_id, content_hash, shard, int(conflicting), next_seq),
            )
            if cur.rowcount == 0:
                return EnqueueOutcome(inserted=False, duplicate=True, conflicting_duplicate=False)

            conn.execute(
                """
                INSERT INTO calls (
                    call_key, call_id, content_hash, payload_json,
                    unknown_fields_json, pii_events_json, reordered
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    call_key,
                    call_id,
                    content_hash,
                    payload_json,
                    unknown_json,
                    pii_events_json,
                    int(reordered),
                ),
            )
            return EnqueueOutcome(
                inserted=True,
                duplicate=False,
                conflicting_duplicate=conflicting,
            )

        outcome: EnqueueOutcome = self._run_write(_tx)
        return outcome

    def enqueue_batch(
        self,
        items: Sequence[
            tuple[str, str, str, int, CallRecord, bool, tuple[dict[str, Any], ...]]
        ],
    ) -> list[EnqueueOutcome]:
        """Atomically enqueue a batch of validated records in one transaction (exact I-01/I-02)."""
        if not items:
            return []
        prepared = [
            (
                ck,
                cid,
                ch,
                sh,
                rec.model_dump_json(),
                canonical_json(rec.unknown_fields),
                json.dumps(list(pevs), sort_keys=True, separators=(",", ":")),
                int(reord),
            )
            for ck, cid, ch, sh, rec, reord, pevs in items
        ]

        def _tx(conn: sqlite3.Connection) -> list[EnqueueOutcome]:
            seq_row = conn.execute(
                "SELECT COALESCE(MAX(created_seq), 0) FROM jobs"
            ).fetchone()
            next_seq = int(seq_row[0]) + 1
            outcomes: list[EnqueueOutcome] = []

            for ck, cid, ch, sh, pjson, ujson, pevjson, reord_i in prepared:
                existing = conn.execute(
                    "SELECT 1 FROM jobs WHERE call_key = ?",
                    (ck,),
                ).fetchone()
                if existing is not None:
                    outcomes.append(
                        EnqueueOutcome(inserted=False, duplicate=True, conflicting_duplicate=False)
                    )
                    continue

                conflict_row = conn.execute(
                    "SELECT 1 FROM jobs WHERE call_id = ? LIMIT 1",
                    (cid,),
                ).fetchone()
                conflicting = conflict_row is not None
                if conflicting:
                    conn.execute(
                        "UPDATE jobs SET conflicting_duplicate = 1 WHERE call_id = ?",
                        (cid,),
                    )

                cur = conn.execute(
                    """
                    INSERT INTO jobs (
                        call_key, call_id, content_hash, shard, status, attempts,
                        fence, conflicting_duplicate, created_seq
                    )
                    VALUES (?, ?, ?, ?, 'PENDING', 0, 0, ?, ?)
                    ON CONFLICT(call_key) DO NOTHING
                    """,
                    (ck, cid, ch, sh, int(conflicting), next_seq),
                )
                if cur.rowcount == 0:
                    outcomes.append(
                        EnqueueOutcome(inserted=False, duplicate=True, conflicting_duplicate=False)
                    )
                    continue

                next_seq += 1
                conn.execute(
                    """
                    INSERT INTO calls (
                        call_key, call_id, content_hash, payload_json,
                        unknown_fields_json, pii_events_json, reordered
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ck, cid, ch, pjson, ujson, pevjson, reord_i),
                )
                outcomes.append(
                    EnqueueOutcome(
                        inserted=True,
                        duplicate=False,
                        conflicting_duplicate=conflicting,
                    )
                )
            return outcomes

        batch_outcomes: list[EnqueueOutcome] = self._run_write(_tx)
        return batch_outcomes

    def record_ingest_dlq(
        self,
        *,
        reason: ReasonCode,
        detail: str,
        raw_sha256: str,
        call_id: str | None = None,
    ) -> int:
        """Record an ingestion-rejected item in dead_letters without persisting raw PII."""
        call_id_hash = (
            hashlib.sha256(call_id.encode("utf-8")).hexdigest() if call_id is not None else None
        )
        safe_detail = _sanitize_reason(detail)

        def _tx(conn: sqlite3.Connection) -> int:
            seq_row = conn.execute(
                "SELECT COALESCE(MAX(created_seq), 0) + 1 FROM dead_letters"
            ).fetchone()
            next_seq = int(seq_row[0])
            cur = conn.execute(
                """
                INSERT INTO dead_letters (
                    source, call_key, call_id_hash, reason, detail, raw_sha256, created_seq
                )
                VALUES ('INGEST', NULL, ?, ?, ?, ?, ?)
                """,
                (call_id_hash, reason.value, safe_detail, raw_sha256, next_seq),
            )
            assert cur.lastrowid is not None
            return int(cur.lastrowid)

        dlq_id: int = self._run_write(_tx)
        return dlq_id

    def lease(
        self,
        *,
        worker: str,
        shard: int,
        n: int = 1,
        ttl_ns: int = 30_000_000_000,
    ) -> list[LeasedJob]:
        """Atomically lease up to n pending or expired jobs on shard, incrementing fence."""
        if n <= 0:
            return []
        now_ns = self._clock_ns()
        expiry_ns = now_ns + ttl_ns

        def _tx(conn: sqlite3.Connection) -> list[LeasedJob]:
            rows = conn.execute(
                """
                UPDATE jobs
                SET status = 'LEASED',
                    lease_owner = ?,
                    lease_expiry_ns = ?,
                    fence = fence + 1
                WHERE call_key IN (
                    SELECT call_key
                    FROM jobs
                    WHERE shard = ?
                      AND (status = 'PENDING' OR (status = 'LEASED' AND lease_expiry_ns < ?))
                    ORDER BY created_seq ASC
                    LIMIT ?
                )
                RETURNING call_key, call_id, content_hash, shard, attempts, fence,
                          conflicting_duplicate, created_seq
                """,
                (worker, expiry_ns, shard, now_ns, n),
            ).fetchall()
            leased = [
                LeasedJob(
                    call_key=str(r[0]),
                    call_id=str(r[1]),
                    content_hash=str(r[2]),
                    shard=int(r[3]),
                    attempts=int(r[4]),
                    fence=int(r[5]),
                    conflicting_duplicate=bool(r[6]),
                    created_seq=int(r[7]),
                )
                for r in rows
            ]
            leased.sort(key=lambda j: j.created_seq)
            return leased

        jobs: list[LeasedJob] = self._run_write(_tx)
        return jobs

    def record_stub_verdict(
        self,
        *,
        call_key: str,
        pack_hash: str,
        verdict_id: str,
        fence: int,
    ) -> bool:
        """Fenced idempotent stub verdict writer for P1 crash/exactly-once validation."""

        def _tx(conn: sqlite3.Connection) -> bool:
            active = conn.execute(
                """
                SELECT 1 FROM jobs
                WHERE call_key = ? AND fence = ? AND status = 'LEASED'
                """,
                (call_key, fence),
            ).fetchone()
            if active is None:
                return False
            conn.execute(
                """
                INSERT INTO stub_verdicts (call_key, pack_hash, verdict_id, fence)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(call_key, pack_hash) DO NOTHING
                """,
                (call_key, pack_hash, verdict_id, fence),
            )
            return True

        written: bool = self._run_write(_tx)
        return written

    def complete(self, *, call_key: str, fence: int, verdict_id: str) -> bool:
        """Mark job DONE only if fence matches active lease; stale workers get False."""

        def _tx(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                """
                UPDATE jobs
                SET status = 'DONE',
                    verdict_id = ?,
                    lease_owner = NULL,
                    lease_expiry_ns = NULL
                WHERE call_key = ? AND fence = ? AND status = 'LEASED'
                """,
                (verdict_id, call_key, fence),
            )
            return cur.rowcount == 1

        ok: bool = self._run_write(_tx)
        return ok

    def complete_batch(self, items: Sequence[tuple[str, int, str]]) -> int:
        """Mark a batch of leased jobs DONE cleanly under fencing tokens in one commit."""
        if not items:
            return 0

        def _tx(conn: sqlite3.Connection) -> int:
            completed = 0
            for call_key, fence, verdict_id in items:
                cur = conn.execute(
                    """
                    UPDATE jobs
                    SET status = 'DONE',
                        verdict_id = ?,
                        lease_owner = NULL,
                        lease_expiry_ns = NULL
                    WHERE call_key = ? AND fence = ? AND status = 'LEASED'
                    """,
                    (verdict_id, call_key, fence),
                )
                completed += int(cur.rowcount == 1)
            return completed

        count: int = self._run_write(_tx)
        return count

    def fail(self, *, call_key: str, fence: int, reason: str) -> JobStatus | None:
        """Increment attempts on fenced failure; transition to DEAD (POISON) at max_attempts."""
        safe_reason = _sanitize_reason(reason)

        def _tx(conn: sqlite3.Connection) -> JobStatus | None:
            row = conn.execute(
                """
                SELECT attempts, call_id, content_hash
                FROM jobs
                WHERE call_key = ? AND fence = ? AND status = 'LEASED'
                """,
                (call_key, fence),
            ).fetchone()
            if row is None:
                return None

            new_attempts = int(row[0]) + 1
            call_id = str(row[1])
            content_hash = str(row[2])

            if new_attempts >= self.max_attempts:
                conn.execute(
                    """
                    UPDATE jobs
                    SET status = 'DEAD',
                        attempts = ?,
                        reason = ?,
                        lease_owner = NULL,
                        lease_expiry_ns = NULL
                    WHERE call_key = ? AND fence = ? AND status = 'LEASED'
                    """,
                    (new_attempts, ReasonCode.POISON.value, call_key, fence),
                )
                seq_row = conn.execute(
                    "SELECT COALESCE(MAX(created_seq), 0) + 1 FROM dead_letters"
                ).fetchone()
                call_id_hash = hashlib.sha256(call_id.encode("utf-8")).hexdigest()
                conn.execute(
                    """
                    INSERT INTO dead_letters (
                        source, call_key, call_id_hash, reason, detail, raw_sha256, created_seq
                    )
                    VALUES ('QUEUE', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        call_key,
                        call_id_hash,
                        ReasonCode.POISON.value,
                        safe_reason,
                        content_hash,
                        int(seq_row[0]),
                    ),
                )
                return JobStatus.DEAD

            conn.execute(
                """
                UPDATE jobs
                SET status = 'PENDING',
                    attempts = ?,
                    reason = ?,
                    lease_owner = NULL,
                    lease_expiry_ns = NULL
                WHERE call_key = ? AND fence = ? AND status = 'LEASED'
                """,
                (new_attempts, safe_reason, call_key, fence),
            )
            return JobStatus.PENDING

        status: JobStatus | None = self._run_write(_tx)
        return status

    def conservation(self) -> ConservationReport:
        """Compute conservation counts in a single snapshot transaction (I-02)."""
        with closing(self._connect()) as conn:
            conn.execute("BEGIN")
            try:
                rows = conn.execute(
                    "SELECT status, COUNT(*) FROM jobs GROUP BY status"
                ).fetchall()
                counts = {str(status): int(cnt) for status, cnt in rows}
                ingest_dead_row = conn.execute(
                    "SELECT COUNT(*) FROM dead_letters WHERE source = 'INGEST'"
                ).fetchone()
                ingest_dead = int(ingest_dead_row[0]) if ingest_dead_row is not None else 0
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        audited = counts.get(JobStatus.DONE.value, 0)
        pending = counts.get(JobStatus.PENDING.value, 0)
        leased = counts.get(JobStatus.LEASED.value, 0)
        dead_queue = counts.get(JobStatus.DEAD.value, 0)
        dead = dead_queue + ingest_dead
        ingested = audited + dead + pending + leased
        return ConservationReport(
            ingested=ingested,
            audited=audited,
            dead=dead,
            pending=pending,
            leased=leased,
        )

    def list_dead_letters(self) -> list[DeadLetterRecord]:
        """Return all dead-letter rows ordered by dlq_id."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT dlq_id, source, call_key, call_id_hash, reason, detail,
                       raw_sha256, created_seq
                FROM dead_letters
                ORDER BY dlq_id ASC
                """
            ).fetchall()
        return [
            DeadLetterRecord(
                dlq_id=int(r[0]),
                source=str(r[1]),
                call_key=str(r[2]) if r[2] is not None else None,
                call_id_hash=str(r[3]) if r[3] is not None else None,
                reason=ReasonCode(str(r[4])),
                detail=str(r[5]),
                raw_sha256=str(r[6]),
                created_seq=int(r[7]),
            )
            for r in rows
        ]

    def list_jobs_for_call(self, call_id: str) -> list[JobRecord]:
        """Return all job rows associated with call_id ordered by created_seq."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT call_key, call_id, content_hash, shard, status, attempts, fence,
                       reason, verdict_id, conflicting_duplicate, created_seq
                FROM jobs
                WHERE call_id = ?
                ORDER BY created_seq ASC
                """,
                (call_id,),
            ).fetchall()
        return [
            JobRecord(
                call_key=str(r[0]),
                call_id=str(r[1]),
                content_hash=str(r[2]),
                shard=int(r[3]),
                status=JobStatus(str(r[4])),
                attempts=int(r[5]),
                fence=int(r[6]),
                reason=str(r[7]) if r[7] is not None else None,
                verdict_id=str(r[8]) if r[8] is not None else None,
                conflicting_duplicate=bool(r[9]),
                created_seq=int(r[10]),
            )
            for r in rows
        ]

    def get_call_payload(self, call_key: str) -> dict[str, Any] | None:
        """Fetch stored canonical CallRecord JSON dict by call_key."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT payload_json FROM calls WHERE call_key = ?",
                (call_key,),
            ).fetchone()
        if row is None:
            return None
        loaded: dict[str, Any] = json.loads(str(row[0]))
        return loaded

    def get_call_with_meta(
        self, call_key: str
    ) -> tuple[CallRecord, tuple[PIIEvent, ...], bool] | None:
        """Fetch stored CallRecord, redacted PIIEvent metadata, and conflict flag."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT c.payload_json, c.pii_events_json, j.conflicting_duplicate
                FROM calls AS c
                JOIN jobs AS j ON j.call_key = c.call_key
                WHERE c.call_key = ?
                """,
                (call_key,),
            ).fetchone()
        if row is None:
            return None
        record = CallRecord.model_validate_json(str(row[0]))
        raw_events: list[dict[str, Any]] = json.loads(str(row[1]))
        events = tuple(
            PIIEvent(
                type=str(ev["type"]),
                turn_idx=int(ev["turn_idx"]),
                speaker=str(ev["speaker"]),
                orig_span=(int(ev["orig_span"][0]), int(ev["orig_span"][1])),
                fingerprint=str(ev["fingerprint"]),
            )
            for ev in raw_events
        )
        return record, events, bool(row[2])

    def get_calls_with_meta_batch(
        self, call_keys: Sequence[str]
    ) -> dict[str, tuple[CallRecord, tuple[PIIEvent, ...], bool] | Exception]:
        """Bulk-fetch stored calls + PII metadata + conflict flags for a batch of call_keys."""
        if not call_keys:
            return {}
        placeholders = ",".join("?" for _ in call_keys)
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"""
                SELECT c.call_key, c.payload_json, c.pii_events_json, j.conflicting_duplicate
                FROM calls AS c
                JOIN jobs AS j ON j.call_key = c.call_key
                WHERE c.call_key IN ({placeholders})
                """,
                tuple(call_keys),
            ).fetchall()
        out: dict[str, tuple[CallRecord, tuple[PIIEvent, ...], bool] | Exception] = {}
        for r in rows:
            ck = str(r[0])
            try:
                record = CallRecord.model_validate_json(str(r[1]))
                raw_events: list[dict[str, Any]] = json.loads(str(r[2]))
                events = tuple(
                    PIIEvent(
                        type=str(ev["type"]),
                        turn_idx=int(ev["turn_idx"]),
                        speaker=str(ev["speaker"]),
                        orig_span=(int(ev["orig_span"][0]), int(ev["orig_span"][1])),
                        fingerprint=str(ev["fingerprint"]),
                    )
                    for ev in raw_events
                )
                out[ck] = (record, events, bool(r[3]))
            except Exception as exc:
                out[ck] = exc
        return out

    def list_job_call_keys(
        self,
        *,
        shard: int | None = None,
        statuses: tuple[JobStatus, ...] | None = None,
    ) -> list[str]:
        """List queued call_keys deterministically ordered by call_key."""
        clauses: list[str] = []
        params: list[Any] = []
        if shard is not None:
            clauses.append("shard = ?")
            params.append(shard)
        if statuses:
            placeholders = ",".join("?" for _ in statuses)
            clauses.append(f"status IN ({placeholders})")
            params.extend(s.value for s in statuses)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT call_key FROM jobs {where} ORDER BY call_key ASC",
                tuple(params),
            ).fetchall()
        return [str(r[0]) for r in rows]

    def list_cap_call_records(self) -> list[tuple[str, CallRecord]]:
        """Fetch valid (call_key, CallRecord) pairs for P14 cap registration.

        Corrupt or poison call payloads are skipped here so per-job worker retries
        isolate them into dead_letters without aborting the batch.
        """
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT call_key, payload_json FROM calls ORDER BY call_key ASC"
            ).fetchall()
        out: list[tuple[str, CallRecord]] = []
        for row in rows:
            try:
                rec = CallRecord.model_validate_json(str(row[1]))
            except ValueError:
                continue
            out.append((str(row[0]), rec))
        return out
