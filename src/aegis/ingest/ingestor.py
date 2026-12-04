"""End-to-end ingestion of files, directories, and in-memory record iterables."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from aegis.ingest.hashing import compute_content_hash, make_call_key, shard_for_call
from aegis.ingest.loader import RawLoadItem, iter_raw_records
from aegis.queue.sqlite_queue import SQLiteQueue

if TYPE_CHECKING:
    from aegis.normalize.redact import PIIEngine
from aegis.schema import (
    MAX_CHARS,
    MAX_RECORD_BYTES,
    MAX_TURN_CHARS,
    MAX_TURNS,
    CallRecord,
    IngestStats,
    ReasonCode,
    parse_call_record,
)

_QueuedTuple = tuple[str, str, str, int, CallRecord, bool, tuple[dict[str, Any], ...]]


def _prepare_item(
    item: RawLoadItem,
    queue: SQLiteQueue,
    *,
    num_shards: int,
    counters: dict[str, int],
    redactor: PIIEngine | None,
) -> tuple[_QueuedTuple, int, bool] | None:
    counters["total_seen"] += 1
    if item.error_reason is not None:
        queue.record_ingest_dlq(
            reason=item.error_reason,
            detail=item.error_detail,
            raw_sha256=item.raw_sha256,
        )
        counters["rejected"] += 1
        return None

    parsed = parse_call_record(
        item.payload,
        max_turns=MAX_TURNS,
        max_chars=MAX_CHARS,
        max_turn_chars=MAX_TURN_CHARS,
    )
    if not parsed.ok or parsed.record is None:
        raw_cid = (
            item.payload.get("call_id")
            if isinstance(item.payload, Mapping) and isinstance(item.payload.get("call_id"), str)
            else None
        )
        queue.record_ingest_dlq(
            reason=parsed.reason or ReasonCode.SCHEMA_INVALID,
            detail=parsed.detail,
            raw_sha256=item.raw_sha256,
            call_id=raw_cid,
        )
        counters["rejected"] += 1
        return None

    record = parsed.record
    content_hash = compute_content_hash(record)
    call_key = make_call_key(record.call_id, content_hash)
    shard = shard_for_call(record.call_id, num_shards)
    pii_events_dicts: tuple[dict[str, Any], ...] = ()
    stored_record = record
    if redactor is not None:
        redacted_call = redactor.redact_call(record)
        stored_record = redacted_call.record
        pii_events_dicts = tuple(
            {
                "fingerprint": ev.fingerprint,
                "orig_span": [ev.orig_span[0], ev.orig_span[1]],
                "speaker": ev.speaker,
                "turn_idx": ev.turn_idx,
                "type": ev.type,
            }
            for ev in redacted_call.events
        )
    queued = (
        call_key,
        record.call_id,
        content_hash,
        shard,
        stored_record,
        parsed.reordered,
        pii_events_dicts,
    )
    return queued, len(record.unknown_fields), parsed.reordered


def _flush_batch(
    batch: list[tuple[_QueuedTuple, int, bool]],
    queue: SQLiteQueue,
    counters: dict[str, int],
) -> None:
    if not batch:
        return
    outcomes = queue.enqueue_batch([entry[0] for entry in batch])
    for (_, unk_cnt, reordered), outcome in zip(batch, outcomes, strict=True):
        counters["unknown_fields_count"] += unk_cnt
        if reordered and outcome.inserted:
            counters["reordered"] += 1
        if outcome.inserted:
            counters["accepted"] += 1
        if outcome.duplicate:
            counters["duplicates"] += 1
        if outcome.conflicting_duplicate:
            counters["conflicting_duplicates"] += 1
    batch.clear()


def ingest_path(
    source_path: str | Path,
    queue: SQLiteQueue,
    *,
    num_shards: int | None = None,
    max_bytes: int = MAX_RECORD_BYTES,
    redactor: PIIEngine | None = None,
) -> IngestStats:
    """Ingest a JSONL file, JSON file, or directory into queue with idempotency and DLQ."""
    shards = num_shards if num_shards is not None else queue.num_shards
    counters: dict[str, int] = {
        "total_seen": 0,
        "accepted": 0,
        "duplicates": 0,
        "conflicting_duplicates": 0,
        "rejected": 0,
        "reordered": 0,
        "unknown_fields_count": 0,
    }
    batch: list[tuple[_QueuedTuple, int, bool]] = []
    for item in iter_raw_records(source_path, max_bytes=max_bytes):
        prepared = _prepare_item(
            item, queue, num_shards=shards, counters=counters, redactor=redactor
        )
        if prepared is not None:
            batch.append(prepared)
            if len(batch) >= 100:
                _flush_batch(batch, queue, counters)
    _flush_batch(batch, queue, counters)
    return IngestStats(**counters)


def ingest_records(
    records: Iterable[Mapping[str, Any]],
    queue: SQLiteQueue,
    *,
    num_shards: int | None = None,
    redactor: PIIEngine | None = None,
) -> IngestStats:
    """Ingest an in-memory iterable of record mappings into queue."""
    shards = num_shards if num_shards is not None else queue.num_shards
    counters: dict[str, int] = {
        "total_seen": 0,
        "accepted": 0,
        "duplicates": 0,
        "conflicting_duplicates": 0,
        "rejected": 0,
        "reordered": 0,
        "unknown_fields_count": 0,
    }
    batch: list[tuple[_QueuedTuple, int, bool]] = []
    for idx, rec in enumerate(records):
        raw_bytes = json.dumps(rec, sort_keys=True, default=str).encode("utf-8", errors="replace")
        item = RawLoadItem(
            source_ref=f"mem:{idx}",
            raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
            payload=rec,
        )
        prepared = _prepare_item(
            item, queue, num_shards=shards, counters=counters, redactor=redactor
        )
        if prepared is not None:
            batch.append(prepared)
            if len(batch) >= 100:
                _flush_batch(batch, queue, counters)
    _flush_batch(batch, queue, counters)
    return IngestStats(**counters)
