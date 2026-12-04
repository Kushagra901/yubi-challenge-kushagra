"""Append-only SQLite + JSONL hash-chained ledger, signed overrides, and P14 cap store."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
from collections.abc import Callable, Sequence
from contextlib import closing
from pathlib import Path
from typing import Any, Final, TypeVar

from aegis.ingest.hashing import canonical_json
from aegis.verdict.lattice import parse_severity

_T = TypeVar("_T")

_GENESIS_PREV_HASH: Final[str] = "0" * 64
_DEFAULT_OVERRIDE_KEY: Final[bytes] = b"aegis-trace-override-demo-key-v1"
_VALID_OVERRIDE_STATUSES: Final[frozenset[str]] = frozenset(
    {"PASS", "ADVISORY", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNVERIFIED"}
)

_LEDGER_SCHEMA_SQL: Final[str] = """
CREATE TABLE IF NOT EXISTS ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    partition INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('verdict', 'override', 'reaudit')),
    call_key TEXT NOT NULL,
    pack_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    body_json TEXT NOT NULL,
    ops_meta_json TEXT NOT NULL DEFAULT '{}',
    created_ns INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_verdict_unique
    ON ledger(call_key, pack_hash)
    WHERE kind IN ('verdict', 'reaudit');

CREATE INDEX IF NOT EXISTS idx_ledger_partition_seq
    ON ledger(partition, seq);

CREATE INDEX IF NOT EXISTS idx_ledger_pack_hash
    ON ledger(pack_hash);

CREATE TRIGGER IF NOT EXISTS trg_ledger_no_update
    BEFORE UPDATE ON ledger
    BEGIN
        SELECT RAISE(ABORT, 'ledger is append-only: UPDATE forbidden');
    END;

CREATE TRIGGER IF NOT EXISTS trg_ledger_no_delete
    BEFORE DELETE ON ledger
    BEGIN
        SELECT RAISE(ABORT, 'ledger is append-only: DELETE forbidden');
    END;

CREATE TABLE IF NOT EXISTS cap_events (
    call_key TEXT PRIMARY KEY,
    customer_ref_hash TEXT NOT NULL,
    local_day TEXT NOT NULL,
    local_week TEXT NOT NULL,
    start_utc_ns INTEGER NOT NULL,
    connected INTEGER NOT NULL CHECK (connected IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_cap_day
    ON cap_events(customer_ref_hash, local_day, connected, start_utc_ns, call_key);

CREATE INDEX IF NOT EXISTS idx_cap_week
    ON cap_events(customer_ref_hash, local_week, connected, start_utc_ns, call_key);
"""


def _override_key(explicit_key: bytes | None = None) -> bytes:
    if explicit_key is not None:
        return explicit_key
    env = os.environ.get("AEGIS_OVERRIDE_KEY", "")
    return env.encode("utf-8") if env else _DEFAULT_OVERRIDE_KEY


def sign_override(
    *,
    call_key: str,
    pack_hash: str,
    reviewer_id: str,
    new_severity: str,
    reason: str,
    key: bytes | None = None,
) -> str:
    """Compute HMAC-SHA256 signature authorizing an immutable override ledger entry."""
    norm_sev = new_severity.strip().upper()
    if norm_sev not in _VALID_OVERRIDE_STATUSES:
        parse_severity(norm_sev)
    msg = canonical_json(
        {
            "call_key": call_key,
            "new_severity": norm_sev,
            "pack_hash": pack_hash,
            "reason": reason,
            "reviewer_id": reviewer_id,
        }
    ).encode("utf-8")
    return hmac.new(_override_key(key), msg, hashlib.sha256).hexdigest()


class SQLiteLedger:
    """Append-only partitioned hash-chained SQLite ledger backed by WAL and DB triggers."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            isolation_level=None,
        )
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_LEDGER_SCHEMA_SQL)

    def _run_write(self, fn: Callable[[sqlite3.Connection], _T]) -> _T:
        for attempt in range(12):
            try:
                with closing(self._connect()) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        res = fn(conn)
                        conn.execute("COMMIT")
                        return res
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if "locked" not in msg and "busy" not in msg:
                    raise
                if attempt == 11:
                    raise
                time.sleep(0.01 * (attempt + 1))
        raise RuntimeError("unreachable retry exhaustion")

    def register_cap_events(
        self,
        events: Sequence[tuple[str, str, str, str, int, bool]],
    ) -> None:
        """Idempotently register call timestamps/periods for order-independent P14 counting."""
        if not events:
            return

        def _tx(conn: sqlite3.Connection) -> None:
            conn.executemany(
                """
                INSERT OR IGNORE INTO cap_events (
                    call_key, customer_ref_hash, local_day, local_week, start_utc_ns, connected
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (ck, crh, lday, lwk, int(ts_ns), int(conn_flag))
                    for ck, crh, lday, lwk, ts_ns, conn_flag in events
                ],
            )

        self._run_write(_tx)

    def count_cap_for_call(
        self,
        *,
        call_key: str,
        customer_ref_hash: str,
        local_day: str,
        local_week: str,
        start_utc_ns: int,
    ) -> tuple[int, int]:
        """Count connected calls for customer on local_day/week up to (start_utc_ns, call_key)."""
        with closing(self._connect()) as conn:
            d_row = conn.execute(
                """
                SELECT COUNT(*)
                FROM cap_events
                WHERE customer_ref_hash = ?
                  AND local_day = ?
                  AND connected = 1
                  AND (start_utc_ns < ? OR (start_utc_ns = ? AND call_key <= ?))
                """,
                (customer_ref_hash, local_day, start_utc_ns, start_utc_ns, call_key),
            ).fetchone()
            w_row = conn.execute(
                """
                SELECT COUNT(*)
                FROM cap_events
                WHERE customer_ref_hash = ?
                  AND local_week = ?
                  AND connected = 1
                  AND (start_utc_ns < ? OR (start_utc_ns = ? AND call_key <= ?))
                """,
                (customer_ref_hash, local_week, start_utc_ns, start_utc_ns, call_key),
            ).fetchone()
        return (
            int(d_row[0]) if d_row is not None else 0,
            int(w_row[0]) if w_row is not None else 0,
        )

    def count_caps_batch(
        self,
        requests: Sequence[tuple[str, str, str, str, int]],
    ) -> dict[str, tuple[int, int]]:
        """Bulk-compute P14 (day_count, week_count) matching count_cap_for_call exactly."""
        if not requests:
            return {}
        cust_hashes = sorted({r[1] for r in requests})
        placeholders = ",".join("?" for _ in cust_hashes)
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"""
                SELECT call_key, customer_ref_hash, local_day, local_week, start_utc_ns
                FROM cap_events
                WHERE connected = 1 AND customer_ref_hash IN ({placeholders})
                """,
                tuple(cust_hashes),
            ).fetchall()

        by_day: dict[tuple[str, str], list[tuple[int, str]]] = {}
        by_week: dict[tuple[str, str], list[tuple[int, str]]] = {}
        for r in rows:
            ck = str(r[0])
            crh = str(r[1])
            lday = str(r[2])
            lwk = str(r[3])
            ts_ns = int(r[4])
            by_day.setdefault((crh, lday), []).append((ts_ns, ck))
            by_week.setdefault((crh, lwk), []).append((ts_ns, ck))

        out: dict[str, tuple[int, int]] = {}
        for ck, crh, lday, lwk, ts_ns in requests:
            key = (ts_ns, ck)
            d_cnt = sum(1 for item in by_day.get((crh, lday), ()) if item <= key)
            w_cnt = sum(1 for item in by_week.get((crh, lwk), ()) if item <= key)
            out[ck] = (d_cnt, w_cnt)
        return out

    def append_entry(
        self,
        *,
        partition: int,
        kind: str,
        call_key: str,
        pack_hash: str,
        body: Mapping_or_Dict,
        ops_meta: dict[str, Any] | None = None,
        created_ns: int | None = None,
    ) -> str:
        """Atomically append one hash-chained ledger row (idempotent for verdict/reaudit)."""
        body_json = canonical_json(body)
        ops_json = canonical_json(ops_meta or {})
        ts_ns = int(created_ns) if created_ns is not None else time.time_ns()

        def _tx(conn: sqlite3.Connection) -> str:
            if kind in ("verdict", "reaudit"):
                existing = conn.execute(
                    """
                    SELECT entry_hash
                    FROM ledger
                    WHERE call_key = ? AND pack_hash = ? AND kind IN ('verdict', 'reaudit')
                    LIMIT 1
                    """,
                    (call_key, pack_hash),
                ).fetchone()
                if existing is not None:
                    return str(existing[0])

            prev_row = conn.execute(
                "SELECT entry_hash FROM ledger WHERE partition = ? ORDER BY seq DESC LIMIT 1",
                (partition,),
            ).fetchone()
            prev_hash = str(prev_row[0]) if prev_row is not None else _GENESIS_PREV_HASH
            entry_hash = hashlib.sha256((prev_hash + body_json).encode("utf-8")).hexdigest()

            conn.execute(
                """
                INSERT INTO ledger (
                    partition, kind, call_key, pack_hash,
                    prev_hash, entry_hash, body_json, ops_meta_json, created_ns
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    partition,
                    kind,
                    call_key,
                    pack_hash,
                    prev_hash,
                    entry_hash,
                    body_json,
                    ops_json,
                    ts_ns,
                ),
            )
            return entry_hash

        out_hash: str = self._run_write(_tx)
        return out_hash

    def append_entries_batch(
        self,
        *,
        partition: int,
        kind: str,
        items: Sequence[tuple[str, str, dict[str, Any], dict[str, Any] | None]],
        created_ns: int | None = None,
    ) -> list[str]:
        """Atomically append a batch of entries on one partition in a single transaction."""
        if not items:
            return []
        ts_ns = int(created_ns) if created_ns is not None else time.time_ns()
        encoded: list[tuple[str, str, str, str]] = [
            (ck, ph, canonical_json(body), canonical_json(meta or {}))
            for ck, ph, body, meta in items
        ]

        def _tx(conn: sqlite3.Connection) -> list[str]:
            prev_row = conn.execute(
                "SELECT entry_hash FROM ledger WHERE partition = ? ORDER BY seq DESC LIMIT 1",
                (partition,),
            ).fetchone()
            prev_hash = str(prev_row[0]) if prev_row is not None else _GENESIS_PREV_HASH
            result_hashes: list[str] = []

            for call_key, pack_hash, body_json, ops_json in encoded:
                if kind in ("verdict", "reaudit"):
                    existing = conn.execute(
                        """
                        SELECT entry_hash
                        FROM ledger
                        WHERE call_key = ? AND pack_hash = ? AND kind IN ('verdict', 'reaudit')
                        LIMIT 1
                        """,
                        (call_key, pack_hash),
                    ).fetchone()
                    if existing is not None:
                        result_hashes.append(str(existing[0]))
                        continue

                entry_hash = hashlib.sha256((prev_hash + body_json).encode("utf-8")).hexdigest()
                conn.execute(
                    """
                    INSERT INTO ledger (
                        partition, kind, call_key, pack_hash,
                        prev_hash, entry_hash, body_json, ops_meta_json, created_ns
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        partition,
                        kind,
                        call_key,
                        pack_hash,
                        prev_hash,
                        entry_hash,
                        body_json,
                        ops_json,
                        ts_ns,
                    ),
                )
                prev_hash = entry_hash
                result_hashes.append(entry_hash)
            return result_hashes

        out_hashes: list[str] = self._run_write(_tx)
        return out_hashes

    def append_override(
        self,
        *,
        call_key: str,
        pack_hash: str,
        reviewer_id: str,
        new_severity: str,
        reason: str,
        signature: str,
        partition: int = 0,
        key: bytes | None = None,
    ) -> str:
        """Verify HMAC signature and append an immutable human override entry."""
        norm_sev = new_severity.strip().upper()
        if norm_sev not in _VALID_OVERRIDE_STATUSES:
            raise ValueError(f"invalid override severity: {new_severity!r}")
        expected_sig = sign_override(
            call_key=call_key,
            pack_hash=pack_hash,
            reviewer_id=reviewer_id,
            new_severity=norm_sev,
            reason=reason,
            key=key,
        )
        if not hmac.compare_digest(expected_sig, signature.strip().lower()):
            raise PermissionError("invalid override HMAC signature")

        body = {
            "schema_version": 1,
            "call_key": call_key,
            "pack_hash": pack_hash,
            "reviewer_id": reviewer_id,
            "new_severity": norm_sev,
            "reason": reason,
            "signature": signature.strip().lower(),
        }
        return self.append_entry(
            partition=partition,
            kind="override",
            call_key=call_key,
            pack_hash=pack_hash,
            body=body,
        )

    def list_verdicts(self, *, pack_hash: str | None = None) -> list[dict[str, Any]]:
        """Return parsed deterministic verdict bodies ordered by seq."""
        with closing(self._connect()) as conn:
            if pack_hash is not None:
                rows = conn.execute(
                    """
                    SELECT body_json
                    FROM ledger
                    WHERE kind IN ('verdict', 'reaudit') AND pack_hash = ?
                    ORDER BY seq ASC
                    """,
                    (pack_hash,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT body_json
                    FROM ledger
                    WHERE kind IN ('verdict', 'reaudit')
                    ORDER BY seq ASC
                    """
                ).fetchall()
        out: list[dict[str, Any]] = [json.loads(str(r[0])) for r in rows]
        return out

    def list_raw_entries(self) -> list[dict[str, Any]]:
        """Return raw immutable ledger rows ordered by seq."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT seq, partition, kind, call_key, pack_hash,
                       prev_hash, entry_hash, body_json, ops_meta_json, created_ns
                FROM ledger
                ORDER BY seq ASC
                """
            ).fetchall()
        return [
            {
                "seq": int(r[0]),
                "partition": int(r[1]),
                "kind": str(r[2]),
                "call_key": str(r[3]),
                "pack_hash": str(r[4]),
                "prev_hash": str(r[5]),
                "entry_hash": str(r[6]),
                "body_json": str(r[7]),
                "ops_meta_json": str(r[8]),
                "created_ns": int(r[9]),
            }
            for r in rows
        ]

    def export_jsonl_and_anchors(self, out_dir: str | Path) -> tuple[Path, Path]:
        """Export snapshot ledger.jsonl + anchors.json atomically for offline verification."""
        target_dir = Path(out_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute("BEGIN")
            try:
                rows = conn.execute(
                    """
                    SELECT seq, partition, kind, call_key, pack_hash,
                           prev_hash, entry_hash, body_json
                    FROM ledger
                    ORDER BY seq ASC
                    """
                ).fetchall()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        lines: list[str] = []
        partitions: dict[str, dict[str, Any]] = {}
        max_seq = 0
        for r in rows:
            seq = int(r[0])
            part = int(r[1])
            kind = str(r[2])
            call_key = str(r[3])
            pack_hash = str(r[4])
            prev_hash = str(r[5])
            entry_hash = str(r[6])
            body_obj = json.loads(str(r[7]))
            record_obj = {
                "seq": seq,
                "partition": part,
                "kind": kind,
                "call_key": call_key,
                "pack_hash": pack_hash,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "body": body_obj,
            }
            lines.append(canonical_json(record_obj))
            p_key = str(part)
            prev_p = partitions.get(p_key)
            cnt = int(prev_p["count"]) + 1 if prev_p is not None else 1
            partitions[p_key] = {
                "head_seq": seq,
                "head_hash": entry_hash,
                "count": cnt,
            }
            if seq > max_seq:
                max_seq = seq

        jsonl_path = target_dir / "ledger.jsonl"
        anchors_path = target_dir / "anchors.json"
        tmp_jsonl = target_dir / ".ledger.jsonl.tmp"
        tmp_anchors = target_dir / ".anchors.json.tmp"

        tmp_jsonl.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        os.replace(tmp_jsonl, jsonl_path)

        anchors_payload = {
            "schema_version": 1,
            "total_entries": len(rows),
            "max_seq": max_seq,
            "partitions": dict(sorted(partitions.items(), key=lambda kv: int(kv[0]))),
        }
        tmp_anchors.write_text(canonical_json(anchors_payload) + "\n", encoding="utf-8")
        os.replace(tmp_anchors, anchors_path)
        return jsonl_path, anchors_path


Mapping_or_Dict = dict[str, Any]
