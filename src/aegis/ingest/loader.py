"""Streaming JSONL and directory-of-JSON readers with strict UTF-8 and bounded memory."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from aegis.schema import MAX_RECORD_BYTES, ReasonCode


@dataclass(frozen=True, slots=True)
class RawLoadItem:
    """One item yielded by streaming file/directory ingestion."""

    source_ref: str
    raw_sha256: str
    payload: object | None = None
    error_reason: ReasonCode | None = None
    error_detail: str = ""


def _decode_and_parse(raw_bytes: bytes, source_ref: str) -> RawLoadItem:
    raw_hash = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return RawLoadItem(
            source_ref=source_ref,
            raw_sha256=raw_hash,
            error_reason=ReasonCode.ENCODING_INVALID,
            error_detail=f"invalid UTF-8 at byte {exc.start}",
        )
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        return RawLoadItem(
            source_ref=source_ref,
            raw_sha256=raw_hash,
            error_reason=ReasonCode.SCHEMA_INVALID,
            error_detail=f"invalid JSON: {type(exc).__name__}",
        )
    return RawLoadItem(source_ref=source_ref, raw_sha256=raw_hash, payload=parsed)


def _iter_jsonl_file(path: Path, max_bytes: int) -> Iterator[RawLoadItem]:
    line_no = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.readline(max_bytes + 1)
            if not chunk:
                break
            line_no += 1
            source_ref = f"{path.name}:{line_no}"
            if len(chunk) > max_bytes and not chunk.endswith(b"\n"):
                hasher = hashlib.sha256(chunk)
                while True:
                    more = handle.readline(65536)
                    if not more:
                        break
                    hasher.update(more)
                    if more.endswith(b"\n"):
                        break
                yield RawLoadItem(
                    source_ref=source_ref,
                    raw_sha256=hasher.hexdigest(),
                    error_reason=ReasonCode.TOO_LARGE,
                    error_detail=f"line exceeds MAX_RECORD_BYTES={max_bytes}",
                )
                continue

            stripped = chunk.rstrip(b"\r\n")
            if not stripped.strip():
                continue
            if len(stripped) > max_bytes:
                yield RawLoadItem(
                    source_ref=source_ref,
                    raw_sha256=hashlib.sha256(stripped).hexdigest(),
                    error_reason=ReasonCode.TOO_LARGE,
                    error_detail=f"line exceeds MAX_RECORD_BYTES={max_bytes}",
                )
                continue
            yield _decode_and_parse(stripped, source_ref)


def _iter_json_file(path: Path, max_bytes: int) -> Iterator[RawLoadItem]:
    size = path.stat().st_size
    if size > max_bytes:
        hasher = hashlib.sha256()
        with path.open("rb") as handle:
            while True:
                buf = handle.read(65536)
                if not buf:
                    break
                hasher.update(buf)
        yield RawLoadItem(
            source_ref=path.name,
            raw_sha256=hasher.hexdigest(),
            error_reason=ReasonCode.TOO_LARGE,
            error_detail=f"file size {size} exceeds MAX_RECORD_BYTES={max_bytes}",
        )
        return
    yield _decode_and_parse(path.read_bytes(), path.name)


def iter_raw_records(
    source_path: str | Path,
    *,
    max_bytes: int = MAX_RECORD_BYTES,
) -> Iterator[RawLoadItem]:
    """Stream raw records from a JSONL file, single JSON file, or directory of JSON/JSONL files."""
    path = Path(source_path)
    if not path.exists():
        raise FileNotFoundError(f"input path does not exist: {path}")

    if path.is_dir():
        entries = sorted(
            (p for p in path.iterdir() if p.is_file() and p.suffix.lower() in {".json", ".jsonl"}),
            key=lambda p: p.name,
        )
        for entry in entries:
            if entry.suffix.lower() == ".jsonl":
                yield from _iter_jsonl_file(entry, max_bytes=max_bytes)
            else:
                yield from _iter_json_file(entry, max_bytes=max_bytes)
        return

    if path.suffix.lower() == ".json":
        yield from _iter_json_file(path, max_bytes=max_bytes)
    else:
        yield from _iter_jsonl_file(path, max_bytes=max_bytes)
