"""Deterministic canonical JSON, SHA-256 content hashing, sharding, and customer HMAC."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import unicodedata
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from aegis.schema import CallRecord

_DEFAULT_HMAC_KEY: Final[bytes] = b"aegis-trace-customer-ref-hmac-v1"


def _normalize_value(value: Any) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        raise TypeError("canonical_json forbids raw floats; convert to integer units")
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        return [_normalize_value(item) for item in value]
    if isinstance(value, dict):
        normalized_dict: dict[str, Any] = {}
        for k in sorted(value.keys(), key=lambda x: unicodedata.normalize("NFC", str(x))):
            if not isinstance(k, str):
                raise TypeError(f"canonical_json dict keys must be str, got {type(k).__name__}")
            nk = unicodedata.normalize("NFC", k)
            normalized_dict[nk] = _normalize_value(value[k])
        return normalized_dict
    raise TypeError(f"canonical_json unsupported type: {type(value).__name__}")


def canonical_json(obj: Any) -> str:
    """Serialize obj as sorted-key, whitespace-free, NFC-normalized canonical JSON."""
    normalized = _normalize_value(obj)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def hmac_customer_ref(raw_customer_id: str, key: bytes | None = None) -> str:
    """Return HMAC-SHA256 hex digest of a raw customer identifier."""
    env_key = os.environ.get("AEGIS_HMAC_KEY")
    secret = key if key is not None else (env_key.encode("utf-8") if env_key else _DEFAULT_HMAC_KEY)
    norm = unicodedata.normalize("NFC", raw_customer_id)
    return hmac.new(secret, norm.encode("utf-8"), hashlib.sha256).hexdigest()


def record_to_canonical_dict(record: CallRecord) -> dict[str, Any]:
    """Convert CallRecord (without unknown_fields or ingest metadata) to int-only canonical dict."""
    turns_payload: list[dict[str, Any]] = []
    for t in record.turns:
        asr_micros = None if t.asr_conf is None else int(round(t.asr_conf * 1_000_000))
        turns_payload.append(
            {
                "asr_conf_micros": asr_micros,
                "end_ms": int(t.end_ms),
                "idx": int(t.idx),
                "speaker": t.speaker,
                "start_ms": int(t.start_ms),
                "text": t.text,
            }
        )

    tool_payload: list[dict[str, Any]] = [
        {
            "args_hash": tc.args_hash,
            "name": tc.name,
            "status": tc.status,
            "ts_ms": int(tc.ts_ms),
            "turn_idx": int(tc.turn_idx),
        }
        for tc in record.tool_calls
    ]

    return {
        "agent_version": record.agent_version,
        "call_id": record.call_id,
        "customer_ref_hash": record.customer_ref_hash,
        "customer_tz": record.customer_tz,
        "flags": {
            "consent_captured": bool(record.flags.consent_captured),
            "opt_out_registered": bool(record.flags.opt_out_registered),
            "transferred_to_human": bool(record.flags.transferred_to_human),
        },
        "language": record.language,
        "start_utc": record.start_utc.isoformat(),
        "tool_calls": tool_payload,
        "turns": turns_payload,
    }


def compute_content_hash(record: CallRecord) -> str:
    """Return SHA-256 hex digest of canonical CallRecord excluding unknown_fields/metadata."""
    payload = canonical_json(record_to_canonical_dict(record))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def make_call_key(call_id: str, content_hash: str) -> str:
    """Return deterministic primary key representing (call_id, content_hash)."""
    payload = canonical_json({"call_id": call_id, "content_hash": content_hash})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def shard_for_call(call_id: str, num_shards: int) -> int:
    """Deterministically assign call_id to shard in [0, num_shards)."""
    if num_shards <= 0:
        raise ValueError(f"num_shards must be >= 1, got {num_shards}")
    norm_id = unicodedata.normalize("NFC", call_id)
    digest_hex = hashlib.sha256(norm_id.encode("utf-8")).hexdigest()
    return int(digest_hex[:8], 16) % num_shards


def sha256_bytes(data: bytes) -> str:
    """Return SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()
