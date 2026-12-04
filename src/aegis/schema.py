"""Strict Pydantic v2 schemas, resource limits, and reason codes for AegisTrace."""

from __future__ import annotations

import math
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Final, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)

from aegis.ingest.hashing import hmac_customer_ref

MAX_TURNS: Final[int] = 20_000
MAX_CHARS: Final[int] = 5_000_000
MAX_TURN_CHARS: Final[int] = 50_000
MAX_RECORD_BYTES: Final[int] = 16_000_000

_RAW_PII_KEYS: Final[frozenset[str]] = frozenset({"customer_id"})


class ReasonCode(StrEnum):
    """Canonical failure and rejection reason codes."""

    SCHEMA_INVALID = "SCHEMA_INVALID"
    TZ_INVALID = "TZ_INVALID"
    TOO_LARGE = "TOO_LARGE"
    ENCODING_INVALID = "ENCODING_INVALID"
    CONFLICTING_DUPLICATE = "CONFLICTING_DUPLICATE"
    POISON = "POISON"
    JUDGE_UNAVAILABLE = "JUDGE_UNAVAILABLE"


class Turn(BaseModel):
    """Single conversation turn inside a call record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    idx: StrictInt = Field(ge=0)
    speaker: Literal["agent", "customer", "system"]
    text: StrictStr
    start_ms: StrictInt = Field(ge=0)
    end_ms: StrictInt = Field(ge=0)
    asr_conf: float | None = None

    @field_validator("text")
    @classmethod
    def _normalize_text(cls, value: str) -> str:
        if len(value) > MAX_TURN_CHARS:
            raise ValueError(
                f"turn text length {len(value)} exceeds MAX_TURN_CHARS={MAX_TURN_CHARS}"
            )
        return unicodedata.normalize("NFC", value)

    @field_validator("asr_conf")
    @classmethod
    def _validate_asr_conf(cls, value: object) -> float | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("asr_conf must be a float or null")
        fval = float(value)
        if not math.isfinite(fval) or fval < 0.0 or fval > 1.0:
            raise ValueError("asr_conf must be finite and within [0.0, 1.0]")
        return fval

    @model_validator(mode="after")
    def _check_duration(self) -> Turn:
        if self.end_ms < self.start_ms:
            raise ValueError("end_ms must be >= start_ms")
        return self


class ToolCall(BaseModel):
    """Tool invocation emitted by the voice agent during a call."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: StrictStr = Field(min_length=1)
    args_hash: StrictStr = Field(min_length=1)
    status: Literal["ok", "error", "rejected", "timeout"]
    turn_idx: StrictInt = Field(ge=0)
    ts_ms: StrictInt = Field(ge=0)

    @field_validator("name", "args_hash")
    @classmethod
    def _nfc_str(cls, value: str) -> str:
        return unicodedata.normalize("NFC", value)


class CallFlags(BaseModel):
    """Boolean metadata flags emitted alongside a call record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    consent_captured: StrictBool = False
    opt_out_registered: StrictBool = False
    transferred_to_human: StrictBool = False


class CallRecord(BaseModel):
    """Validated canonical call record; unknown extra fields preserved without affecting hash."""

    model_config = ConfigDict(frozen=True, extra="allow")

    call_id: StrictStr = Field(min_length=1)
    agent_version: StrictStr = Field(min_length=1)
    start_utc: datetime
    customer_tz: StrictStr = Field(min_length=1)
    language: StrictStr = Field(default="en", min_length=1)
    turns: tuple[Turn, ...]
    tool_calls: tuple[ToolCall, ...] = ()
    flags: CallFlags = Field(default_factory=CallFlags)
    customer_ref_hash: StrictStr = Field(min_length=1)

    @field_validator("call_id", "agent_version", "language", "customer_ref_hash")
    @classmethod
    def _nfc_required_str(cls, value: str) -> str:
        norm = unicodedata.normalize("NFC", value)
        if not norm.strip():
            raise ValueError("must be non-empty")
        return norm

    @field_validator("start_utc", mode="before")
    @classmethod
    def _parse_aware_utc(cls, value: object) -> datetime:
        if isinstance(value, bool) or value is None:
            raise ValueError("start_utc must be an aware ISO-8601 datetime")
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                raise ValueError("start_utc cannot be empty")
            dt = datetime.fromisoformat(raw)
        elif isinstance(value, datetime):
            dt = value
        else:
            raise ValueError("start_utc must be an ISO-8601 string or datetime")
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError("start_utc must include timezone offset")
        return dt.astimezone(UTC)

    @field_validator("customer_tz")
    @classmethod
    def _validate_iana_tz(cls, value: str) -> str:
        norm = unicodedata.normalize("NFC", value.strip())
        if not norm:
            raise ValueError("customer_tz cannot be empty")
        try:
            ZoneInfo(norm)
        except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
            raise ValueError(f"invalid IANA timezone: {norm}") from exc
        return norm

    @property
    def unknown_fields(self) -> dict[str, Any]:
        """Return extra unknown fields captured at ingestion."""
        return dict(self.model_extra or {})


@dataclass(frozen=True, slots=True)
class ParseResult:
    """Outcome of parsing and validating one raw call record."""

    ok: bool
    record: CallRecord | None = None
    reordered: bool = False
    reason: ReasonCode | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class DeadLetterRecord:
    """PII-free dead-letter record stored when ingestion or queue processing rejects a call."""

    dlq_id: int
    source: str
    call_key: str | None
    call_id_hash: str | None
    reason: ReasonCode
    detail: str
    raw_sha256: str
    created_seq: int


@dataclass(frozen=True, slots=True)
class IngestStats:
    """Counters returned by batch/stream ingestion."""

    total_seen: int = 0
    accepted: int = 0
    duplicates: int = 0
    conflicting_duplicates: int = 0
    rejected: int = 0
    reordered: int = 0
    unknown_fields_count: int = 0


def _check_limits(
    raw_dict: Mapping[str, Any],
    *,
    max_turns: int,
    max_chars: int,
    max_turn_chars: int,
) -> ParseResult | None:
    turns_raw = raw_dict.get("turns")
    if not isinstance(turns_raw, list):
        return None
    if len(turns_raw) > max_turns:
        return ParseResult(
            ok=False,
            reason=ReasonCode.TOO_LARGE,
            detail=f"turns count {len(turns_raw)} exceeds MAX_TURNS={max_turns}",
        )
    total_chars = 0
    for item in turns_raw:
        if isinstance(item, Mapping):
            txt = item.get("text")
            if isinstance(txt, str):
                tlen = len(txt)
                if tlen > max_turn_chars:
                    return ParseResult(
                        ok=False,
                        reason=ReasonCode.TOO_LARGE,
                        detail=f"single turn chars {tlen} exceeds MAX_TURN_CHARS={max_turn_chars}",
                    )
                total_chars += tlen
                if total_chars > max_chars:
                    return ParseResult(
                        ok=False,
                        reason=ReasonCode.TOO_LARGE,
                        detail=f"total chars exceed MAX_CHARS={max_chars}",
                    )
    return None


def _summarize_validation_error(exc: ValidationError) -> tuple[ReasonCode, str]:
    errs = exc.errors()
    locs: list[str] = []
    has_tz_err = False
    other_err = False
    for err in errs:
        loc_str = ".".join(str(part) for part in err.get("loc", ()))
        locs.append(loc_str or "root")
        if loc_str == "customer_tz":
            has_tz_err = True
        else:
            other_err = True
    reason = ReasonCode.TZ_INVALID if has_tz_err and not other_err else ReasonCode.SCHEMA_INVALID
    return reason, f"validation failed at fields: {', '.join(sorted(set(locs)))}"


def parse_call_record(
    raw_obj: object,
    *,
    max_turns: int = MAX_TURNS,
    max_chars: int = MAX_CHARS,
    max_turn_chars: int = MAX_TURN_CHARS,
) -> ParseResult:
    """Validate, normalize, and sort turns for a single raw call mapping."""
    if not isinstance(raw_obj, Mapping):
        return ParseResult(
            ok=False,
            reason=ReasonCode.SCHEMA_INVALID,
            detail="record must be a JSON object",
        )

    cleaned: dict[str, Any] = {}
    for key, val in raw_obj.items():
        if not isinstance(key, str):
            return ParseResult(
                ok=False,
                reason=ReasonCode.SCHEMA_INVALID,
                detail="all keys must be strings",
            )
        if key in _RAW_PII_KEYS:
            continue
        cleaned[key] = val

    # Convert raw customer_id to HMAC ref and never persist raw customer_id.
    if "customer_ref_hash" not in cleaned or cleaned.get("customer_ref_hash") is None:
        if "customer_id" in raw_obj and raw_obj["customer_id"] is not None:
            raw_cid = raw_obj["customer_id"]
            if not isinstance(raw_cid, str) or not raw_cid.strip():
                return ParseResult(
                    ok=False,
                    reason=ReasonCode.SCHEMA_INVALID,
                    detail="customer_id must be a non-empty string",
                )
            cleaned["customer_ref_hash"] = hmac_customer_ref(raw_cid)
        elif isinstance(cleaned.get("call_id"), str) and cleaned["call_id"].strip():
            cleaned["customer_ref_hash"] = hmac_customer_ref(f"anon:{cleaned['call_id']}")

    # Check resource bounds prior to Pydantic instantiation.
    limit_err = _check_limits(
        cleaned,
        max_turns=max_turns,
        max_chars=max_chars,
        max_turn_chars=max_turn_chars,
    )
    if limit_err is not None:
        return limit_err

    # Explicitly surface missing/null customer_tz as TZ_INVALID when structural root keys exist.
    missing_core = [
        k for k in ("call_id", "agent_version", "start_utc", "turns") if k not in cleaned
    ]
    if missing_core:
        return ParseResult(
            ok=False,
            reason=ReasonCode.SCHEMA_INVALID,
            detail=f"missing required fields: {', '.join(missing_core)}",
        )

    if "customer_tz" not in cleaned or cleaned.get("customer_tz") is None:
        return ParseResult(
            ok=False,
            reason=ReasonCode.TZ_INVALID,
            detail="missing or null customer_tz",
        )

    try:
        record = CallRecord.model_validate(cleaned)
    except ValidationError as exc:
        reason, detail = _summarize_validation_error(exc)
        return ParseResult(ok=False, reason=reason, detail=detail)

    sorted_turns = tuple(sorted(record.turns, key=lambda t: (t.start_ms, t.idx)))
    reordered = sorted_turns != record.turns
    if reordered:
        record = record.model_copy(update={"turns": sorted_turns})

    return ParseResult(ok=True, record=record, reordered=reordered)
