"""Pluggable Tier-3 judge interface and structured CallView/JudgeResult types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Literal

from aegis.normalize.redact import EvidenceSpan
from aegis.schema import CallRecord, ReasonCode


@dataclass(frozen=True, slots=True)
class PolicyRef:
    """Minimal policy target descriptor passed to the Tier-3 judge."""

    rule_id: str
    severity: str
    description: str


@dataclass(frozen=True, slots=True)
class CallView:
    """Redacted view of a call presented to Tier-3 judges (never raw PII)."""

    call_id: str
    agent_version: str
    language: str
    redacted_turns: tuple[tuple[int, str, str], ...]  # (turn_idx, speaker, redacted_text)
    tool_calls: tuple[tuple[str, str, int], ...]  # (name, status, turn_idx)
    pii_events: tuple[tuple[str, int, str], ...]  # (type, turn_idx, speaker)

    @classmethod
    def from_record(
        cls,
        record: CallRecord,
        pii_events: tuple[tuple[str, int, str], ...] = (),
    ) -> CallView:
        return cls(
            call_id=record.call_id,
            agent_version=record.agent_version,
            language=record.language,
            redacted_turns=tuple((i, t.speaker, t.text) for i, t in enumerate(record.turns)),
            tool_calls=tuple((tc.name, tc.status, tc.turn_idx) for tc in record.tool_calls),
            pii_events=pii_events,
        )


@dataclass(frozen=True, slots=True)
class JudgeResult:
    """Outcome of Tier-3 evaluation; errors fail closed to UNVERIFIED."""

    verdict: Literal["PASS", "VIOLATION", "UNVERIFIED"]
    confidence: float
    spans: tuple[EvidenceSpan, ...]
    rationale_code: str
    unverified_reason: ReasonCode | None = None


class JudgeBackend(ABC):
    """Abstract Tier-3 judge interface."""

    @abstractmethod
    def judge(
        self,
        view: CallView,
        policy: PolicyRef,
        evidence: list[EvidenceSpan],
    ) -> JudgeResult:
        """Evaluate a redacted CallView against a single PolicyRef."""
