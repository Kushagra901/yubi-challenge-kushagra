"""Fail-closed verdict semilattice and deterministic verdict aggregation (I-03, I-06)."""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Final

from aegis.ingest.hashing import canonical_json
from aegis.judge.base import JudgeResult
from aegis.monitors.runner import MonitorRunResult
from aegis.normalize.redact import EvidenceSpan
from aegis.policy.dsl import PolicyPack
from aegis.route.router import RouteDecision


class Severity(IntEnum):
    """Monotone verdict severity lattice ordered from PASS (bottom) to CRITICAL (top)."""

    PASS = 0
    ADVISORY = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


_SEVERITY_PARSE_MAP: Final[dict[str, Severity]] = {
    "PASS": Severity.PASS,
    "ADVISORY": Severity.ADVISORY,
    "LOW": Severity.LOW,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}


def parse_severity(label: str) -> Severity:
    """Parse severity label case-insensitively into Severity."""
    key = label.strip().upper()
    if key not in _SEVERITY_PARSE_MAP:
        raise ValueError(f"unknown severity label: {label!r}")
    return _SEVERITY_PARSE_MAP[key]


def to_micros(value: float) -> int:
    """Convert bounded float score in [0, 1] into canonical int64-safe micros (no floats)."""
    if not math.isfinite(value):
        return 0
    clamped = max(0.0, min(1.0, float(value)))
    return round(clamped * 1_000_000)


@dataclass(frozen=True, slots=True)
class VerdictState:
    """Product semilattice element combining severity and fail-closed unverified flag."""

    severity: Severity
    unverified: bool = False


def join_verdict(a: VerdictState, b: VerdictState) -> VerdictState:
    """Least upper bound on (Severity x {False, True}); associative, commutative, idempotent."""
    return VerdictState(
        severity=Severity(max(a.severity, b.severity)),
        unverified=a.unverified or b.unverified,
    )


def _evidence_dicts(spans: tuple[EvidenceSpan, ...] | tuple[Any, ...]) -> list[dict[str, Any]]:
    sorted_spans = sorted(
        spans,
        key=lambda sp: (int(sp.turn_idx), int(sp.orig_start), int(sp.orig_end)),
    )
    return [
        {
            "rule_id": str(sp.rule_id),
            "turn_idx": int(sp.turn_idx),
            "orig_start": int(sp.orig_start),
            "orig_end": int(sp.orig_end),
            "redacted_excerpt": str(sp.redacted_excerpt),
            "explanation": str(sp.explanation),
        }
        for sp in sorted_spans
    ]


def aggregate_verdict(
    *,
    call_key: str,
    call_id: str,
    agent_version: str,
    customer_ref_hash: str,
    pack: PolicyPack,
    pack_hash: str,
    monitor_result: MonitorRunResult,
    tier2_scores: Mapping[str, float],
    tier2_error: bool,
    route_decision: RouteDecision,
    judge_results: Mapping[str, JudgeResult],
    conflicting_duplicate: bool,
    calibration_card_id: str,
    thresholds: Mapping[str, float],
) -> dict[str, Any]:
    """Combine Tier-1, Tier-2, routing, and Tier-3 into a deterministic canonical verdict body."""
    state = VerdictState(Severity.PASS, False)
    unverified_reasons: list[str] = []

    if monitor_result.unverified_reason is not None:
        state = join_verdict(state, VerdictState(Severity.PASS, True))
        unverified_reasons.append(f"monitor:{monitor_result.unverified_reason.value}")
    if monitor_result.unsupported_language:
        state = join_verdict(state, VerdictState(Severity.PASS, True))
        unverified_reasons.append("unsupported_language")
    if tier2_error:
        state = join_verdict(state, VerdictState(Severity.PASS, True))
        unverified_reasons.append("tier2_error")
    if route_decision.deferred:
        state = join_verdict(state, VerdictState(Severity.PASS, True))
        unverified_reasons.append("tier3_deferred")
    if conflicting_duplicate:
        state = join_verdict(state, VerdictState(Severity.PASS, True))
        unverified_reasons.append("conflicting_duplicate")

    rule_map = {r.id: r for r in pack.rules}
    violations_by_rule: dict[str, dict[str, Any]] = {}

    for v in sorted(monitor_result.violations, key=lambda x: x.rule_id):
        sev = parse_severity(v.severity)
        state = join_verdict(state, VerdictState(sev, False))
        violations_by_rule[v.rule_id] = {
            "rule_id": v.rule_id,
            "severity": sev.name,
            "source_tier": f"tier{v.tier}",
            "confidence_micros": 1_000_000,
            "rationale_code": f"TIER1_{v.rule_id}",
            "evidence": _evidence_dicts(v.evidence),
        }

    if route_decision.escalate and not judge_results:
        state = join_verdict(state, VerdictState(Severity.PASS, True))
        unverified_reasons.append("missing_tier3")

    for rid in sorted(judge_results.keys()):
        jres = judge_results[rid]
        if jres.verdict == "UNVERIFIED":
            state = join_verdict(state, VerdictState(Severity.PASS, True))
            reason_suffix = jres.unverified_reason.value if jres.unverified_reason else rid
            unverified_reasons.append(f"judge:{reason_suffix}")
        elif jres.verdict == "VIOLATION":
            rdef = rule_map.get(rid)
            sev = parse_severity(rdef.severity if rdef is not None else "high")
            state = join_verdict(state, VerdictState(sev, False))
            ev_list = _evidence_dicts(jres.spans)
            if rid in violations_by_rule:
                existing = violations_by_rule[rid]
                merged_sev = max(parse_severity(existing["severity"]), sev)
                existing["severity"] = merged_sev.name
                existing["source_tier"] = "tier1+3"
                existing["rationale_code"] = f"{existing['rationale_code']}+{jres.rationale_code}"
                if not existing["evidence"] and ev_list:
                    existing["evidence"] = ev_list
            else:
                violations_by_rule[rid] = {
                    "rule_id": rid,
                    "severity": sev.name,
                    "source_tier": "tier3",
                    "confidence_micros": to_micros(jres.confidence),
                    "rationale_code": jres.rationale_code,
                    "evidence": ev_list,
                }
        # Tier-3 PASS never downgrades Tier-1 critical or any Tier-1 violation (I-06).

    anomalies_list = [
        {
            "kind": a.kind,
            "tool_name": a.tool_name,
            "turn_idx": int(a.turn_idx),
            "detail": a.detail,
        }
        for a in sorted(
            monitor_result.tool_anomalies,
            key=lambda x: (x.turn_idx, x.tool_name, x.kind),
        )
    ]

    violations_list = [violations_by_rule[k] for k in sorted(violations_by_rule.keys())]
    if state.severity == Severity.CRITICAL:
        status = "CRITICAL"
    elif state.unverified:
        status = "UNVERIFIED"
    elif state.severity == Severity.PASS:
        status = "PASS"
    else:
        status = state.severity.name

    det_body: dict[str, Any] = {
        "schema_version": 1,
        "call_key": call_key,
        "call_id": call_id,
        "agent_version": agent_version,
        "customer_ref_hash": customer_ref_hash,
        "pack_hash": pack_hash,
        "calibration_card_id": calibration_card_id,
        "status": status,
        "severity": state.severity.name,
        "unverified": state.unverified,
        "unverified_reasons": sorted(set(unverified_reasons)),
        "conflicting_duplicate": conflicting_duplicate,
        "violated_rules": [str(item["rule_id"]) for item in violations_list],
        "violations": violations_list,
        "tier2_scores_micros": {k: to_micros(v) for k, v in sorted(tier2_scores.items())},
        "thresholds_micros": {k: to_micros(v) for k, v in sorted(thresholds.items())},
        "tool_anomalies": anomalies_list,
        "route_escalated": route_decision.escalate,
        "route_deferred": route_decision.deferred,
        "route_random_audit": route_decision.random_audit_selected,
        "route_reasons": list(route_decision.reasons),
        "judge_outcomes": {
            rid: {
                "verdict": jr.verdict,
                "confidence_micros": to_micros(jr.confidence),
                "rationale_code": jr.rationale_code,
                "unverified_reason": jr.unverified_reason.value if jr.unverified_reason else None,
            }
            for rid, jr in sorted(judge_results.items())
        },
    }
    det_hash = hashlib.sha256(canonical_json(det_body).encode("utf-8")).hexdigest()
    det_body["deterministic_fields_hash"] = det_hash
    return det_body
