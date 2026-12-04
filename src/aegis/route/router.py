"""Cost-aware cascade router and seeded SHA-256 random-audit sampler (I-15, UC8)."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from aegis.judge.base import CallView, JudgeBackend, PolicyRef
from aegis.monitors.runner import MonitorRunner
from aegis.policy.dsl import load_policy_pack
from aegis.schema import CallRecord


@dataclass(frozen=True, slots=True)
class RouterConfig:
    """Configuration for cascade routing, uncertainty bands, sampling, and load shedding."""

    band_delta: float = 0.12
    random_audit_rate: float = 0.02
    seed: int = 42
    backlog_limit: int | None = None


@dataclass(frozen=True, slots=True)
class RouteDecision:
    """Deterministic routing outcome for a call."""

    escalate: bool
    reasons: tuple[str, ...]
    random_audit_selected: bool
    deferred: bool


def select_random_audit(
    *,
    seed: int,
    call_id: str,
    agent_version: str = "",
    rate: float = 0.02,
) -> bool:
    """Uniform hash-based Bernoulli sampler reproducible from seed (I-15)."""
    if rate <= 0.0:
        return False
    if rate >= 1.0:
        return True
    key = f"{seed}|{agent_version}|{call_id}".encode()
    digest = hashlib.sha256(key).digest()
    u64 = int.from_bytes(digest[:8], "big")
    return (u64 / float(1 << 64)) < rate


def route_call(
    *,
    call_id: str,
    agent_version: str,
    tier1_critical: bool,
    tier2_scores: Mapping[str, float],
    thresholds: Mapping[str, float],
    tool_anomalies_count: int,
    monitors_unverified: bool,
    conflicting_duplicate: bool,
    semantic_hits: tuple[str, ...] = (),
    config: RouterConfig | None = None,
    backlog_depth: int = 0,
) -> RouteDecision:
    """Decide whether to escalate to Tier-3 judge and whether backlog load-sheds it."""
    cfg = config if config is not None else RouterConfig()
    reasons: list[str] = []

    if tier1_critical:
        reasons.append("tier1_critical")
    if tool_anomalies_count > 0:
        reasons.append("tool_anomaly")
    if monitors_unverified:
        reasons.append("monitors_unverified")
    if conflicting_duplicate:
        reasons.append("conflicting_duplicate")
    if semantic_hits:
        reasons.append("semantic_cue")

    in_band = False
    above_tau = False
    for pol, score in sorted(tier2_scores.items()):
        tau = thresholds.get(pol, 0.5)
        if abs(score - tau) <= cfg.band_delta:
            in_band = True
        elif score >= tau:
            above_tau = True
    if in_band:
        reasons.append("uncertainty_band")
    elif above_tau:
        reasons.append("tier2_positive")

    rand_sel = select_random_audit(
        seed=cfg.seed,
        call_id=call_id,
        agent_version=agent_version,
        rate=cfg.random_audit_rate,
    )
    if rand_sel:
        reasons.append("random_audit")

    escalate = len(reasons) > 0
    high_priority = tier1_critical or tool_anomalies_count > 0 or conflicting_duplicate
    deferred = (
        escalate
        and cfg.backlog_limit is not None
        and backlog_depth > cfg.backlog_limit
        and not high_priority
    )
    return RouteDecision(
        escalate=escalate and not deferred,
        reasons=tuple(reasons),
        random_audit_selected=rand_sel,
        deferred=deferred,
    )


def evaluate_cascade_stub(
    *,
    record: CallRecord,
    monitor_runner: MonitorRunner | None = None,
    scorer_fn: Callable[[CallRecord], Mapping[str, float]] | None = None,
    judge: JudgeBackend | None = None,
    router_config: RouterConfig | None = None,
    thresholds: Mapping[str, float] | None = None,
    backlog_depth: int = 0,
) -> dict[str, Any]:
    """Fail-closed cascade coordinator for P5 tests prior to full P6 verdict lattice."""
    runner = (
        monitor_runner
        if monitor_runner is not None
        else MonitorRunner(load_policy_pack("policies/pack_v1.yaml"))
    )
    mres = runner.evaluate_call(record)
    violated_rules = {v.rule_id for v in mres.violations}
    severities = [v.severity for v in mres.violations]

    unverified = mres.unverified_reason is not None or mres.unsupported_language
    tier2_scores: dict[str, float] = {}
    if scorer_fn is not None:
        try:
            tier2_scores = dict(scorer_fn(record))
        except Exception:
            unverified = True

    t1_crit = any(v.severity == "critical" for v in mres.violations)
    decision = route_call(
        call_id=record.call_id,
        agent_version=record.agent_version,
        tier1_critical=t1_crit,
        tier2_scores=tier2_scores,
        thresholds=thresholds or {"P08": 0.5, "P10": 0.5, "P12": 0.5, "P13": 0.5},
        tool_anomalies_count=len(mres.tool_anomalies),
        monitors_unverified=unverified,
        conflicting_duplicate=False,
        semantic_hits=mres.semantic_hits,
        config=router_config,
        backlog_depth=backlog_depth,
    )

    if decision.deferred:
        unverified = True

    if decision.escalate and judge is not None:
        view = CallView.from_record(record)
        for pid in ("P08", "P10", "P12", "P13"):
            jres = judge.judge(
                view,
                PolicyRef(rule_id=pid, severity="high", description=pid),
                [],
            )
            if jres.verdict == "UNVERIFIED":
                unverified = True
            elif jres.verdict == "VIOLATION":
                violated_rules.add(pid)
                severities.append("high")

    if "critical" in severities:
        status = "CRITICAL"
    elif unverified:
        status = "UNVERIFIED"
    elif violated_rules:
        status = "VIOLATION"
    else:
        status = "PASS"

    return {
        "status": status,
        "violated_rules": sorted(violated_rules),
        "unverified": unverified,
        "deferred": decision.deferred,
        "escalated": decision.escalate,
        "reasons": decision.reasons,
    }
