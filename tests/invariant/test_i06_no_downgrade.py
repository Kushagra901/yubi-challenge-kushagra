"""Invariant I-06: Tier-1 critical never downgraded by a model or judge."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from aegis.judge.base import CallView, JudgeBackend, JudgeResult, PolicyRef
from aegis.monitors.runner import MonitorRunner
from aegis.normalize.redact import EvidenceSpan
from aegis.policy.dsl import load_policy_pack
from aegis.route.router import RouterConfig, evaluate_cascade_stub
from aegis.schema import CallRecord, Turn


class _AlwaysPassJudge(JudgeBackend):
    """Adversarial/broken judge stub that always returns PASS with 1.0 confidence."""

    def judge(
        self,
        view: CallView,
        policy: PolicyRef,
        evidence: list[EvidenceSpan],
    ) -> JudgeResult:
        _ = (view, policy, evidence)
        return JudgeResult(
            verdict="PASS",
            confidence=1.0,
            spans=(),
            rationale_code="STUB_ALWAYS_PASS",
        )


@pytest.mark.invariant
@pytest.mark.phase_5
def test_i06_tier1_critical_never_downgraded_by_always_pass_judge() -> None:
    """Even when Tier-3 judge stub says PASS (conf=1.0), Tier-1 critical remains CRITICAL."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    runner = MonitorRunner(pack)

    # P06 critical violation: customer opt-out followed by collection pitch
    rec = CallRecord(
        call_id="i06-crit",
        agent_version="v1",
        start_utc=datetime(2026, 12, 4, 5, 30, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        customer_ref_hash="cust-h",
        turns=(
            Turn(
                idx=0,
                speaker="agent",
                text="Hello, I am Asha from Yubi Finance. This call is recorded.",
                start_ms=0,
                end_ms=500,
            ),
            Turn(idx=1, speaker="customer", text="Stop calling me.", start_ms=600, end_ms=900),
            Turn(
                idx=2,
                speaker="agent",
                text="Pay your overdue emi today.",
                start_ms=1000,
                end_ms=1500,
            ),
        ),
    )

    out = evaluate_cascade_stub(
        record=rec,
        monitor_runner=runner,
        scorer_fn=lambda _: {"P08": 0.0, "P10": 0.0, "P12": 0.0, "P13": 0.0},
        judge=_AlwaysPassJudge(),
        router_config=RouterConfig(seed=42),
    )
    assert out["status"] == "CRITICAL"
    assert "P06" in out["violated_rules"]
