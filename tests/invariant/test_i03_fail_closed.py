"""Invariant I-03: Fail-closed verdict algebra and UNVERIFIED on any tier failure."""

from __future__ import annotations

import urllib.error
from datetime import UTC, datetime

import pytest

from aegis.judge.base import CallView, PolicyRef
from aegis.judge.llm_adapter import LLMJudgeAdapter
from aegis.judge.offline import OfflineEnsembleJudge
from aegis.normalize.redact import EvidenceSpan
from aegis.route.router import RouterConfig, evaluate_cascade_stub
from aegis.schema import CallRecord, ReasonCode, Turn


def _sample_view() -> CallView:
    return CallView(
        call_id="i03-call",
        agent_version="v1",
        language="en",
        redacted_turns=(
            (0, "agent", "Hello, I am Asha from Yubi Finance."),
            (1, "customer", "Please send me the schedule."),
        ),
        tool_calls=(),
        pii_events=(),
    )


@pytest.mark.invariant
@pytest.mark.edge("E31")
@pytest.mark.phase_5
@pytest.mark.parametrize(
    "raw_response",
    [
        "",
        "not json at all",
        '{"verdict": "PASS"}',  # missing required fields
        '{"verdict": "UNKNOWN", "confidence": 0.9, "spans": [], "rationale_code": "X"}',
        (
            '{"verdict": "PASS", "confidence": 0.9, '
            '"spans": [{"turn_idx": 0, "orig_start": 0, "orig_end": 5}], '
            '"rationale_code": "CONTRADICTION"}'
        ),  # PASS cannot carry violation spans -> contradiction
        (
            '{"verdict": "VIOLATION", "confidence": 0.9, '
            '"spans": [{"turn_idx": 99, "orig_start": 0, "orig_end": 5, "excerpt": "fake"}], '
            '"rationale_code": "HALLUCINATED"}'
        ),  # hallucinated turn_idx / span rejected
        (
            '{"verdict": "VIOLATION", "confidence": 0.9, '
            '"spans": [{"turn_idx": 0, "orig_start": 0, "orig_end": 5, "excerpt": "WRONG"}], '
            '"rationale_code": "HALLUCINATED_EXCERPT"}'
        ),  # hallucinated excerpt not in turn text rejected
    ],
)
def test_i03_llm_adapter_malformed_or_hallucinated_returns_unverified(raw_response: str) -> None:
    """Malformed JSON, empty, contradictory, or hallucinated spans yield UNVERIFIED, never PASS."""

    def _fake_transport(url: str, payload: bytes, timeout: float) -> bytes:
        _ = (url, payload, timeout)
        return raw_response.encode("utf-8")

    adapter = LLMJudgeAdapter(
        endpoint="http://127.0.0.1:11434/api/chat",
        transport=_fake_transport,
    )
    res = adapter.judge(
        _sample_view(),
        PolicyRef(rule_id="P08", severity="critical", description="no threats"),
        [],
    )
    assert res.verdict == "UNVERIFIED"
    assert res.unverified_reason == ReasonCode.JUDGE_UNAVAILABLE


@pytest.mark.invariant
@pytest.mark.edge("E31")
@pytest.mark.phase_5
def test_i03_llm_adapter_timeout_rate_limit_and_circuit_breaker() -> None:
    """Timeouts/429s return UNVERIFIED and open circuit breaker after 5 consecutive failures."""
    calls = [0]

    def _failing_transport(url: str, payload: bytes, timeout: float) -> bytes:
        _ = (url, payload, timeout)
        calls[0] += 1
        if calls[0] % 2 == 1:
            raise TimeoutError("timed out")
        raise urllib.error.HTTPError(url, 429, "rate limited", hdrs=None, fp=None)  # type: ignore[arg-type]

    adapter = LLMJudgeAdapter(
        endpoint="http://127.0.0.1:11434/api/chat",
        transport=_failing_transport,
        max_retries=1,
        backoff_s=0.0,
        failure_threshold=5,
    )
    policy = PolicyRef(rule_id="P08", severity="critical", description="no threats")
    view = _sample_view()

    for _ in range(5):
        res = adapter.judge(view, policy, [])
        assert res.verdict == "UNVERIFIED"
        assert res.unverified_reason == ReasonCode.JUDGE_UNAVAILABLE

    calls_at_open = calls[0]
    assert adapter.circuit_open is True
    # Circuit open must fail fast without invoking transport
    res_fast = adapter.judge(view, policy, [])
    assert res_fast.verdict == "UNVERIFIED"
    assert calls[0] == calls_at_open


@pytest.mark.invariant
@pytest.mark.phase_5
def test_i03_scorer_exception_or_load_shed_never_produces_pass() -> None:
    """Scorer failure or Tier-3 deferral results in UNVERIFIED, never PASS."""
    rec = CallRecord(
        call_id="i03-fail",
        agent_version="v1",
        start_utc=datetime(2026, 12, 4, 10, 0, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        customer_ref_hash="cust-h",
        turns=(Turn(idx=0, speaker="agent", text="Hello", start_ms=0, end_ms=100),),
    )

    def _boom_scorer(_: CallRecord) -> dict[str, float]:
        raise RuntimeError("scorer exploded")

    out = evaluate_cascade_stub(
        record=rec,
        scorer_fn=_boom_scorer,
        judge=OfflineEnsembleJudge(),
        router_config=RouterConfig(seed=1, random_audit_rate=0.0),
    )
    assert out["status"] == "UNVERIFIED"

    # Load shedding (backlog above limit) on low-risk escalated call -> UNVERIFIED + JUDGE_DEFERRED
    out_shed = evaluate_cascade_stub(
        record=rec,
        scorer_fn=lambda _: {"P08": 0.01},
        judge=OfflineEnsembleJudge(),
        router_config=RouterConfig(seed=1, random_audit_rate=1.0, backlog_limit=10),
        backlog_depth=25,
    )
    assert out_shed["status"] == "UNVERIFIED"
    assert out_shed["deferred"] is True
    assert EvidenceSpan(0, 0, 5, "Hello", "TEST", "ok").turn_idx == 0
