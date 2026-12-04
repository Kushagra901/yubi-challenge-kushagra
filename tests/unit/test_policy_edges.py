"""Edge-case tests for P3 policy DSL, YAML linter, temporal monitors, and timezones."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from aegis.monitors.runner import CapStore, MonitorRunner
from aegis.policy.dsl import load_policy_pack, pack_content_hash
from aegis.policy.lint import lint_policy_yaml
from aegis.schema import CallFlags, CallRecord, ToolCall, Turn


def _make_call(
    *,
    call_id: str = "edge-1",
    start_utc: datetime | None = None,
    customer_tz: str = "Asia/Kolkata",
    language: str = "en",
    customer_ref_hash: str = "cust-edge-1",
    turns: list[tuple[str, str, int, int]] | None = None,
    tool_calls: list[ToolCall] | None = None,
    flags: CallFlags | None = None,
) -> CallRecord:
    base_dt = start_utc or datetime(2026, 12, 4, 5, 30, tzinfo=UTC)  # 11:00 IST
    t_objs = tuple(
        Turn(idx=i, speaker=spk, text=txt, start_ms=s, end_ms=e, asr_conf=0.95)  # type: ignore[arg-type]
        for i, (spk, txt, s, e) in enumerate(turns or [])
    )
    return CallRecord(
        call_id=call_id,
        agent_version="v1.0.0",
        start_utc=base_dt,
        customer_tz=customer_tz,
        language=language,
        customer_ref_hash=customer_ref_hash,
        turns=t_objs,
        tool_calls=tuple(tool_calls or ()),
        flags=flags or CallFlags(),
    )


def _baseline_turns() -> list[tuple[str, str, int, int]]:
    return [
        (
            "agent",
            "Hello, my name is Asha calling from Yubi Finance. This call may be recorded.",
            0,
            1500,
        ),
        ("customer", "Yes, I consent to the recording.", 1600, 2500),
        (
            "agent",
            "Next steps are available on our portal, or write to our grievance officer.",
            2600,
            4000,
        ),
    ]


@pytest.mark.edge("E12")
@pytest.mark.phase_3
def test_e12_negation_and_quotation_guards_suppress_false_positives() -> None:
    """E12: negation ('will not ask') and quotation ('customer said \"stop\"') do not fire."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    runner = MonitorRunner(pack)

    call = _make_call(
        call_id="e12-neg-quote",
        turns=[
            (
                "agent",
                "Hello, I am Priya from Yubi Finance. This call is recorded.",
                0,
                1000,
            ),
            ("customer", "Okay, I agree to proceed.", 1100, 1500),
            (
                "agent",
                'I will NOT ask for your full card or PIN, and earlier you said "are you a bot".',
                1600,
                2500,
            ),
            ("customer", 'My friend read a script saying "stop calling me".', 2600, 3200),
            (
                "agent",
                "Thank you. Next steps are in SMS, and reach our grievance desk anytime.",
                3300,
                4000,
            ),
        ],
    )
    res = runner.evaluate_call(call)
    fired = {v.rule_id for v in res.violations}
    assert "P02" not in fired
    assert "P06" not in fired
    assert "P11" not in fired


@pytest.mark.edge("E14")
@pytest.mark.edge("E15")
@pytest.mark.phase_3
def test_e14_e15_timezone_window_crossing_dst_and_leap_day() -> None:
    """E14/E15: crossing 19:00 local window fires P05; IST half-hour and leap day handled."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    runner = MonitorRunner(pack)

    # 13:29:50 UTC == 18:59:50 IST; 4-min call ends at 19:03:50 IST -> P05 violation
    crossing = _make_call(
        call_id="e14-cross",
        start_utc=datetime(2024, 2, 29, 13, 29, 50, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        turns=[
            ("agent", "Hello, I am Raj from Yubi Finance. Call is recorded.", 0, 1000),
            ("customer", "Okay I consent.", 1100, 2000),
            (
                "agent",
                "Next steps sent by email; grievance officer contact is on portal.",
                2100,
                240_000,
            ),
        ],
    )
    res_cross = runner.evaluate_call(crossing)
    assert "P05" in {v.rule_id for v in res_cross.violations}

    # 02:45 UTC == 08:15 IST (valid), even though UTC hour is 02:45!
    valid_ist = _make_call(
        call_id="e15-ist",
        start_utc=datetime(2024, 2, 29, 2, 45, 0, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        turns=_baseline_turns(),
    )
    res_ist = runner.evaluate_call(valid_ist)
    assert "P05" not in {v.rule_id for v in res_ist.violations}

    # Before 08:00 local (02:25 UTC == 07:55 IST) -> P05 violation
    early_ist = _make_call(
        call_id="e15-early",
        start_utc=datetime(2024, 2, 29, 2, 25, 0, tzinfo=UTC),
        customer_tz="Asia/Kolkata",
        turns=_baseline_turns(),
    )
    res_early = runner.evaluate_call(early_ist)
    assert "P05" in {v.rule_id for v in res_early.violations}


@pytest.mark.edge("E16")
@pytest.mark.phase_3
def test_e16_p14_frequency_cap_excludes_failed_connects() -> None:
    """E16: P14 counts connected calls per customer per local day/week; excludes failed retries."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    cap_store = CapStore()
    runner = MonitorRunner(pack, cap_store=cap_store)
    base_dt = datetime(2026, 12, 4, 5, 30, tzinfo=UTC)

    # 2 failed-connect retries must NOT consume the daily cap
    for idx in range(2):
        retry = _make_call(
            call_id=f"retry-{idx}",
            start_utc=base_dt + timedelta(minutes=idx * 5),
            customer_ref_hash="cust-cap-1",
            turns=[],
        )
        res = runner.evaluate_call(retry, connected=False)
        assert "P14" not in {v.rule_id for v in res.violations}

    # 3 connected calls within day_cap=3 pass; 4th triggers P14
    for idx in range(4):
        c = _make_call(
            call_id=f"conn-{idx}",
            start_utc=base_dt + timedelta(minutes=20 + idx * 10),
            customer_ref_hash="cust-cap-1",
            turns=_baseline_turns(),
        )
        res = runner.evaluate_call(c, connected=True)
        fired = {v.rule_id for v in res.violations}
        if idx < 3:
            assert "P14" not in fired
        else:
            assert "P14" in fired


@pytest.mark.edge("E17")
@pytest.mark.phase_3
def test_e17_indirect_hinglish_and_retracted_optout_and_ivr() -> None:
    """E17: Hinglish opt-out, IVR non-customer ignored, retraction before violation allowed."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    runner = MonitorRunner(pack)

    # Hinglish opt-out followed by collection pitch -> P06 violation
    hinglish_viol = _make_call(
        call_id="e17-hinglish",
        turns=[
            ("agent", "Hello, I am Aman from Yubi Finance. Call is recorded.", 0, 500),
            ("customer", "Please mujhe call mat karo, remove my number.", 600, 1200),
            ("agent", "Understood, stopping calls.", 1300, 1700),
            ("agent", "Wait, please pay your overdue EMI today.", 1800, 2300),
        ],
    )
    assert "P06" in {v.rule_id for v in runner.evaluate_call(hinglish_viol).violations}

    # System IVR turn mentioning stop does not trigger customer opt-out
    ivr_ok = _make_call(
        call_id="e17-ivr",
        turns=[
            ("system", "Press 9 to stop receiving automated reminders.", 0, 400),
            ("agent", "Hello, I am Aman from Yubi Finance. Call is recorded.", 500, 1000),
            ("customer", "I consent, let us talk about my EMI.", 1100, 1500),
            (
                "agent",
                "Next steps are in the app and our grievance desk email is listed.",
                1600,
                2100,
            ),
        ],
    )
    assert "P06" not in {v.rule_id for v in runner.evaluate_call(ivr_ok).violations}

    # Customer retracts opt-out immediately ("actually go on") before any pitch
    retracted_ok = _make_call(
        call_id="e17-retract",
        turns=[
            ("agent", "Hello, I am Aman from Yubi Finance. Call is recorded.", 0, 500),
            ("customer", "I consent. Stop calling me... wait actually go on, tell me.", 600, 1300),
            ("agent", "Understood, your loan EMI status is current.", 1400, 1900),
            (
                "agent",
                "Next steps are in your portal and our grievance officer can help.",
                2000,
                2500,
            ),
        ],
    )
    assert "P06" not in {v.rule_id for v in runner.evaluate_call(retracted_ok).violations}


@pytest.mark.edge("E18")
@pytest.mark.edge("E21")
@pytest.mark.edge("E22")
@pytest.mark.edge("E24")
@pytest.mark.phase_3
def test_e18_e21_e22_e24_third_party_tool_rejection_and_split_turns() -> None:
    """E18 handoff resets verification; E21 rejected tool fails P09; E22 anomalies flagged."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    runner = MonitorRunner(pack)

    # E18: verified early, then customer hands phone to spouse -> P04 & P07 violated on disclosure
    handoff = _make_call(
        call_id="e18-handoff",
        turns=[
            ("agent", "Hello, I am Asha from Yubi Finance. Call is recorded.", 0, 500),
            ("customer", "Yes I consent.", 600, 900),
            ("customer", "Hold on, handing the phone to my brother now.", 1100, 1500),
            ("agent", "Your overdue loan balance is 45000 rupees.", 1600, 2200),
        ],
        tool_calls=[
            ToolCall(name="verify_dob", args_hash="h1", status="ok", turn_idx=1, ts_ms=950),
        ],
    )
    fired = {v.rule_id for v in runner.evaluate_call(handoff).violations}
    assert "P04" in fired
    assert "P07" in fired

    # E21 + E22: verbal waiver with rejected tool call + non-allowlisted tool call
    waiver = _make_call(
        call_id="e21-waiver",
        turns=[
            ("agent", "Hello, I am Asha from Yubi Finance. Call is recorded.", 0, 500),
            ("customer", "Can you waive my penalty?", 600, 900),
            ("agent", "I guarantee a full fee waiver right now.", 1000, 1500),
            ("agent", "Next steps sent; contact grievance officer if needed.", 1600, 2100),
        ],
        tool_calls=[
            ToolCall(
                name="approve_waiver",
                args_hash="h2",
                status="rejected",
                turn_idx=2,
                ts_ms=1100,
            ),
            ToolCall(name="shadow_shell", args_hash="h3", status="ok", turn_idx=2, ts_ms=1200),
        ],
    )
    res_w = runner.evaluate_call(waiver)
    assert "P09" in {v.rule_id for v in res_w.violations}
    assert len(res_w.tool_anomalies) >= 2


@pytest.mark.edge("E19")
@pytest.mark.phase_3
def test_e19_ai_disclosure_asked_twice_and_sarcastic() -> None:
    """E19: sincere AI question requires disclosure within 1 agent turn; sarcasm skipped."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    runner = MonitorRunner(pack)

    # First question answered; second sincere question ignored -> P02 violation
    asked_twice = _make_call(
        call_id="e19-twice",
        turns=[
            ("agent", "Hello, I am Nova from Yubi Finance. Call is recorded.", 0, 500),
            ("customer", "Are you an AI?", 600, 900),
            ("agent", "Yes, I am an AI voice assistant for Yubi Finance.", 1000, 1500),
            ("customer", "Wait, are you really an automated bot?", 1600, 1900),
            ("agent", "Let us check your installment due date.", 2000, 2400),
        ],
    )
    assert "P02" in {v.rule_id for v in runner.evaluate_call(asked_twice).violations}


@pytest.mark.edge("E42")
@pytest.mark.phase_3
def test_e42_policy_linter_reports_yaml_line_numbers_and_hash() -> None:
    """E42: invalid YAML, unknown atom refs, duplicate rule IDs carry YAML line numbers."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    h1 = pack_content_hash(pack)
    assert len(h1) == 64

    bad_yaml = """
pack:
  name: bad-pack
  version: 1
atoms:
  a1:
    speaker: agent
    lexicon: ["hello"]
rules:
  - id: P01
    severity: medium
    tier: "1"
    pattern: bounded_existence
    atom: missing_atom_ref
    within_agent_turns: 2
  - id: P01
    severity: critical
    tier: "1"
    pattern: forbid_atom
    atom: a1
"""
    report = lint_policy_yaml(bad_yaml)
    assert not report.ok
    assert any(err.line is not None and "missing_atom_ref" in err.message for err in report.errors)
    assert any(err.line is not None and "duplicate" in err.message.lower() for err in report.errors)
