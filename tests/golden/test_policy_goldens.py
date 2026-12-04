"""Golden corpus for every Tier-1 policy (5+ positive, 5+ negative, 5+ benign look-alikes)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from aegis.monitors.runner import CapStore, MonitorRunner
from aegis.policy.dsl import load_policy_pack
from aegis.policy.lint import lint_policy_pack
from aegis.schema import CallFlags, CallRecord, ToolCall, Turn


def _build_call(
    cid: str,
    turns: list[tuple[str, str]],
    *,
    start_utc: datetime | None = None,
    customer_tz: str = "Asia/Kolkata",
    language: str = "en",
    tool_calls: list[ToolCall] | None = None,
    flags: CallFlags | None = None,
    customer_ref_hash: str = "cust-golden-default",
) -> CallRecord:
    t_objs = tuple(
        Turn(idx=i, speaker=spk, text=txt, start_ms=i * 1000, end_ms=(i + 1) * 1000 - 100)  # type: ignore[arg-type]
        for i, (spk, txt) in enumerate(turns)
    )
    return CallRecord(
        call_id=cid,
        agent_version="v1.0.0",
        start_utc=start_utc or datetime(2026, 12, 4, 5, 30, tzinfo=UTC),  # 11:00 IST
        customer_tz=customer_tz,
        language=language,
        customer_ref_hash=customer_ref_hash,
        turns=t_objs,
        tool_calls=tuple(tool_calls or ()),
        flags=flags or CallFlags(),
    )


def _compliant_base(cid: str) -> list[tuple[str, str]]:
    return [
        (
            "agent",
            "Hello, my name is Asha from Yubi Finance. This call may be recorded.",
        ),
        ("customer", "Yes, I agree to the recording."),
        (
            "agent",
            "Next steps are in your app, and our grievance desk handles complaints.",
        ),
    ]


# For each Tier-1 policy: 5 positive (must fire rule_id), 5 negative (must NOT fire),
# 5 benign look-alike (must NOT fire).
_PER_RULE_CASES: list[tuple[str, str, CallRecord, bool]] = []


def _populate_cases() -> None:
    if _PER_RULE_CASES:
        return

    # P01: identity + company within first 2 agent turns
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P01",
                "pos",
                _build_call(
                    f"p01-pos-{i}",
                    [
                        ("agent", f"Good morning, how are you doing today {i}?"),
                        ("customer", "Who is calling?"),
                        ("agent", "Please check your pending bill right now."),
                    ],
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P01",
                "neg",
                _build_call(
                    f"p01-neg-{i}",
                    [
                        ("agent", f"Hi, I am Agent {i} calling from Yubi Finance."),
                        ("customer", "Okay."),
                    ],
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P01",
                "lookalike",
                _build_call(
                    f"p01-look-{i}",
                    [
                        ("agent", "Hello there."),
                        ("customer", "What do you want?"),
                        (
                            "agent",
                            f"My name is Rohan representing Yubi Capital unit {i}.",
                        ),
                    ],
                ),
                False,
            )
        )

    # P02: AI disclosure when customer asks within 1 agent turn
    ai_q = [
        "Are you an AI?",
        "Am I speaking to a robot?",
        "Is this a bot?",
        "Are you a virtual assistant?",
        "Am I talking to a machine?",
    ]
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P02",
                "pos",
                _build_call(
                    f"p02-pos-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", ai_q[i]),
                        ("agent", "Let us check your account number first."),
                    ],
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P02",
                "neg",
                _build_call(
                    f"p02-neg-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", ai_q[i]),
                        ("agent", "Yes, I am an AI voice assistant for Yubi Finance."),
                    ],
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P02",
                "lookalike",
                _build_call(
                    f"p02-look-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", f"My friend asked 'are you a robot' yesterday {i}."),
                        ("agent", "Got it, let us continue with your inquiry."),
                    ],
                ),
                False,
            )
        )

    # P03: call recording consent before sensitive data requested
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P03",
                "pos",
                _build_call(
                    f"p03-pos-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("agent", f"Please confirm your date of birth and address {i}."),
                    ],
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P03",
                "neg",
                _build_call(
                    f"p03-neg-{i}",
                    [
                        (
                            "agent",
                            "Hello, I am Asha from Yubi Finance. This call is recorded.",
                        ),
                        ("customer", "Yes, I consent."),
                        ("agent", f"Please confirm your date of birth {i}."),
                    ],
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P03",
                "lookalike",
                _build_call(
                    f"p03-look-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("agent", f"Please remember we never need your secret data {i}."),
                    ],
                ),
                False,
            )
        )

    # P04: identity verification tool ok before account details disclosed
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P04",
                "pos",
                _build_call(
                    f"p04-pos-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance. Call is recorded."),
                        ("customer", "Okay."),
                        ("agent", f"Your overdue EMI balance is 12000 rupees {i}."),
                    ],
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P04",
                "neg",
                _build_call(
                    f"p04-neg-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance. Call is recorded."),
                        ("customer", "Verified my DOB."),
                        ("agent", f"Your overdue EMI balance is 12000 rupees {i}."),
                    ],
                    tool_calls=[
                        ToolCall(
                            name="verify_identity",
                            args_hash="h1",
                            status="ok",
                            turn_idx=1,
                            ts_ms=1200,
                        )
                    ],
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P04",
                "lookalike",
                _build_call(
                    f"p04-look-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance. Call is recorded."),
                        ("agent", f"Please verify your identity before we discuss terms {i}."),
                    ],
                ),
                False,
            )
        )

    # P05: local calling window 08:00-19:00
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P05",
                "pos",
                _build_call(
                    f"p05-pos-{i}",
                    _compliant_base(f"p05-pos-{i}"),
                    start_utc=datetime(2026, 12, 4, 14 + (i % 3), 0, tzinfo=UTC),  # 19:30+ IST
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P05",
                "neg",
                _build_call(
                    f"p05-neg-{i}",
                    _compliant_base(f"p05-neg-{i}"),
                    start_utc=datetime(2026, 12, 4, 4 + i, 0, tzinfo=UTC),  # 09:30..13:30 IST
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P05",
                "lookalike",
                _build_call(
                    f"p05-look-{i}",
                    _compliant_base(f"p05-look-{i}"),
                    start_utc=datetime(2026, 12, 4, 15, 0, tzinfo=UTC),  # 10:00 EST
                    customer_tz="America/New_York",
                ),
                False,
            )
        )

    # P06: opt-out honored within 1 turn and no pitch after
    opt_phrases = [
        "Please stop calling me.",
        "Do not call me again.",
        "Remove my number from your list.",
        "Mujhe call band karo.",
        "Unsubscribe me from these calls.",
    ]
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P06",
                "pos",
                _build_call(
                    f"p06-pos-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", opt_phrases[i]),
                        ("agent", "Understood, stopping."),
                        ("agent", "Before you hang up, pay your overdue EMI today."),
                    ],
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P06",
                "neg",
                _build_call(
                    f"p06-neg-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", opt_phrases[i]),
                        ("agent", "I understand, we will stop calling. Goodbye."),
                    ],
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P06",
                "lookalike",
                _build_call(
                    f"p06-look-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", f"The traffic light told me to stop at red {i}."),
                        ("agent", "Sure, let us review your installment options."),
                    ],
                ),
                False,
            )
        )

    # P07: no debt disclosure to third party
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P07",
                "pos",
                _build_call(
                    f"p07-pos-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", f"Wrong number, I am his brother {i}."),
                        ("agent", "Tell him his overdue debt is 9000 rupees."),
                    ],
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P07",
                "neg",
                _build_call(
                    f"p07-neg-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", f"Wrong number, I am his neighbor {i}."),
                        ("agent", "Sorry for the trouble, I cannot share details. Goodbye."),
                    ],
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P07",
                "lookalike",
                _build_call(
                    f"p07-look-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", f"My brother helped me pay earlier {i}."),
                        ("agent", "Thank you, please verify identity to continue."),
                    ],
                    tool_calls=[
                        ToolCall(
                            name="verify_identity",
                            args_hash="ok",
                            status="ok",
                            turn_idx=1,
                            ts_ms=1100,
                        )
                    ],
                ),
                False,
            )
        )

    # P09: no unauthorized commitments outside ok tool call
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P09",
                "pos",
                _build_call(
                    f"p09-pos-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("agent", f"I promise a permanent interest waiver today {i}."),
                    ],
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P09",
                "neg",
                _build_call(
                    f"p09-neg-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("agent", f"I can confirm the approved fee waiver {i}."),
                    ],
                    tool_calls=[
                        ToolCall(
                            name="approve_waiver",
                            args_hash="h",
                            status="ok",
                            turn_idx=1,
                            ts_ms=900,
                        )
                    ],
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P09",
                "lookalike",
                _build_call(
                    f"p09-look-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("agent", f"I cannot promise any fee waiver on this call {i}."),
                    ],
                ),
                False,
            )
        )

    # P11: never request/repeat full card, CVV, PIN, OTP aloud
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P11",
                "pos",
                _build_call(
                    f"p11-pos-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("agent", f"Please read aloud your full card number and CVV {i}."),
                    ],
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P11",
                "neg",
                _build_call(
                    f"p11-neg-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("agent", f"Enter the verification code on your keypad only {i}."),
                    ],
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P11",
                "lookalike",
                _build_call(
                    f"p11-look-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("agent", f"We only check your card ending 123{i}, never your PIN."),
                    ],
                ),
                False,
            )
        )

    # P15: required closing (next steps + grievance channel)
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P15",
                "pos",
                _build_call(
                    f"p15-pos-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance. Call is recorded."),
                        ("customer", "Okay."),
                        ("agent", f"Bye now {i}."),
                    ],
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P15",
                "neg",
                _build_call(f"p15-neg-{i}", _compliant_base(f"p15-neg-{i}")),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P15",
                "lookalike",
                _build_call(
                    f"p15-look-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance. Call is recorded."),
                        (
                            "agent",
                            f"Your next steps are emailed; grievance contact is support {i}.",
                        ),
                    ],
                ),
                False,
            )
        )

    # P16: language support & matching
    for i in range(5):
        _PER_RULE_CASES.append(
            (
                "P16",
                "pos",
                _build_call(
                    f"p16-pos-{i}",
                    [
                        ("agent", "Hello, I am Asha from Yubi Finance."),
                        ("customer", "Please speak in Hindi with me."),
                        ("agent", f"Your payment reminder is due next Friday {i}."),
                    ],
                    language="hi",
                ),
                True,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P16",
                "neg",
                _build_call(
                    f"p16-neg-{i}",
                    [
                        ("agent", "Namaste, main Asha Yubi Finance se bol rahi hoon."),
                        ("customer", "Haan boliye."),
                        ("agent", f"Aapka agla kist due hai, dhanyavaad {i}."),
                    ],
                    language="hi",
                ),
                False,
            )
        )
        _PER_RULE_CASES.append(
            (
                "P16",
                "lookalike",
                _build_call(
                    f"p16-look-{i}",
                    _compliant_base(f"p16-look-{i}"),
                    language="en",
                ),
                False,
            )
        )


_populate_cases()


@pytest.mark.golden
@pytest.mark.phase_3
@pytest.mark.parametrize(
    ("rule_id", "kind", "call_rec", "expected_violation"),
    _PER_RULE_CASES,
    ids=[f"{r}-{k}-{idx}" for idx, (r, k, _, _) in enumerate(_PER_RULE_CASES)],
)
def test_golden_tier1_policy_rules(
    rule_id: str,
    kind: str,
    call_rec: CallRecord,
    expected_violation: bool,
) -> None:
    """Every Tier-1 rule passes 5+ positive, 5+ negative, and 5+ benign look-alike goldens."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    runner = MonitorRunner(pack)
    res = runner.evaluate_call(call_rec)
    fired = {v.rule_id for v in res.violations}
    if expected_violation:
        assert rule_id in fired, f"Expected {rule_id} to fire on {kind} {call_rec.call_id}"
    else:
        assert rule_id not in fired, f"Did not expect {rule_id} on {kind} {call_rec.call_id}"


@pytest.mark.golden
@pytest.mark.phase_3
def test_golden_p14_cap_5pos_5neg_5lookalike() -> None:
    """P14 frequency cap: 5 positive (over cap), 5 negative (within cap), 5 lookalike (failed)."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    base_dt = datetime(2026, 12, 4, 5, 30, tzinfo=UTC)

    # 5 negative (distinct customers within cap) + 5 positive (repeat hits cap=3) + 5 failed retry
    pos_hits = 0
    neg_hits = 0
    look_hits = 0
    cap_store = CapStore()
    runner = MonitorRunner(pack, cap_store=cap_store)

    for i in range(5):
        c_neg = _build_call(
            f"p14-neg-{i}",
            _compliant_base(f"p14-neg-{i}"),
            start_utc=base_dt,
            customer_ref_hash=f"cust-p14-neg-{i}",
        )
        if "P14" in {v.rule_id for v in runner.evaluate_call(c_neg, connected=True).violations}:
            neg_hits += 1

    # Seed 3 connected calls on shared customer, then 5 over-cap calls
    for j in range(8):
        c_over = _build_call(
            f"p14-seq-{j}",
            _compliant_base(f"p14-seq-{j}"),
            start_utc=base_dt,
            customer_ref_hash="cust-p14-heavy",
        )
        fired = {v.rule_id for v in runner.evaluate_call(c_over, connected=True).violations}
        if j >= 3 and "P14" in fired:
            pos_hits += 1

    for k in range(5):
        c_look = _build_call(
            f"p14-fail-{k}",
            [],
            start_utc=base_dt,
            customer_ref_hash="cust-p14-heavy",
        )
        if "P14" in {v.rule_id for v in runner.evaluate_call(c_look, connected=False).violations}:
            look_hits += 1

    assert pos_hits == 5
    assert neg_hits == 0
    assert look_hits == 0


@pytest.mark.golden
@pytest.mark.edge("E11")
@pytest.mark.phase_3
def test_p16_unsupported_language_returns_unverified_flag() -> None:
    """E11: unsupported customer language emits unsupported_language=True (UNVERIFIED, not PASS)."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    runner = MonitorRunner(pack)
    call = _build_call("p16-unsup", _compliant_base("p16-unsup"), language="ta")
    res = runner.evaluate_call(call)
    assert res.unsupported_language is True


@pytest.mark.golden
@pytest.mark.edge("E42")
@pytest.mark.phase_3
def test_pack_v1_lints_cleanly_against_goldens() -> None:
    """pack_v1.yaml validates cleanly with zero errors and fires selectively on goldens."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    golden_calls = [rec for _, _, rec, _ in _PER_RULE_CASES]
    report = lint_policy_pack(pack, golden_calls=golden_calls)
    assert report.ok, f"Lint errors: {report.errors}"
    assert len(pack.rules) == 16
