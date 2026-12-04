"""Targeted unit tests for core error, tamper, boundary, and calibration branches."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from aegis.automata.regex_parser import PolicyError, parse_regex
from aegis.calibrate.stats import (
    bootstrap_ci,
    brier_score,
    clopper_pearson_ci,
    cohens_kappa,
    expected_calibration_error,
    page_hinkley_drift,
    psi,
    safe_precision_recall_f1,
    two_sample_ks,
    wilson_ci,
)
from aegis.ingest.hashing import canonical_json
from aegis.judge.base import JudgeResult
from aegis.ledger.chain import SQLiteLedger, sign_override
from aegis.ledger.verify import _find_pack_by_hash, replay_call, verify_ledger
from aegis.monitors.runner import MonitorRunResult, RuleViolation, ToolAnomaly
from aegis.normalize.redact import EvidenceSpan
from aegis.policy.dsl import load_policy_pack, pack_content_hash
from aegis.route.router import RouteDecision
from aegis.schema import ReasonCode
from aegis.verdict.lattice import Severity, aggregate_verdict, parse_severity, to_micros


@pytest.mark.phase_7
def test_lattice_fail_closed_and_tier_merge_branches() -> None:
    """Exercise all VerdictState fail-closed error flags, merges, and invalid helpers."""
    with pytest.raises(ValueError, match="unknown severity"):
        parse_severity("EXTREME")
    assert to_micros(float("nan")) == 0
    assert to_micros(1.7) == 1_000_000

    pack = load_policy_pack("policies/pack_v1.yaml")
    ph = pack_content_hash(pack)
    mon_err = MonitorRunResult(
        violations=(
            RuleViolation(
                rule_id="P08",
                severity="critical",
                tier="1",
                description="no threats",
                evidence=(
                    EvidenceSpan(
                        turn_idx=0,
                        orig_start=0,
                        orig_end=5,
                        redacted_excerpt="bad",
                        rule_id="P08",
                        explanation="t1",
                    ),
                ),
            ),
        ),
        tool_anomalies=(
            ToolAnomaly(
                kind="status_error", tool_name="verify_otp", turn_idx=0, detail="err"
            ),
        ),
        unsupported_language=True,
        unverified_reason=ReasonCode.TZ_INVALID,
        semantic_hits=(),
        tokens_processed=5,
    )
    decision_deferred = RouteDecision(
        escalate=True,
        reasons=("tier1_critical",),
        random_audit_selected=False,
        deferred=True,
    )
    body = aggregate_verdict(
        call_key="ck-err",
        call_id="c-err",
        agent_version="v1",
        customer_ref_hash="h",
        pack=pack,
        pack_hash=ph,
        monitor_result=mon_err,
        tier2_scores={},
        tier2_error=True,
        route_decision=decision_deferred,
        judge_results={
            "P08": JudgeResult("VIOLATION", 0.9, (), "J_P08"),
            "P10": JudgeResult("UNVERIFIED", 0.0, (), "ERR", ReasonCode.JUDGE_UNAVAILABLE),
        },
        conflicting_duplicate=True,
        calibration_card_id="cal",
        thresholds={"P08": 0.5},
    )
    assert body["status"] == "CRITICAL"  # I-06 critical preserved even alongside errors
    assert body["unverified"] is True
    assert {
        "monitor:TZ_INVALID",
        "unsupported_language",
        "tier2_error",
        "tier3_deferred",
        "conflicting_duplicate",
        "judge:JUDGE_UNAVAILABLE",
    }.issubset(set(body["unverified_reasons"]))
    p08_v = next(v for v in body["violations"] if v["rule_id"] == "P08")
    assert p08_v["source_tier"] == "tier1+3"

    # Non-critical escalated call missing Tier-3 result fails closed to UNVERIFIED
    body_miss = aggregate_verdict(
        call_key="ck-miss",
        call_id="c-miss",
        agent_version="v1",
        customer_ref_hash="h",
        pack=pack,
        pack_hash=ph,
        monitor_result=MonitorRunResult((), (), False, None, (), 2),
        tier2_scores={},
        tier2_error=False,
        route_decision=RouteDecision(True, ("random_audit",), True, False),
        judge_results={},
        conflicting_duplicate=False,
        calibration_card_id="cal",
        thresholds={},
    )
    assert body_miss["status"] == "UNVERIFIED"
    assert "missing_tier3" in body_miss["unverified_reasons"]
    assert Severity.CRITICAL.name == "CRITICAL"


@pytest.mark.phase_7
def test_ledger_chain_and_verify_error_paths(tmp_path: Path) -> None:
    """Exercise tamper/corruption/missing checks across verify_ledger, chain, and replay_call."""
    assert verify_ledger(tmp_path / "does_not_exist.jsonl").ok is False

    db_path = tmp_path / "errs.db"
    ledger = SQLiteLedger(db_path)
    body_1 = {"call_key": "ck-1", "pack_hash": "ph-1"}
    h1 = ledger.append_entry(
        partition=0, kind="verdict", call_key="ck-1", pack_hash="ph-1", body=body_1
    )
    # Idempotent verdict re-append returns exact existing hash
    assert (
        ledger.append_entry(
            partition=0, kind="verdict", call_key="ck-1", pack_hash="ph-1", body=body_1
        )
        == h1
    )
    with pytest.raises(ValueError, match="invalid override severity"):
        ledger.append_override(
            call_key="ck-1",
            pack_hash="ph-1",
            reviewer_id="rev",
            new_severity="BOGUS",
            reason="nope",
            signature="abc",
        )
    sig = sign_override(
        call_key="c", pack_hash="p", reviewer_id="r", new_severity="LOW", reason="ok"
    )
    assert len(sig) == 64

    jsonl_p, anc_p = ledger.export_jsonl_and_anchors(tmp_path / "exp")
    assert verify_ledger(jsonl_p, anchors_path=anc_p).ok is True

    # Missing trailing newline -> fail closed
    no_nl = tmp_path / "exp" / "no_nl.jsonl"
    no_nl.write_bytes(jsonl_p.read_bytes().rstrip(b"\n"))
    assert verify_ledger(no_nl, anchors_path=anc_p).ok is False

    # Non-canonical spacing -> fail closed
    bad_space = tmp_path / "exp" / "space.jsonl"
    row_obj = json.loads(jsonl_p.read_text(encoding="utf-8").splitlines()[0])
    bad_space.write_text(json.dumps(row_obj, indent=None) + "\n", encoding="utf-8")
    assert verify_ledger(bad_space, anchors_path=anc_p).ok is False

    # Corrupt SQLite body_json (non-dict) -> fail closed
    bad_db = tmp_path / "bad_body.db"
    SQLiteLedger(bad_db).append_entry(
        partition=0, kind="verdict", call_key="k", pack_hash="p", body={"call_key": "k"}
    )
    with sqlite3.connect(str(bad_db)) as conn:
        conn.execute("DROP TRIGGER trg_ledger_no_update")
        conn.execute("UPDATE ledger SET body_json = '[1,2,3]' WHERE seq = 1")
        conn.commit()
    assert verify_ledger(bad_db).ok is False

    # Corrupt anchors file -> fail closed
    bad_anc = tmp_path / "bad_anchors.json"
    bad_anc.write_text("{not json", encoding="utf-8")
    assert verify_ledger(jsonl_p, anchors_path=bad_anc).ok is False

    with pytest.raises(FileNotFoundError):
        _find_pack_by_hash("missing-hash", "policies")
    with pytest.raises(LookupError):
        replay_call(
            db_path=db_path,
            call_id="missing-call",
            pack_hash=pack_content_hash(load_policy_pack("policies/pack_v1.yaml")),
        )
    assert canonical_json({"a": 1}) == '{"a":1}'


@pytest.mark.phase_7
def test_stats_and_regex_parser_edge_branches() -> None:
    """Cover empty/boundary statistical helpers and malformed regex AST errors."""
    assert clopper_pearson_ci(0, 0) is None
    assert clopper_pearson_ci(0, 10) is not None
    assert clopper_pearson_ci(10, 10) is not None
    assert wilson_ci(0, 0) is None
    assert bootstrap_ci([]) is None
    assert cohens_kappa([1, 1], [1, 1]) is None
    assert brier_score([], []) is None
    assert expected_calibration_error([], []) is None
    assert psi([], [0.1]) == 0.0
    assert psi([0.5, 0.5], [0.5, 0.5]) == 0.0
    assert two_sample_ks([], [0.1]) == (0.0, 1.0)
    assert two_sample_ks([0.5], [0.5]) == (0.0, 1.0)
    assert page_hinkley_drift([]) == (False, None)
    assert page_hinkley_drift([0.1, 0.1, 0.9, 0.9, 0.9], threshold=0.2)[0] is True
    assert safe_precision_recall_f1(0, 0, 0) == {"precision": None, "recall": None, "f1": None}

    for bad_pat in (
        "(abc",
        r"\k<ref>",
        r"\1",
        "(?=foo)",
        "a{51}",
        "a{5,2}",
        "a{1,2",
        "[z-a]",
        "*",
        "[abc",
        "a^b",
    ):
        with pytest.raises(PolicyError):
            parse_regex(bad_pat)
    assert parse_regex("") is not None
    assert parse_regex("a(?:b|[0-9\\-]|.)") is not None
