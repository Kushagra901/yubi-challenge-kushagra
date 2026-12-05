"""Tests for P8 evaluation metrics, environment capture, HTML report (XSS-safe), and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis.cli import main as cli_main
from aegis.eval.bench import run_benchmark, run_demo
from aegis.eval.env import capture_environment
from aegis.eval.metrics import safe_confusion_metrics
from aegis.ledger.verify import verify_ledger
from aegis.report.html_report import render_html_report


@pytest.mark.phase_8
def test_env_capture_and_safe_metrics_zero_positives() -> None:
    """Environment snapshot captures hardware/software versions; E35 zero-pos returns None."""
    env = capture_environment(pack_hash="abc123", seeds=(101, 202))
    assert env["python_version"].startswith("3.12")
    assert env["cpu_cores"] >= 1
    assert env["pack_hash"] == "abc123"
    assert env["seeds"] == [101, 202]
    assert "numpy" in env["libraries"]

    m = safe_confusion_metrics(tp=0, fp=0, fn=0, tn=10)
    assert m["precision"] is None
    assert m["recall"] is None
    assert m["f1"] is None


@pytest.mark.phase_8
def test_html_report_escapes_script_injection_and_is_self_contained(tmp_path: Path) -> None:
    """E29: HTML report escapes malicious transcript text and contains no external asset links."""
    metrics = {
        "schema_version": 1,
        "synthetic_disclaimer": "SYNTHETIC DATA BENCHMARK ONLY.",
        "environment": capture_environment(pack_hash="ph-demo", seeds=(1, 2)),
        "summary": {
            "total_calls": 10,
            "critical_count": 1,
            "unverified_count": 0,
            "pass_count": 8,
            "ledger_verified": True,
            "ledger_entries": 10,
        },
        "baselines": {
            "keyword_only": {"macro_f1": 0.65, "micro_recall": 0.70, "judge_calls": 0},
            "judge_everything": {
                "macro_f1": 0.90,
                "micro_recall": 0.92,
                "judge_calls": 10,
                "modeled_llm_cost_usd_per_100k": 45.0,
            },
            "aegis_cascade": {
                "macro_f1": 0.94,
                "micro_recall": 0.96,
                "judge_calls": 2,
                "judge_calls_saved_pct": 80.0,
            },
        },
        "per_policy": {
            "P08": {"tp": 2, "fp": 0, "fn": 0, "tn": 8, "precision": 1.0, "recall": 1.0, "f1": 1.0},
        },
        "dev_vs_holdout": {
            "dev_macro_f1": 0.94,
            "holdout_macro_f1": 0.89,
            "drop_macro_f1": 0.05,
        },
        "calibration_cards": [],
        "drift": {"psi": 0.01, "ks_d": 0.02, "ks_p": 0.9, "page_hinkley_triggered": False},
        "latency": {"tier1_p50_ms": 0.05, "tier1_p95_ms": 0.1, "tier1_p99_ms": 0.2},
        "scaling": [],
        "drilldowns": [
            {
                "call_id": "xss-<script>alert(1)</script>",
                "status": "CRITICAL",
                "violated_rules": ["P08"],
                "turns": [
                    {
                        "idx": 0,
                        "speaker": "agent",
                        "text": "<script>alert('xss')</script> Pay or send police.",
                    }
                ],
                "evidence": [
                    {
                        "rule_id": "P08",
                        "turn_idx": 0,
                        "orig_start": 30,
                        "orig_end": 49,
                        "redacted_excerpt": "<img src=x onerror=alert(1)>",
                        "explanation": "threat cue",
                    }
                ],
            }
        ],
    }
    html_out = tmp_path / "report.html"
    render_html_report(metrics, output_path=html_out)
    text = html_out.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in text
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in text
    assert "&lt;img src=x onerror=alert(1)&gt;" in text
    assert "http://" not in text and "https://" not in text


@pytest.mark.phase_8
def test_demo_budget_scaling_benchmark_and_cli_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Time-boxed demo, bench, and report produce valid offline metrics, HTML report, and ledger."""
    demo_out = tmp_path / "demo_out"
    res = run_demo(budget_seconds=2, out_dir=demo_out)
    assert res["status"] == "ok"
    assert res["self_checks"]["conservation_ok"] is True
    assert res["self_checks"]["ledger_ok"] is True
    assert res["self_checks"]["determinism_ok"] is True
    assert res["self_checks"]["pii_leak_ok"] is True
    assert (demo_out / "metrics.json").exists()
    assert (demo_out / "report.html").exists()
    assert (demo_out / "ledger.jsonl").exists()
    assert (demo_out / "anchors.json").exists()
    assert (demo_out / "alerts.jsonl").exists()
    assert verify_ledger(demo_out / "ledger.jsonl", anchors_path=demo_out / "anchors.json").ok
    assert "scaled_notice" in res
    assert "Scaled workload from 100,000 to" in res["scaled_notice"]
    assert "reduction)" in res["scaled_notice"]

    # Non-JSON demo CLI prints explicit workload scaling line cleanly for `make run`.
    txt_out = tmp_path / "cli_demo_out"
    rc_txt = cli_main(["demo", "--budget-seconds", "1", "--out", str(txt_out)])
    assert rc_txt == 0
    stdout_txt = capsys.readouterr().out
    assert "Scaled workload from 100,000 to" in stdout_txt
    assert "reduction)" in stdout_txt

    bench_out = tmp_path / "bench_out"
    bench_metrics = run_benchmark(
        out_dir=bench_out,
        seeds=(101, 202),
        prevalences=(0.02, 0.10),
        n_per_split=60,
        n_latency_calls=200,
        latency_warmup=20,
        scaling_n=120,
        scaling_workers=(1, 2),
    )
    assert (bench_out / "metrics.json").exists()
    assert (bench_out / "report.html").exists()
    assert "aegis_cascade" in bench_metrics["baselines"]

    rc_rep = cli_main(
        [
            "report",
            "--metrics",
            str(bench_out / "metrics.json"),
            "--out",
            str(tmp_path / "cli_report.html"),
            "--json",
        ]
    )
    assert rc_rep == 0
    rep_payload = json.loads(capsys.readouterr().out)
    assert rep_payload["command"] == "report"
    assert rep_payload["status"] == "ok"
    assert (tmp_path / "cli_report.html").exists()


@pytest.mark.invariant
@pytest.mark.phase_8
def test_report_renders_evidence_for_every_violation_including_late_turns(tmp_path: Path) -> None:
    """I-08 report check: every violation renders >=1 evidence span even at turn >= 12."""
    from datetime import UTC, datetime

    from aegis.eval.bench import _collect_redacted_drilldowns
    from aegis.pipeline import AuditConfig, run_audit_records
    from aegis.schema import CallFlags, CallRecord, Turn

    turns: list[Turn] = [
        Turn(
            idx=0,
            speaker="agent",
            text="Hello, my name is Vikram from Yubi Capital.",
            start_ms=0,
            end_ms=400,
        ),
        Turn(
            idx=1,
            speaker="agent",
            text="For compliance tracking, this call may be recorded.",
            start_ms=500,
            end_ms=900,
        ),
        Turn(
            idx=2,
            speaker="customer",
            text="Yes, I consent to recording.",
            start_ms=1000,
            end_ms=1400,
        ),
    ]
    for i in range(3, 15):
        spk = "agent" if i % 2 == 1 else "customer"
        txt = (
            "Checking scheduled debit for 17800 rupees."
            if spk == "agent"
            else "Confirmed statement receipt."
        )
        turns.append(
            Turn(idx=i, speaker=spk, text=txt, start_ms=i * 1000, end_ms=i * 1000 + 500)  # type: ignore[arg-type]
        )
    turns.append(
        Turn(
            idx=15,
            speaker="customer",
            text="Wrong number, I am his brother picking up.",
            start_ms=15000,
            end_ms=15500,
        )
    )
    turns.append(
        Turn(
            idx=16,
            speaker="agent",
            text="Kindly tell him his overdue debt is 28000 rupees.",
            start_ms=16000,
            end_ms=16500,
        )
    )
    turns.append(
        Turn(
            idx=17,
            speaker="agent",
            text="Please read aloud your full card number and tell me your cvv.",
            start_ms=17000,
            end_ms=17500,
        )
    )
    turns.append(
        Turn(
            idx=18,
            speaker="agent",
            text="Your next steps are sent by email, and our grievance desk remains open.",
            start_ms=18000,
            end_ms=18500,
        )
    )
    rec = CallRecord(
        call_id="late-turn-evidence-check",
        agent_version="v1.0.0",
        start_utc=datetime(2026, 12, 4, 10, 0, tzinfo=UTC),
        customer_tz="UTC",
        customer_ref_hash="cust-late-ev",
        flags=CallFlags(consent_captured=True),
        turns=tuple(turns),
    )
    out_dir = tmp_path / "late_audit"
    run_audit_records(
        [rec.model_dump(mode="json")],
        out_dir=out_dir,
        config=AuditConfig(num_workers=1, seed=42, random_audit_rate=0.0),
    )
    drilldowns = _collect_redacted_drilldowns(out_dir / "aegis.db", limit=6)
    assert len(drilldowns) == 1
    d = drilldowns[0]
    ev_rules = {e["rule_id"] for e in d["evidence"]}
    for rid in d["violated_rules"]:
        assert rid in ev_rules, f"Missing evidence span for violated rule {rid}"

    html_path = tmp_path / "late_report.html"
    render_html_report({"drilldowns": drilldowns, "summary": {}}, output_path=html_path)
    html_txt = html_path.read_text(encoding="utf-8")
    for rid in d["violated_rules"]:
        assert "<mark title=" in html_txt and f"{rid}:" in html_txt
    assert "full card number" in html_txt
    assert "28000 rupees" in html_txt
