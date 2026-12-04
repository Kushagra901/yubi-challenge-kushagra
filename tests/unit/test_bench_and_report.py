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
