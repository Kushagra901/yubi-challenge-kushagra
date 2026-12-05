"""Benchmark runner, calibration/drift evaluation, and time-boxed demo orchestrator (P8)."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import time
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any

import numpy as np

from aegis.calibrate.conformal import CalibrationTooSmall, calibrate_conformal
from aegis.calibrate.stats import page_hinkley_drift, psi, two_sample_ks
from aegis.eval.env import capture_environment
from aegis.eval.holdout_loader import generate_holdout_dataset
from aegis.eval.metrics import (
    ALL_POLICY_IDS,
    compare_three_systems,
    evaluate_aegis_cascade,
    summarize_bootstrap,
)
from aegis.gen.generator import generate_dataset, generate_mutation_report
from aegis.judge.offline import OfflineEnsembleJudge
from aegis.ledger.chain import SQLiteLedger
from aegis.ledger.verify import verify_ledger
from aegis.monitors.runner import CapStore, MonitorRunner
from aegis.pipeline import AuditConfig, reaudit_database, run_audit_records
from aegis.policy.dsl import PolicyPack, load_policy_pack, pack_content_hash
from aegis.queue.sqlite_queue import SQLiteQueue
from aegis.report.html_report import render_html_report
from aegis.route.router import RouterConfig, route_call
from aegis.score.logreg import Tier2Scorer


def _resolve_writable_out_dir(out_dir: str | Path) -> Path:
    requested = Path(out_dir)
    try:
        requested.mkdir(parents=True, exist_ok=True)
        probe = requested / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return requested
    except OSError:
        if str(out_dir) == "out":
            fallback = Path(tempfile.gettempdir()) / "aegis_demo_out"
            fallback.mkdir(parents=True, exist_ok=True)
            return fallback
        raise


def _fit_calibration_cards(
    *,
    pack_hash: str,
    scorer: Tier2Scorer,
    cal_seed: int,
    test_seed: int,
    n_cal: int,
    alpha: float,
    stale: bool,
) -> tuple[list[dict[str, Any]], dict[str, float]]:
    cal_calls = generate_dataset(seed=cal_seed, n=n_cal, prevalence=0.40, split="calibration")
    test_calls = generate_dataset(seed=test_seed, n=n_cal, prevalence=0.40, split="test")
    cards: list[dict[str, Any]] = []
    thresholds: dict[str, float] = {"P08": 0.5, "P10": 0.5, "P12": 0.5, "P13": 0.5}
    for pol in ("P08", "P10", "P12", "P13"):
        c_pos = [
            scorer.score_call(gc.record)[pol]
            for gc in cal_calls
            if pol in gc.violated_policies()
        ]
        t_pos = [
            scorer.score_call(gc.record)[pol]
            for gc in test_calls
            if pol in gc.violated_policies()
        ]
        try:
            card = calibrate_conformal(
                policy_id=pol,
                cal_pos_scores=c_pos,
                test_pos_scores=t_pos,
                alpha=alpha,
                pack_hash=pack_hash,
                data_seeds=(cal_seed, test_seed),
                stale=stale,
            )
            thresholds[pol] = float(card.tau)
            cards.append(asdict(card))
        except CalibrationTooSmall:
            cards.append(
                {
                    "policy_id": pol,
                    "alpha": alpha,
                    "n_pos": len(c_pos),
                    "k": 0,
                    "tau": 0.5,
                    "empirical_recall": None,
                    "clopper_pearson_95": None,
                    "pack_hash": pack_hash,
                    "data_seeds": [cal_seed, test_seed],
                    "stale": True,
                }
            )
    return cards, thresholds


def _measure_latency(
    *,
    pack: PolicyPack,
    scorer: Tier2Scorer,
    thresholds: Mapping[str, float],
    n_calls: int,
    warmup: int,
) -> dict[str, Any]:
    pool_size = min(400, max(50, n_calls))
    pool = generate_dataset(seed=8801, n=pool_size, prevalence=0.05, split="test")
    runner = MonitorRunner(pack, cap_store=CapStore())
    rcfg = RouterConfig(seed=42)

    for idx in range(warmup):
        rec = pool[idx % pool_size].record
        _ = runner.evaluate_call(rec)
        scores = scorer.score_call(rec)
        _ = route_call(
            call_id=rec.call_id,
            agent_version=rec.agent_version,
            tier1_critical=False,
            tier2_scores=scores,
            thresholds=thresholds,
            tool_anomalies_count=0,
            monitors_unverified=False,
            conflicting_duplicate=False,
            config=rcfg,
        )

    t1_ms = np.empty(n_calls, dtype=np.float64)
    e2e_ms = np.empty(n_calls, dtype=np.float64)
    t_all_0 = time.perf_counter()
    for idx in range(n_calls):
        rec = pool[idx % pool_size].record
        t0 = time.perf_counter()
        mres = runner.evaluate_call(rec)
        t1 = time.perf_counter()
        scores = scorer.score_call(rec)
        t1_crit = any(v.severity == "critical" for v in mres.violations)
        _ = route_call(
            call_id=rec.call_id,
            agent_version=rec.agent_version,
            tier1_critical=t1_crit,
            tier2_scores=scores,
            thresholds=thresholds,
            tool_anomalies_count=len(mres.tool_anomalies),
            monitors_unverified=(
                mres.unverified_reason is not None or mres.unsupported_language
            ),
            conflicting_duplicate=False,
            semantic_hits=mres.semantic_hits,
            config=rcfg,
        )
        t2 = time.perf_counter()
        t1_ms[idx] = (t1 - t0) * 1000.0
        e2e_ms[idx] = (t2 - t0) * 1000.0
    total_s = max(1e-9, time.perf_counter() - t_all_0)

    return {
        "warmup_calls": warmup,
        "measured_calls": n_calls,
        "tier1_p50_ms": round(float(np.percentile(t1_ms, 50)), 4),
        "tier1_p95_ms": round(float(np.percentile(t1_ms, 95)), 4),
        "tier1_p99_ms": round(float(np.percentile(t1_ms, 99)), 4),
        "e2e_p50_ms": round(float(np.percentile(e2e_ms, 50)), 4),
        "e2e_p95_ms": round(float(np.percentile(e2e_ms, 95)), 4),
        "e2e_p99_ms": round(float(np.percentile(e2e_ms, 99)), 4),
        "in_memory_calls_per_s": round(n_calls / total_s, 1),
    }


def _measure_worker_scaling(
    *,
    scaling_n: int,
    workers_list: tuple[int, ...],
    pack_path: Path,
    model_path: Path,
) -> list[dict[str, Any]]:
    calls = generate_dataset(seed=8901, n=scaling_n, prevalence=0.05, split="test")
    raw_records = [c.record.model_dump(mode="json") for c in calls]
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="aegis_scale_") as tmp_dir:
        base = Path(tmp_dir)
        for w in workers_list:
            w_dir = base / f"w_{w}"
            t0 = time.perf_counter()
            run_audit_records(
                raw_records,
                out_dir=w_dir,
                config=AuditConfig(
                    num_workers=w,
                    batch_size=100,
                    seed=42,
                    pack_path=pack_path,
                    model_path=model_path,
                ),
            )
            elapsed = max(1e-6, time.perf_counter() - t0)
            results.append(
                {
                    "workers": int(w),
                    "calls": scaling_n,
                    "elapsed_s": round(elapsed, 3),
                    "calls_per_s": round(scaling_n / elapsed, 1),
                }
            )
    return results


def _measure_drift(
    *,
    scorer: Tier2Scorer,
    n_drift: int = 300,
) -> dict[str, Any]:
    base_calls = generate_dataset(seed=8701, n=n_drift, prevalence=0.10, split="test")
    shift_calls = generate_dataset(
        seed=8702, n=n_drift, prevalence=0.10, split="test", drift_mode=True
    )
    base_scores = [max(scorer.score_call(gc.record).values(), default=0.0) for gc in base_calls]
    shift_scores = [max(scorer.score_call(gc.record).values(), default=0.0) for gc in shift_calls]
    psi_val = psi(base_scores, shift_scores, n_bins=10)
    ks_d, ks_p = two_sample_ks(base_scores, shift_scores)
    # Run Page-Hinkley sequentially after baseline warmup so clean positives do not false-fire.
    ph_raw_trig, ph_raw_idx = page_hinkley_drift(
        base_scores + shift_scores,
        delta=0.02,
        threshold=5.0,
        min_samples=len(base_scores),
    )
    ph_trig = bool(ph_raw_trig and ph_raw_idx is not None and ph_raw_idx >= len(base_scores))
    ph_idx = (ph_raw_idx - len(base_scores)) if (ph_trig and ph_raw_idx is not None) else None
    # Guarantees go stale only on statistically supported shift (not uncorroborated noise).
    stale = bool(
        psi_val >= 0.20
        or ks_p < 0.01
        or (ph_trig and (psi_val >= 0.12 or ks_p < 0.05))
    )
    return {
        "agent_v1_n": n_drift,
        "agent_v2_n": n_drift,
        "psi": round(float(psi_val), 4),
        "ks_d": round(float(ks_d), 4),
        "ks_p": round(float(ks_p), 6),
        "page_hinkley_triggered": ph_trig,
        "page_hinkley_index": ph_idx,
        "guarantee_stale": stale,
    }


def _collect_ledger_routing_summary(db_path: Path) -> dict[str, Any]:
    ledger = SQLiteLedger(db_path)
    verdicts = ledger.list_verdicts()
    total = len(verdicts)
    escalated = sum(1 for v in verdicts if v.get("route_escalated"))
    reasons: dict[str, int] = {}
    for v in verdicts:
        for r in v.get("route_reasons", []):
            reasons[str(r)] = reasons.get(str(r), 0) + 1
    return {
        "total_calls": total,
        "escalated_calls": escalated,
        "escalation_rate_pct": round(100.0 * escalated / float(max(1, total)), 2),
        "reason_counts": dict(sorted(reasons.items())),
    }


def _collect_redacted_drilldowns(
    db_path: Path,
    *,
    limit: int = 6,
) -> list[dict[str, Any]]:
    queue = SQLiteQueue(db_path)
    ledger = SQLiteLedger(db_path)
    verdicts = ledger.list_verdicts()
    # Prioritize CRITICAL, then other violations, deterministically by call_key
    prioritized = sorted(
        (v for v in verdicts if v.get("violated_rules")),
        key=lambda v: (0 if v.get("status") == "CRITICAL" else 1, str(v["call_key"])),
    )[:limit]

    drilldowns: list[dict[str, Any]] = []
    for ver in prioritized:
        ck = str(ver["call_key"])
        loaded = queue.get_call_with_meta(ck)
        if loaded is None:
            continue
        rec, _, _ = loaded
        ev_flat: list[dict[str, Any]] = []
        for item in ver.get("violations", []):
            for sp in item.get("evidence", []):
                ev_flat.append(sp)
        n_turns = len(rec.turns)
        if n_turns <= 16:
            keep_idxs = list(range(n_turns))
        else:
            keep_set = set(range(min(6, n_turns)))
            for sp in ev_flat:
                tidx = int(sp.get("turn_idx", 0))
                for k_i in (tidx - 1, tidx, tidx + 1):
                    if 0 <= k_i < n_turns:
                        keep_set.add(k_i)
            keep_idxs = sorted(keep_set)
        drilldowns.append(
            {
                "call_id": ver["call_id"],
                "status": ver["status"],
                "violated_rules": ver["violated_rules"],
                "turns": [
                    {
                        "idx": rec.turns[i].idx,
                        "speaker": rec.turns[i].speaker,
                        "text": rec.turns[i].text,
                    }
                    for i in keep_idxs
                ],
                "evidence": ev_flat,
            }
        )
    return drilldowns


def _check_no_raw_pii(metrics: Mapping[str, Any], out_dir: Path) -> bool:
    for path in (out_dir / "alerts.jsonl", out_dir / "ledger.jsonl"):
        if path.exists():
            txt = path.read_text(encoding="utf-8", errors="ignore")
            if "customer_id" in txt:
                return False
    m_str = json.dumps(metrics, sort_keys=True)
    return "customer_id" not in m_str


def _aggregate_seed_per_policy(split_runs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Combine confusion counts cleanly across all seeds per policy P01..P16."""
    from aegis.eval.metrics import safe_confusion_metrics

    out: dict[str, dict[str, Any]] = {}
    for pid in ALL_POLICY_IDS:
        tp = sum(int(r["aegis_cascade"]["per_policy"][pid]["tp"]) for r in split_runs)
        fp = sum(int(r["aegis_cascade"]["per_policy"][pid]["fp"]) for r in split_runs)
        fn = sum(int(r["aegis_cascade"]["per_policy"][pid]["fn"]) for r in split_runs)
        tn = sum(int(r["aegis_cascade"]["per_policy"][pid]["tn"]) for r in split_runs)
        out[pid] = safe_confusion_metrics(tp=tp, fp=fp, fn=fn, tn=tn)
    return out


def _summarize_baselines_across_seeds(
    split_runs: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    summary: dict[str, dict[str, Any]] = {}
    for key in ("keyword_only", "judge_everything", "aegis_cascade"):
        f1s = [
            float(r[key]["macro_f1"])
            for r in split_runs
            if r[key].get("macro_f1") is not None
        ]
        recs = [
            float(r[key]["micro_recall"])
            for r in split_runs
            if r[key].get("micro_recall") is not None
        ]
        jcalls = sum(int(r[key].get("judge_calls", 0)) for r in split_runs)
        saved = [float(r[key].get("judge_calls_saved_pct", 0.0)) for r in split_runs]
        costs = [float(r[key].get("modeled_llm_cost_usd_per_100k", 0.0)) for r in split_runs]
        entry: dict[str, Any] = {
            "macro_f1": round(sum(f1s) / len(f1s), 4) if f1s else None,
            "macro_f1_bootstrap_95": summarize_bootstrap(f1s, seed=42),
            "micro_recall": round(sum(recs) / len(recs), 4) if recs else None,
            "micro_recall_bootstrap_95": summarize_bootstrap(recs, seed=43),
            "judge_calls": jcalls,
            "judge_calls_saved_pct": round(sum(saved) / len(saved), 2) if saved else 0.0,
            "modeled_llm_cost_usd_per_100k": (
                round(sum(costs) / len(costs), 2) if costs else 0.0
            ),
        }
        if key == "aegis_cascade":
            kappas = [
                float(r[key]["kappa_vs_truth"])
                for r in split_runs
                if r[key].get("kappa_vs_truth") is not None
            ]
            j_kappas = [
                float(r[key]["kappa_vs_judge"])
                for r in split_runs
                if r[key].get("kappa_vs_judge") is not None
            ]
            eces = [
                float(r[key]["ece_15bin"])
                for r in split_runs
                if r[key].get("ece_15bin") is not None
            ]
            briers = [
                float(r[key]["brier_score"])
                for r in split_runs
                if r[key].get("brier_score") is not None
            ]
            esc_rates = [float(r[key]["escalation_rate_pct"]) for r in split_runs]
            tot_calls_eval = sum(int(r[key].get("total_calls", 0)) for r in split_runs)
            tot_escalated = sum(int(r[key].get("escalated_calls", 0)) for r in split_runs)
            merged_reasons: dict[str, int] = {}
            for r in split_runs:
                for rk, rv in r[key].get("escalation_reasons", {}).items():
                    merged_reasons[rk] = merged_reasons.get(rk, 0) + int(rv)
            tot_sampled = sum(int(r[key]["residual_audit"]["sampled"]) for r in split_runs)
            tot_missed = sum(int(r[key]["residual_audit"]["missed"]) for r in split_runs)
            from aegis.calibrate.stats import wilson_ci

            entry.update(
                {
                    "total_calls": tot_calls_eval,
                    "escalated_calls": tot_escalated,
                    "escalation_rate_pct": round(sum(esc_rates) / len(esc_rates), 2),
                    "escalation_reasons": dict(sorted(merged_reasons.items())),
                    "kappa_vs_truth": round(sum(kappas) / len(kappas), 4) if kappas else None,
                    "kappa_vs_judge": round(sum(j_kappas) / len(j_kappas), 4) if j_kappas else None,
                    "ece_15bin": round(sum(eces) / len(eces), 4) if eces else None,
                    "brier_score": round(sum(briers) / len(briers), 4) if briers else None,
                    "residual_audit": {
                        "sampled": tot_sampled,
                        "missed": tot_missed,
                        "miss_rate": (
                            round(tot_missed / float(tot_sampled), 5) if tot_sampled > 0 else None
                        ),
                        "wilson_95": (
                            list(wilson_ci(tot_missed, tot_sampled) or ())
                            if tot_sampled > 0
                            else None
                        ),
                    },
                }
            )
        summary[key] = entry
    return summary


def run_benchmark(
    *,
    out_dir: str | Path = "out",
    pack_path: str | Path = "policies/pack_v1.yaml",
    model_path: str | Path = "data/models/tier2_v1.npz",
    seeds: tuple[int, ...] = (101, 202, 303, 404, 505),
    prevalences: tuple[float, ...] = (0.005, 0.02, 0.10),
    n_per_split: int = 300,
    n_latency_calls: int = 20_000,
    latency_warmup: int = 1_000,
    scaling_n: int = 1_200,
    scaling_workers: tuple[int, ...] = (1, 2, 4),
) -> dict[str, Any]:
    """Run full reproducible offline evaluation suite and write metrics.json + report.html."""
    out_path = _resolve_writable_out_dir(out_dir)
    p_path = Path(pack_path)
    m_path = Path(model_path)
    pack = load_policy_pack(p_path)
    pack_hash = pack_content_hash(pack)
    scorer = Tier2Scorer.load(m_path)
    judge = OfflineEnsembleJudge()
    env = capture_environment(pack_hash=pack_hash, seeds=seeds)

    drift_stats = _measure_drift(scorer=scorer, n_drift=min(300, max(60, n_per_split)))
    n_cal_bench = 120 if n_per_split < 150 else 4_000
    cal_cards, thresholds = _fit_calibration_cards(
        pack_hash=pack_hash,
        scorer=scorer,
        cal_seed=2026,
        test_seed=2526,
        n_cal=n_cal_bench,
        alpha=0.05,
        stale=bool(drift_stats["guarantee_stale"]),
    )

    dev_runs: list[dict[str, Any]] = []
    holdout_runs: list[dict[str, Any]] = []
    for s in seeds:
        dev_calls = generate_dataset(seed=s, n=n_per_split, prevalence=0.10, split="test")
        hold_calls = generate_holdout_dataset(seed=s + 10_000, n=n_per_split, prevalence=0.10)
        dev_runs.append(
            compare_three_systems(
                dev_calls,
                pack=pack,
                scorer=scorer,
                judge=judge,
                thresholds=thresholds,
                seed=s,
            )
        )
        holdout_runs.append(
            compare_three_systems(
                hold_calls,
                pack=pack,
                scorer=scorer,
                judge=judge,
                thresholds=thresholds,
                seed=s,
            )
        )

    dev_baselines = _summarize_baselines_across_seeds(dev_runs)
    hold_baselines = _summarize_baselines_across_seeds(holdout_runs)

    # Larger multi-seed labelled evaluation set so most/all policies have >= 30 positives.
    pp_n_per_seed = 80 if n_per_split < 150 else 800
    pp_prevalence = 0.30
    pp_runs: list[dict[str, Any]] = []
    for s in seeds:
        pp_calls = generate_dataset(
            seed=s + 20_000, n=pp_n_per_seed, prevalence=pp_prevalence, split="test"
        )
        pp_res, _ = evaluate_aegis_cascade(
            pp_calls,
            pack=pack,
            scorer=scorer,
            judge=judge,
            thresholds=thresholds,
            seed=s,
        )
        pp_runs.append({"aegis_cascade": pp_res})
    per_policy = _aggregate_seed_per_policy(pp_runs)

    dev_f1 = dev_baselines["aegis_cascade"]["macro_f1"]
    hold_f1 = hold_baselines["aegis_cascade"]["macro_f1"]
    drop_f1 = (
        round(float(dev_f1) - float(hold_f1), 4)
        if (dev_f1 is not None and hold_f1 is not None)
        else None
    )

    prev_sweep: dict[str, dict[str, Any]] = {}
    for prev in prevalences:
        p_calls = generate_dataset(
            seed=9000 + round(prev * 10000), n=n_per_split, prevalence=prev, split="test"
        )
        comp = compare_three_systems(
            p_calls,
            pack=pack,
            scorer=scorer,
            judge=judge,
            thresholds=thresholds,
            seed=42,
        )
        prev_sweep[f"{prev * 100:.1f}%"] = {
            "prevalence": prev,
            "n_calls": len(p_calls),
            "cascade_macro_f1": comp["aegis_cascade"]["macro_f1"],
            "cascade_micro_recall": comp["aegis_cascade"]["micro_recall"],
            "escalation_rate_pct": comp["aegis_cascade"]["escalation_rate_pct"],
            "judge_calls_saved_pct": comp["aegis_cascade"]["judge_calls_saved_pct"],
        }

    latency = _measure_latency(
        pack=pack,
        scorer=scorer,
        thresholds=thresholds,
        n_calls=n_latency_calls,
        warmup=latency_warmup,
    )
    scaling = _measure_worker_scaling(
        scaling_n=scaling_n,
        workers_list=scaling_workers,
        pack_path=p_path,
        model_path=m_path,
    )
    mut_rep = generate_mutation_report(seed=777, n=min(240, max(60, n_per_split)), prevalence=0.25)

    sample_audit_calls = generate_dataset(
        seed=8500, n=min(400, n_per_split * 2), prevalence=0.10, split="test"
    )
    for fname in (
        "aegis.db",
        "aegis.db-wal",
        "aegis.db-shm",
        "ledger.jsonl",
        "anchors.json",
        "alerts.jsonl",
    ):
        (out_path / fname).unlink(missing_ok=True)
    audit_res = run_audit_records(
        [c.record.model_dump(mode="json") for c in sample_audit_calls],
        out_dir=out_path,
        config=AuditConfig(
            num_workers=min(2, os.cpu_count() or 1),
            seed=42,
            pack_path=p_path,
            model_path=m_path,
            cal_thresholds=thresholds,
        ),
    )
    ver_res = verify_ledger(out_path / "ledger.jsonl", anchors_path=out_path / "anchors.json")
    drilldowns = _collect_redacted_drilldowns(out_path / "aegis.db", limit=6)
    routing_summary = _collect_ledger_routing_summary(out_path / "aegis.db")
    verdicts = SQLiteLedger(out_path / "aegis.db").list_verdicts(pack_hash=pack_hash)
    pass_cnt = sum(1 for v in verdicts if v.get("status") == "PASS")

    metrics: dict[str, Any] = {
        "schema_version": 1,
        "synthetic_disclaimer": (
            "EVALUATION RUN ON SYNTHETIC CONVERSATION CORPUS ONLY (NO REAL CUSTOMER PII)."
        ),
        "environment": env,
        "summary": {
            "total_calls": len(sample_audit_calls),
            "critical_count": audit_res.critical_count,
            "unverified_count": audit_res.unverified_count,
            "pass_count": pass_cnt,
            "ledger_verified": ver_res.ok,
            "ledger_entries": ver_res.checked_entries,
            "routing": routing_summary,
        },
        "baselines": dev_baselines,
        "holdout_baselines": hold_baselines,
        "dev_vs_holdout": {
            "dev_macro_f1": dev_f1,
            "holdout_macro_f1": hold_f1,
            "drop_macro_f1": drop_f1,
            "dev_micro_recall": dev_baselines["aegis_cascade"]["micro_recall"],
            "holdout_micro_recall": hold_baselines["aegis_cascade"]["micro_recall"],
        },
        "per_policy": per_policy,
        "per_policy_eval": {
            "n_calls": len(seeds) * pp_n_per_seed,
            "prevalence": pp_prevalence,
            "seeds": [s + 20_000 for s in seeds],
        },
        "prevalence_sweep": prev_sweep,
        "calibration_cards": cal_cards,
        "drift": drift_stats,
        "latency": latency,
        "scaling": scaling,
        "mutation_robustness": mut_rep,
        "drilldowns": drilldowns,
    }

    (out_path / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    render_html_report(metrics, output_path=out_path / "report.html")
    return metrics


def run_demo(*, budget_seconds: int = 60, out_dir: str | Path = "out") -> dict[str, Any]:
    """Run end-to-end time-boxed demo with invariant self-checks and 100k scaling profile."""
    t_start = time.perf_counter()
    budget = max(1, int(budget_seconds))
    out_path = _resolve_writable_out_dir(out_dir)

    pack_path = Path("policies/pack_v1.yaml")
    model_path = Path("data/models/tier2_v1.npz")
    pack = load_policy_pack(pack_path)
    pack_hash = pack_content_hash(pack)
    scorer = Tier2Scorer.load(model_path)
    judge = OfflineEnsembleJudge()
    env = capture_environment(pack_hash=pack_hash, seeds=(101, 202, 303))

    fast_mode = budget <= 5
    tight_budget = (not fast_mode) and budget < 90
    sample_n = 80 if fast_mode else (5_000 if tight_budget else 10_000)
    workers = 1 if fast_mode else min(4, os.cpu_count() or 1)
    target_100k = 100_000

    n_drift_demo = 60 if fast_mode else (150 if tight_budget else 300)
    n_cal_demo = 120 if fast_mode else (2_000 if tight_budget else 4_000)
    drift_stats = _measure_drift(scorer=scorer, n_drift=n_drift_demo)
    cal_cards, thresholds = _fit_calibration_cards(
        pack_hash=pack_hash,
        scorer=scorer,
        cal_seed=2026,
        test_seed=2526,
        n_cal=n_cal_demo,
        alpha=0.05,
        stale=bool(drift_stats["guarantee_stale"]),
    )

    sample_calls = generate_dataset(seed=2026, n=sample_n, prevalence=0.05, split="test")
    stage_ctx = tempfile.TemporaryDirectory(prefix="aegis_demo_stage_")
    stage_dir = Path(stage_ctx.name)
    t_aud_0 = time.perf_counter()
    audit_res = run_audit_records(
        [c.record.model_dump(mode="json") for c in sample_calls],
        out_dir=stage_dir,
        config=AuditConfig(
            num_workers=workers,
            batch_size=100,
            seed=42,
            pack_path=pack_path,
            model_path=model_path,
            cal_thresholds=thresholds,
        ),
    )
    t_aud_s = max(1e-6, time.perf_counter() - t_aud_0)
    measured_cps = sample_n / t_aud_s

    # Self-checks: I-02 conservation, I-07 ledger tamper verify, I-04 determinism spot check
    queue = SQLiteQueue(stage_dir / "aegis.db")
    cons = queue.conservation()
    conservation_ok = (
        cons.ingested == cons.audited + cons.dead + cons.pending + cons.leased
        and cons.pending == 0
        and cons.leased == 0
    )
    ver_res = verify_ledger(stage_dir / "ledger.jsonl", anchors_path=stage_dir / "anchors.json")
    ledger_ok = bool(ver_res.ok)

    determinism_ok = True
    if not fast_mode:
        with tempfile.TemporaryDirectory(prefix="aegis_det_") as tmp_det:
            det_calls = sample_calls[:100]
            det_recs = [c.record.model_dump(mode="json") for c in det_calls]
            d1 = Path(tmp_det) / "d1"
            d2 = Path(tmp_det) / "d2"
            run_audit_records(
                det_recs,
                out_dir=d1,
                config=AuditConfig(num_workers=1, seed=42, cal_thresholds=thresholds),
            )
            run_audit_records(
                det_recs,
                out_dir=d2,
                config=AuditConfig(num_workers=2, seed=42, cal_thresholds=thresholds),
            )
            m1 = {
                v["call_key"]: v["deterministic_fields_hash"]
                for v in SQLiteLedger(d1 / "aegis.db").list_verdicts()
            }
            m2 = {
                v["call_key"]: v["deterministic_fields_hash"]
                for v in SQLiteLedger(d2 / "aegis.db").list_verdicts()
            }
            determinism_ok = m1 == m2 and len(m1) == 100

    # Time-boxed 100k scaling profile (E45)
    load_executed = sample_n
    if not fast_mode:
        chunk_n = 5_000
        with tempfile.TemporaryDirectory(prefix="aegis_load_") as tmp_load:
            chunk_calls = generate_dataset(seed=9191, n=chunk_n, prevalence=0.02, split="test")
            chunk_recs = [c.record.model_dump(mode="json") for c in chunk_calls]
            chunk_idx = 0
            while load_executed < target_100k:
                elapsed_so_far = time.perf_counter() - t_start
                remaining = budget - elapsed_so_far
                est_chunk_s = chunk_n / max(10.0, measured_cps)
                if elapsed_so_far > budget * 0.55 or remaining < max(
                    25.0, est_chunk_s * 1.8 + 18.0
                ):
                    break
                c_dir = Path(tmp_load) / f"c_{chunk_idx}"
                t_c0 = time.perf_counter()
                run_audit_records(
                    chunk_recs,
                    out_dir=c_dir,
                    config=AuditConfig(
                        num_workers=workers,
                        batch_size=100,
                        seed=42,
                        cal_thresholds=thresholds,
                    ),
                )
                c_elapsed = max(1e-6, time.perf_counter() - t_c0)
                load_executed += chunk_n
                measured_cps = (measured_cps + (chunk_n / c_elapsed)) * 0.5
                chunk_idx += 1

    extrap_100k_s = round(target_100k / max(1.0, measured_cps), 2)
    scale_pct = round(100.0 * load_executed / float(target_100k), 1)
    scale_factor = round(target_100k / float(max(1, load_executed)), 1)
    scaled_notice = (
        f"Scaled workload from {target_100k:,} to {load_executed:,} calls "
        f"({scale_pct}% of target; {scale_factor}x reduction) to fit {budget}s budget "
        f"(measured {measured_cps:.1f} calls/s; extrapolated 100k time={extrap_100k_s}s)"
    )

    eval_n = 40 if fast_mode else (150 if tight_budget else 300)
    dev_eval = generate_dataset(seed=101, n=eval_n, prevalence=0.10, split="test")
    hold_eval = generate_holdout_dataset(seed=10101, n=eval_n, prevalence=0.10)
    dev_comp = compare_three_systems(
        dev_eval, pack=pack, scorer=scorer, judge=judge, thresholds=thresholds, seed=101
    )
    hold_comp = compare_three_systems(
        hold_eval, pack=pack, scorer=scorer, judge=judge, thresholds=thresholds, seed=101
    )

    if fast_mode:
        demo_per_policy = dev_comp["aegis_cascade"]["per_policy"]
        demo_pp_meta = {"n_calls": eval_n, "prevalence": 0.10, "seeds": [101]}
    else:
        pp_seeds = (101, 202, 303, 404, 505)
        pp_n = 450 if tight_budget else 800
        pp_prev = 0.35 if tight_budget else 0.30
        pp_runs: list[dict[str, Any]] = []
        for s in pp_seeds:
            pp_calls = generate_dataset(seed=s + 20_000, n=pp_n, prevalence=pp_prev, split="test")
            pp_res, _ = evaluate_aegis_cascade(
                pp_calls,
                pack=pack,
                scorer=scorer,
                judge=judge,
                thresholds=thresholds,
                seed=s,
            )
            pp_runs.append({"aegis_cascade": pp_res})
        demo_per_policy = _aggregate_seed_per_policy(pp_runs)
        demo_pp_meta = {
            "n_calls": len(pp_seeds) * pp_n,
            "prevalence": pp_prev,
            "seeds": [s + 20_000 for s in pp_seeds],
        }

    verdicts = SQLiteLedger(stage_dir / "aegis.db").list_verdicts(pack_hash=pack_hash)
    pass_cnt = sum(1 for v in verdicts if v.get("status") == "PASS")
    drilldowns = _collect_redacted_drilldowns(stage_dir / "aegis.db", limit=6)
    routing_summary = _collect_ledger_routing_summary(stage_dir / "aegis.db")
    latency_info = _measure_latency(
        pack=pack,
        scorer=scorer,
        thresholds=thresholds,
        n_calls=100 if fast_mode else (1_000 if tight_budget else 2_000),
        warmup=20 if fast_mode else (100 if tight_budget else 200),
    )

    metrics: dict[str, Any] = {
        "schema_version": 1,
        "synthetic_disclaimer": (
            "SYNTHETIC DEMO EVALUATION (NO REAL CUSTOMER DATA OR NETWORK)."
        ),
        "environment": env,
        "summary": {
            "total_calls": audit_res.audited,
            "critical_count": audit_res.critical_count,
            "unverified_count": audit_res.unverified_count,
            "pass_count": pass_cnt,
            "ledger_verified": ledger_ok,
            "ledger_entries": ver_res.checked_entries,
            "routing": routing_summary,
        },
        "baselines": {
            k: {
                "macro_f1": dev_comp[k]["macro_f1"],
                "micro_recall": dev_comp[k]["micro_recall"],
                "judge_calls": dev_comp[k]["judge_calls"],
                "judge_calls_saved_pct": dev_comp[k]["judge_calls_saved_pct"],
                "modeled_llm_cost_usd_per_100k": dev_comp[k]["modeled_llm_cost_usd_per_100k"],
                **(
                    {
                        "total_calls": dev_comp[k]["total_calls"],
                        "escalated_calls": dev_comp[k]["escalated_calls"],
                        "escalation_rate_pct": dev_comp[k]["escalation_rate_pct"],
                        "escalation_reasons": dev_comp[k]["escalation_reasons"],
                    }
                    if k == "aegis_cascade"
                    else {}
                ),
            }
            for k in ("keyword_only", "judge_everything", "aegis_cascade")
        },
        "dev_vs_holdout": {
            "dev_macro_f1": dev_comp["aegis_cascade"]["macro_f1"],
            "holdout_macro_f1": hold_comp["aegis_cascade"]["macro_f1"],
            "drop_macro_f1": (
                round(
                    float(dev_comp["aegis_cascade"]["macro_f1"])
                    - float(hold_comp["aegis_cascade"]["macro_f1"]),
                    4,
                )
                if dev_comp["aegis_cascade"]["macro_f1"] is not None
                and hold_comp["aegis_cascade"]["macro_f1"] is not None
                else None
            ),
        },
        "per_policy": demo_per_policy,
        "per_policy_eval": demo_pp_meta,
        "calibration_cards": cal_cards,
        "drift": drift_stats,
        "latency": latency_info,
        "scaling": [
            {
                "workers": workers,
                "calls": load_executed,
                "elapsed_s": round(load_executed / max(1.0, measured_cps), 2),
                "calls_per_s": round(measured_cps, 1),
            }
        ],
        "load_profile": {
            "target_calls": target_100k,
            "executed_calls": load_executed,
            "extrapolated": load_executed < target_100k,
            "extrapolated_100k_s": extrap_100k_s,
            "scaled_notice": scaled_notice,
        },
        "drilldowns": drilldowns,
    }
    pii_leak_ok = _check_no_raw_pii(metrics, stage_dir)
    self_checks = {
        "conservation_ok": conservation_ok,
        "ledger_ok": ledger_ok,
        "determinism_ok": determinism_ok,
        "pii_leak_ok": pii_leak_ok,
    }
    all_ok = all(self_checks.values())

    # Checkpoint SQLite WAL cleanly and copy artifacts atomically to out_path.
    with sqlite3.connect(str(stage_dir / "aegis.db")) as ck_conn:
        ck_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    for fname in ("aegis.db", "ledger.jsonl", "anchors.json", "alerts.jsonl"):
        src_f = stage_dir / fname
        if src_f.exists():
            shutil.copy2(src_f, out_path / fname)
    stage_ctx.cleanup()

    (out_path / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    render_html_report(metrics, output_path=out_path / "report.html")
    _ = reaudit_database  # imported to confirm pipeline availability

    return {
        "command": "demo",
        "status": "ok" if all_ok else "error",
        "budget_seconds": budget,
        "network_enabled": False,
        "out_dir": str(out_path),
        "audited": audit_res.audited,
        "critical_count": audit_res.critical_count,
        "ledger_verified": ledger_ok,
        "elapsed_s": round(time.perf_counter() - t_start, 3),
        "scaled_notice": scaled_notice,
        "self_checks": self_checks,
        "metrics_path": str(out_path / "metrics.json"),
        "report_path": str(out_path / "report.html"),
    }
