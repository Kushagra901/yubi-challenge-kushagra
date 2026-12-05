"""Evaluation harness: per-policy confusion, Wilson/bootstrap CIs, baselines, and drift."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from typing import Any, Final

from aegis.calibrate.stats import (
    bootstrap_ci,
    brier_score,
    cohens_kappa,
    expected_calibration_error,
    safe_precision_recall_f1,
    wilson_ci,
)
from aegis.gen.labels import GeneratedCall
from aegis.judge.base import CallView, PolicyRef
from aegis.judge.offline import OfflineEnsembleJudge
from aegis.ledger.verify import is_call_connected
from aegis.monitors.runner import CapStore, MonitorRunner
from aegis.normalize.normalizer import Normalizer
from aegis.normalize.redact import PIIEngine
from aegis.policy.dsl import PolicyPack
from aegis.route.router import RouterConfig, route_call
from aegis.score.logreg import Tier2Scorer

ALL_POLICY_IDS: Final[tuple[str, ...]] = tuple(f"P{i:02d}" for i in range(1, 17))
_JUDGE_TARGET_POLICIES: Final[tuple[str, ...]] = ("P08", "P09", "P10", "P12", "P13")
_JUDGE_ALL_POLICIES: Final[tuple[str, ...]] = (
    "P02",
    "P06",
    "P07",
    "P08",
    "P09",
    "P10",
    "P12",
    "P13",
)
# Explicit modeled API pricing assumption (disabled offline; $0 real spend).
_ASSUMED_IN_TOKENS: Final[int] = 900
_ASSUMED_OUT_TOKENS: Final[int] = 120
_ASSUMED_USD_PER_1M_IN: Final[float] = 0.15
_ASSUMED_USD_PER_1M_OUT: Final[float] = 0.60
_USD_PER_JUDGE_CALL: Final[float] = (
    _ASSUMED_IN_TOKENS * _ASSUMED_USD_PER_1M_IN + _ASSUMED_OUT_TOKENS * _ASSUMED_USD_PER_1M_OUT
) / 1_000_000.0


def safe_confusion_metrics(*, tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    """Compute precision/recall/F1 with Wilson 95% CIs, yielding None on zero denom (E35)."""
    prf = safe_precision_recall_f1(tp, fp, fn)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "support": tp + fn,
        "precision": prf["precision"],
        "recall": prf["recall"],
        "f1": prf["f1"],
        "precision_wilson_95": (
            list(wilson_ci(tp, tp + fp) or ()) if (tp + fp) > 0 else None
        ),
        "recall_wilson_95": (list(wilson_ci(tp, tp + fn) or ()) if (tp + fn) > 0 else None),
    }


def compute_policy_table(
    calls: Sequence[GeneratedCall],
    predicted_by_idx: Sequence[set[str]],
) -> dict[str, Any]:
    """Compute per-policy P01..P16 confusion metrics, macro-F1, and call-level micro recall."""
    per_policy: dict[str, dict[str, Any]] = {}
    n_calls = len(calls)
    total_tp = 0
    total_fp = 0
    total_fn = 0

    for pid in ALL_POLICY_IDS:
        tp = fp = fn = tn = 0
        for gc, pred_set in zip(calls, predicted_by_idx, strict=True):
            truth = pid in gc.violated_policies()
            pred = pid in pred_set
            if truth and pred:
                tp += 1
            elif not truth and pred:
                fp += 1
            elif truth and not pred:
                fn += 1
            else:
                tn += 1
        per_policy[pid] = safe_confusion_metrics(tp=tp, fp=fp, fn=fn, tn=tn)
        total_tp += tp
        total_fp += fp
        total_fn += fn

    f1_vals = [float(v["f1"]) for v in per_policy.values() if v["f1"] is not None]
    macro_f1 = (sum(f1_vals) / len(f1_vals)) if f1_vals else None
    micro = safe_precision_recall_f1(total_tp, total_fp, total_fn)

    call_truth = [1 if gc.violation_labels else 0 for gc in calls]
    call_pred = [1 if pset else 0 for pset in predicted_by_idx]
    call_tp = sum(1 for t, p in zip(call_truth, call_pred, strict=True) if t == 1 and p == 1)
    call_fp = sum(1 for t, p in zip(call_truth, call_pred, strict=True) if t == 0 and p == 1)
    call_fn = sum(1 for t, p in zip(call_truth, call_pred, strict=True) if t == 1 and p == 0)
    call_tn = max(0, n_calls - call_tp - call_fp - call_fn)
    call_metrics = safe_confusion_metrics(tp=call_tp, fp=call_fp, fn=call_fn, tn=call_tn)

    return {
        "per_policy": per_policy,
        "macro_f1": macro_f1,
        "micro_precision": micro["precision"],
        "micro_recall": micro["recall"],
        "micro_f1": micro["f1"],
        "call_level": call_metrics,
        "kappa_vs_truth": cohens_kappa(call_truth, call_pred),
    }


def _compile_keyword_phrases(pack: PolicyPack, norm: Normalizer) -> dict[str, list[str]]:
    phrases_by_rule: dict[str, list[str]] = {}
    for rule in pack.rules:
        atom_ids: list[str] = []
        for candidate in (
            rule.atom,
            rule.forbidden_before,
            *rule.forbid_after,
            *rule.atoms,
        ):
            if candidate is not None:
                atom_ids.append(candidate)
        collected: list[str] = []
        for aid in atom_ids:
            atom = pack.atoms.get(aid)
            if atom is None:
                continue
            for raw_p in atom.lexicon:
                norm_p = " ".join(norm.normalize(raw_p, include_omap=False).tokens)
                if norm_p:
                    collected.append(norm_p)
        if collected:
            phrases_by_rule[rule.id] = collected
    return phrases_by_rule


def _predict_keyword_only(
    calls: Sequence[GeneratedCall],
    *,
    pack: PolicyPack,
) -> dict[str, Any]:
    """Baseline A: stateless normalized phrase scan without DFAs, scoping, or Tier 2/3."""
    norm = Normalizer()
    rule_phrases = _compile_keyword_phrases(pack, norm)
    t0 = time.perf_counter()
    preds: list[set[str]] = []
    for gc in calls:
        full_norm = " ".join(
            " ".join(norm.normalize(t.text, include_omap=False).tokens)
            for t in gc.record.turns
        )
        hit_rules: set[str] = set()
        for rid, plist in rule_phrases.items():
            for p in plist:
                if f" {p} " in f" {full_norm} ":
                    hit_rules.add(rid)
                    break
        preds.append(hit_rules)
    elapsed = time.perf_counter() - t0
    tbl = compute_policy_table(calls, preds)
    return {
        "system": "keyword_only",
        **tbl,
        "judge_calls": 0,
        "judge_calls_saved_pct": 100.0,
        "elapsed_s": round(elapsed, 4),
        "modeled_llm_cost_usd_per_100k": 0.0,
    }


def _predict_judge_everything(
    calls: Sequence[GeneratedCall],
    *,
    pack: PolicyPack,
    judge: OfflineEnsembleJudge,
) -> tuple[dict[str, Any], list[int]]:
    """Baseline B: Tier-1 + Tier-3 OfflineEnsembleJudge run unconditionally on every call."""
    runner = MonitorRunner(pack, cap_store=CapStore())
    redactor = PIIEngine()
    rule_map = {r.id: r for r in pack.rules}
    t0 = time.perf_counter()
    preds: list[set[str]] = []
    judge_calls = 0

    for gc in calls:
        red = redactor.redact_call(gc.record)
        mres = runner.evaluate_call(
            red.record, pii_events=red.events, connected=is_call_connected(gc.record)
        )
        hit_rules = {v.rule_id for v in mres.violations}
        pii_tuples = tuple((e.type, e.turn_idx, e.speaker) for e in red.events)
        view = CallView.from_record(red.record, pii_events=pii_tuples)
        for pid in _JUDGE_ALL_POLICIES:
            rdef = rule_map.get(pid)
            pref = PolicyRef(
                rule_id=pid,
                severity=rdef.severity if rdef is not None else "high",
                description=rdef.description if rdef is not None else pid,
            )
            jres = judge.judge(view, pref, [])
            judge_calls += 1
            if jres.verdict == "VIOLATION":
                hit_rules.add(pid)
        preds.append(hit_rules)

    elapsed = time.perf_counter() - t0
    tbl = compute_policy_table(calls, preds)
    n_safe = max(1, len(calls))
    calls_per_eval = judge_calls / float(n_safe)
    modeled_per_100k = round(100_000.0 * calls_per_eval * _USD_PER_JUDGE_CALL, 2)
    call_preds = [1 if s else 0 for s in preds]
    return (
        {
            "system": "judge_everything",
            **tbl,
            "judge_calls": judge_calls,
            "judge_calls_saved_pct": 0.0,
            "elapsed_s": round(elapsed, 4),
            "modeled_llm_cost_usd_per_100k": modeled_per_100k,
            "cost_assumption": (
                f"MODELLED_ASSUMPTION: {_ASSUMED_IN_TOKENS}in/{_ASSUMED_OUT_TOKENS}out tokens "
                f"@ ${_ASSUMED_USD_PER_1M_IN}/1M in, ${_ASSUMED_USD_PER_1M_OUT}/1M out"
            ),
        },
        call_preds,
    )


def evaluate_aegis_cascade(
    calls: Sequence[GeneratedCall],
    *,
    pack: PolicyPack,
    scorer: Tier2Scorer,
    judge: OfflineEnsembleJudge,
    thresholds: Mapping[str, float],
    band_delta: float = 0.12,
    random_audit_rate: float = 0.02,
    seed: int = 42,
    judge_baseline_total_calls: int | None = None,
) -> tuple[dict[str, Any], list[int]]:
    """System C: Full Tier-1 -> Tier-2 -> Router -> selective Tier-3 AegisTrace cascade."""
    runner = MonitorRunner(pack, cap_store=CapStore())
    redactor = PIIEngine()
    rule_map = {r.id: r for r in pack.rules}
    rcfg = RouterConfig(
        band_delta=band_delta,
        random_audit_rate=random_audit_rate,
        seed=seed,
    )

    t0 = time.perf_counter()
    preds: list[set[str]] = []
    prob_list: list[float] = []
    any_truth_list: list[int] = []
    judge_calls = 0
    escalated_calls = 0
    reason_counts: dict[str, int] = {
        "tier1_critical": 0,
        "tool_anomaly": 0,
        "monitors_unverified": 0,
        "conflicting_duplicate": 0,
        "semantic_cue": 0,
        "uncertainty_band": 0,
        "tier2_positive": 0,
        "random_audit": 0,
    }
    rand_sampled = 0
    rand_missed = 0

    for gc in calls:
        red = redactor.redact_call(gc.record)
        mres = runner.evaluate_call(
            red.record, pii_events=red.events, connected=is_call_connected(gc.record)
        )
        hit_rules = {v.rule_id for v in mres.violations}
        scores = scorer.score_call(red.record)
        t1_crit = any(v.severity == "critical" for v in mres.violations)
        mon_unv = mres.unverified_reason is not None or mres.unsupported_language

        decision = route_call(
            call_id=red.record.call_id,
            agent_version=red.record.agent_version,
            tier1_critical=t1_crit,
            tier2_scores=scores,
            thresholds=thresholds,
            tool_anomalies_count=len(mres.tool_anomalies),
            monitors_unverified=mon_unv,
            conflicting_duplicate=False,
            semantic_hits=mres.semantic_hits,
            config=rcfg,
        )

        truth_set = gc.violated_policies()
        any_truth_list.append(1 if truth_set else 0)
        prob_list.append(max(scores.values(), default=0.0))

        if decision.escalate:
            escalated_calls += 1
            for r in decision.reasons:
                reason_counts[r] = reason_counts.get(r, 0) + 1
            pii_tuples = tuple((e.type, e.turn_idx, e.speaker) for e in red.events)
            view = CallView.from_record(red.record, pii_events=pii_tuples)
            for pid in _JUDGE_TARGET_POLICIES:
                rdef = rule_map.get(pid)
                pref = PolicyRef(
                    rule_id=pid,
                    severity=rdef.severity if rdef is not None else "high",
                    description=rdef.description if rdef is not None else pid,
                )
                jres = judge.judge(view, pref, [])
                judge_calls += 1
                if jres.verdict == "VIOLATION":
                    hit_rules.add(pid)
        elif decision.random_audit_selected:
            pass

        if decision.random_audit_selected:
            rand_sampled += 1
            # Residual miss rate measures violations escaping non-random risk routing
            if truth_set and not (truth_set & hit_rules):
                rand_missed += 1

        preds.append(hit_rules)

    elapsed = time.perf_counter() - t0
    tbl = compute_policy_table(calls, preds)
    full_judge_ref = (
        judge_baseline_total_calls
        if judge_baseline_total_calls is not None
        else len(calls) * len(_JUDGE_ALL_POLICIES)
    )
    saved_pct = (
        max(0.0, 100.0 * (1.0 - judge_calls / float(full_judge_ref)))
        if full_judge_ref > 0
        else 0.0
    )
    calls_per_eval = judge_calls / float(max(1, len(calls)))
    modeled_per_100k = round(100_000.0 * calls_per_eval * _USD_PER_JUDGE_CALL, 2)
    residual_ci = list(wilson_ci(rand_missed, rand_sampled) or ()) if rand_sampled > 0 else None

    call_preds = [1 if s else 0 for s in preds]
    return (
        {
            "system": "aegis_cascade",
            **tbl,
            "total_calls": len(calls),
            "judge_calls": judge_calls,
            "escalated_calls": escalated_calls,
            "escalation_rate_pct": round(100.0 * escalated_calls / float(max(1, len(calls))), 2),
            "escalation_reasons": reason_counts,
            "judge_calls_saved_pct": round(saved_pct, 2),
            "elapsed_s": round(elapsed, 4),
            "modeled_llm_cost_usd_per_100k": modeled_per_100k,
            "ece_15bin": expected_calibration_error(prob_list, any_truth_list, n_bins=15),
            "brier_score": brier_score(prob_list, any_truth_list),
            "residual_audit": {
                "sampled": rand_sampled,
                "missed": rand_missed,
                "miss_rate": (rand_missed / float(rand_sampled)) if rand_sampled > 0 else None,
                "wilson_95": residual_ci,
            },
        },
        call_preds,
    )


def compare_three_systems(
    calls: Sequence[GeneratedCall],
    *,
    pack: PolicyPack,
    scorer: Tier2Scorer,
    judge: OfflineEnsembleJudge,
    thresholds: Mapping[str, float],
    seed: int = 42,
) -> dict[str, Any]:
    """Run Baseline A (keywords), B (judge-all), and C (AegisTrace) on the exact same calls."""
    kw = _predict_keyword_only(calls, pack=pack)
    j_all, j_preds = _predict_judge_everything(calls, pack=pack, judge=judge)
    cascade, c_preds = evaluate_aegis_cascade(
        calls,
        pack=pack,
        scorer=scorer,
        judge=judge,
        thresholds=thresholds,
        seed=seed,
        judge_baseline_total_calls=int(j_all["judge_calls"]),
    )
    cascade["kappa_vs_judge"] = cohens_kappa(j_preds, c_preds)
    return {
        "keyword_only": kw,
        "judge_everything": j_all,
        "aegis_cascade": cascade,
    }


def summarize_bootstrap(values: Sequence[float], *, seed: int) -> dict[str, Any]:
    """Return mean and seeded 95% bootstrap CI over multi-seed metric samples."""
    if not values:
        return {"mean": None, "ci_95": None, "values": []}
    ci = bootstrap_ci(values, seed=seed, n_boot=500)
    return {
        "mean": sum(values) / len(values),
        "ci_95": list(ci) if ci is not None else None,
        "values": [float(v) for v in values],
    }
