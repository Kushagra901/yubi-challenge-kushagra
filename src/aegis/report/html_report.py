"""Self-contained XSS-safe HTML report renderer (light/dark/print CSS, no external assets)."""

from __future__ import annotations

import html
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _fmt_float(val: object, digits: int = 3) -> str:
    if val is None:
        return "n/a"
    if isinstance(val, (int, float)):
        return f"{float(val):.{digits}f}"
    return _esc(val)


def _fmt_ci(ci: object) -> str:
    if not isinstance(ci, (list, tuple)) or len(ci) != 2:
        return "n/a"
    return f"[{float(ci[0]):.3f}, {float(ci[1]):.3f}]"


def _render_evidence_badges(evs: Sequence[Mapping[str, Any]]) -> str:
    return " ".join(
        f"<mark title='{_esc(e.get('explanation', ''))}'>"
        f"{_esc(e.get('rule_id', ''))}: {_esc(e.get('redacted_excerpt', ''))}"
        f"</mark>"
        for e in evs
    )


def _render_drilldowns(drilldowns: Sequence[Mapping[str, Any]]) -> str:
    if not drilldowns:
        return "<p class='muted'>No critical or sampled call drilldowns captured.</p>"

    blocks: list[str] = []
    for item in drilldowns:
        cid = _esc(item.get("call_id", "unknown"))
        status = _esc(item.get("status", "UNKNOWN"))
        rules = ", ".join(_esc(r) for r in item.get("violated_rules", [])) or "none"
        ev_by_turn: dict[int, list[Mapping[str, Any]]] = {}
        for ev in item.get("evidence", []):
            tidx = int(ev.get("turn_idx", 0))
            ev_by_turn.setdefault(tidx, []).append(ev)

        turn_rows: list[str] = []
        shown_turns: set[int] = set()
        prev_tidx: int | None = None
        for turn in item.get("turns", []):
            tidx = int(turn.get("idx", 0))
            if prev_tidx is not None and tidx > prev_tidx + 1:
                turn_rows.append(
                    f"<tr><td colspan='3' class='muted'>"
                    f"... turns {prev_tidx + 1}..{tidx - 1} omitted ...</td></tr>"
                )
            prev_tidx = tidx
            shown_turns.add(tidx)
            spk = _esc(turn.get("speaker", ""))
            raw_txt = str(turn.get("text", ""))
            evs = ev_by_turn.get(tidx, [])
            if evs:
                badges = _render_evidence_badges(evs)
                txt_html = f"{_esc(raw_txt)} <span class='ev-tags'>{badges}</span>"
            else:
                txt_html = _esc(raw_txt)
            turn_rows.append(
                f"<tr><td>{tidx}</td><td><code>{spk}</code></td><td>{txt_html}</td></tr>"
            )
        # Ensure evidence for turns outside shown excerpt is never hidden in the report (I-08).
        for tidx in sorted(ev_by_turn.keys()):
            if tidx not in shown_turns:
                badges = _render_evidence_badges(ev_by_turn[tidx])
                turn_rows.append(
                    f"<tr><td>{tidx}</td><td><code>evidence</code></td>"
                    f"<td><span class='ev-tags'>{badges}</span></td></tr>"
                )
        blocks.append(
            "<details open class='card'>"
            f"<summary><strong>{cid}</strong> — <span class='badge badge-{status.lower()}'>"
            f"{status}</span> (rules: {rules})</summary>"
            "<table><thead><tr><th>Turn</th><th>Speaker</th><th>Redacted Text &amp; Evidence"
            "</th></tr></thead><tbody>"
            + "".join(turn_rows)
            + "</tbody></table></details>"
        )
    return "".join(blocks)


def render_html_report(
    metrics: Mapping[str, Any],
    *,
    output_path: str | Path,
) -> Path:
    """Render metrics and redacted call drilldowns into one offline HTML file (E29 XSS-safe)."""
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    summary = metrics.get("summary", {})
    env = metrics.get("environment", {})
    baselines = metrics.get("baselines", {})
    per_policy = metrics.get("per_policy", {})
    dev_holdout = metrics.get("dev_vs_holdout", {})
    cal_cards = metrics.get("calibration_cards", [])
    drift = metrics.get("drift", {})
    latency = metrics.get("latency", {})
    scaling = metrics.get("scaling", [])
    drilldowns = metrics.get("drilldowns", [])
    disclaimer = str(metrics.get("synthetic_disclaimer", "SYNTHETIC DATA EVALUATION."))

    ledger_ok = bool(summary.get("ledger_verified", False))
    badge_cls = "badge-pass" if ledger_ok else "badge-critical"
    badge_txt = "LEDGER VERIFIED" if ledger_ok else "LEDGER UNVERIFIED / TAMPERED"
    crit_cnt = int(summary.get("critical_count", 0))
    crit_banner = (
        f"<div class='alert-banner'>ALERT: {crit_cnt} CRITICAL safety violations detected "
        f"(fail-closed ledger &amp; alerts.jsonl).</div>"
        if crit_cnt > 0
        else "<div class='ok-banner'>No CRITICAL violations in audited sample.</div>"
    )

    baseline_rows: list[str] = []
    for key, label in (
        ("keyword_only", "Baseline A: Keyword-Only"),
        ("judge_everything", "Baseline B: Judge-on-Everything"),
        ("aegis_cascade", "Baseline C: AegisTrace Cascade"),
    ):
        b = baselines.get(key, {})
        if not b:
            continue
        cost_val = b.get("modeled_llm_cost_usd_per_100k")
        cost_str = (
            f"${float(cost_val):.2f}" if isinstance(cost_val, (int, float)) else "offline ($0)"
        )
        baseline_rows.append(
            f"<tr><td>{_esc(label)}</td>"
            f"<td>{_fmt_float(b.get('macro_f1'))}</td>"
            f"<td>{_fmt_float(b.get('micro_recall'))}</td>"
            f"<td>{_esc(b.get('judge_calls', 0))}</td>"
            f"<td>{_fmt_float(b.get('judge_calls_saved_pct', 0.0), 1)}%</td>"
            f"<td>{cost_str}</td></tr>"
        )

    policy_rows: list[str] = []
    for pid in sorted(per_policy.keys()):
        pm = per_policy[pid]
        policy_rows.append(
            f"<tr><td><code>{_esc(pid)}</code></td>"
            f"<td>{int(pm.get('tp', 0))}</td>"
            f"<td>{int(pm.get('fp', 0))}</td>"
            f"<td>{int(pm.get('fn', 0))}</td>"
            f"<td>{int(pm.get('tn', 0))}</td>"
            f"<td>{_fmt_float(pm.get('precision'))}</td>"
            f"<td>{_fmt_float(pm.get('recall'))} {_fmt_ci(pm.get('recall_wilson_95'))}</td>"
            f"<td>{_fmt_float(pm.get('f1'))}</td></tr>"
        )

    cal_rows: list[str] = []
    for card in cal_cards:
        if card.get("vacuous"):
            c_status = "VACUOUS (WARN)"
        elif card.get("stale"):
            c_status = "STALE"
        else:
            c_status = "VALID"
        cal_rows.append(
            f"<tr><td><code>{_esc(card.get('policy_id', ''))}</code></td>"
            f"<td>{_fmt_float(card.get('alpha'), 2)}</td>"
            f"<td>{int(card.get('n_pos', 0))}</td>"
            f"<td>{int(card.get('k', 0))}</td>"
            f"<td>{_fmt_float(card.get('tau'), 4)}</td>"
            f"<td>{_fmt_float(card.get('empirical_recall'))}</td>"
            f"<td>{_fmt_ci(card.get('clopper_pearson_95'))}</td>"
            f"<td>{_esc(c_status)}</td></tr>"
        )

    scale_rows: list[str] = []
    for s in scaling:
        scale_rows.append(
            f"<tr><td>{int(s.get('workers', 1))}</td>"
            f"<td>{int(s.get('calls', 0))}</td>"
            f"<td>{_fmt_float(s.get('elapsed_s'), 2)}s</td>"
            f"<td>{_fmt_float(s.get('calls_per_s'), 1)}</td></tr>"
        )

    libs = json.dumps(env.get("libraries", {}), sort_keys=True)
    stale_badge = (
        "<span class='badge badge-critical'>GUARANTEE STALE (DRIFT)</span>"
        if drift.get("guarantee_stale")
        else "<span class='badge badge-pass'>IN DISTRIBUTION</span>"
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AegisTrace Safety &amp; Invariant Audit Report</title>
<style>
  :root {{
    --bg: #f8fafc; --fg: #0f172a; --card: #ffffff; --border: #cbd5e1;
    --muted: #475569; --accent: #1d4ed8; --crit: #b91c1c; --pass: #15803d;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0f172a; --fg: #f1f5f9; --card: #1e293b; --border: #334155;
      --muted: #94a3b8; --accent: #60a5fa; --crit: #f87171; --pass: #4ade80;
    }}
  }}
  @media print {{
    body {{ background: #fff; color: #000; }}
    .card {{ break-inside: avoid; border: 1px solid #999; }}
  }}
  body {{
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg); color: var(--fg); margin: 0; padding: 1.5rem; line-height: 1.45;
  }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  h1, h2 {{ margin: 1.2rem 0 0.6rem; }}
  .muted {{ color: var(--muted); font-size: 0.92rem; }}
  .grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 0.75rem;
  }}
  .kpi, .card {{
    background: var(--card); border: 1px solid var(--border);
    border-radius: 8px; padding: 0.85rem 1rem; margin-bottom: 1rem;
  }}
  .kpi strong {{ display: block; font-size: 1.45rem; }}
  .alert-banner {{
    background: rgba(185, 28, 28, 0.12); border-left: 4px solid var(--crit);
    padding: 0.8rem 1rem; border-radius: 6px; margin: 1rem 0; font-weight: 600;
  }}
  .ok-banner {{
    background: rgba(21, 128, 61, 0.12); border-left: 4px solid var(--pass);
    padding: 0.8rem 1rem; border-radius: 6px; margin: 1rem 0; font-weight: 600;
  }}
  .badge {{
    display: inline-block; padding: 0.15rem 0.5rem; border-radius: 999px;
    font-size: 0.78rem; font-weight: 700; border: 1px solid currentColor;
  }}
  .badge-pass {{ color: var(--pass); }}
  .badge-critical, .badge-high {{ color: var(--crit); }}
  .badge-unverified, .badge-medium {{ color: #d97706; }}
  table {{ width: 100%; border-collapse: collapse; margin: 0.5rem 0 1rem; font-size: 0.9rem; }}
  th, td {{ border-bottom: 1px solid var(--border); text-align: left; padding: 0.45rem 0.55rem; }}
  th {{ font-weight: 600; }}
  mark {{ background: rgba(250, 204, 21, 0.35); color: inherit; padding: 0 0.25rem; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>AegisTrace Audit &amp; Benchmark Report
      <span class="badge {badge_cls}">{badge_txt}</span>
    </h1>
    <p class="muted">{_esc(disclaimer)} | Pack Hash:
      <code>{_esc(str(env.get('pack_hash', ''))[:16])}</code> |
      Git: <code>{_esc(env.get('git_sha', 'unknown'))}</code>
    </p>
  </header>

  {crit_banner}

  <section class="grid">
    <div class="kpi"><span class="muted">Total Calls</span>
      <strong>{int(summary.get('total_calls', 0))}</strong></div>
    <div class="kpi"><span class="muted">Critical</span>
      <strong>{crit_cnt}</strong></div>
    <div class="kpi"><span class="muted">Unverified</span>
      <strong>{int(summary.get('unverified_count', 0))}</strong></div>
    <div class="kpi"><span class="muted">Pass</span>
      <strong>{int(summary.get('pass_count', 0))}</strong></div>
    <div class="kpi"><span class="muted">Ledger Entries</span>
      <strong>{int(summary.get('ledger_entries', 0))}</strong></div>
  </section>

  <h2>Three-System Baseline Comparison</h2>
  <p class="muted">Modelled LLM assumption (if enabled remotely): 900 input + 120 output tokens/call
  at $0.15/1M input and $0.60/1M output (offline runs use CPU only at $0 external API cost).</p>
  <table>
    <thead><tr><th>System</th><th>Macro F1</th><th>Micro Recall</th>
    <th>Judge Calls</th><th>Calls Saved</th><th>Est. API Cost / 100k</th></tr></thead>
    <tbody>{''.join(baseline_rows) or '<tr><td colspan="6">n/a</td></tr>'}</tbody>
  </table>
  <div class="card">
    Cascade Escalation Rate:
    <strong>{_fmt_float(baselines.get('aegis_cascade', {}).get('escalation_rate_pct'), 2)}%</strong>
    ({_esc(baselines.get('aegis_cascade', {}).get('escalated_calls', 'n/a'))} /
    {_esc(baselines.get('aegis_cascade', {}).get('total_calls', 'n/a'))} eval calls) |
    Eval Reasons: <code>{_esc(
        json.dumps(baselines.get('aegis_cascade', {}).get('escalation_reasons', {}), sort_keys=True)
    )}</code><br>
    Ledger Escalation Rate:
    <strong>{_fmt_float(summary.get('routing', {}).get('escalation_rate_pct'), 2)}%</strong>
    ({_esc(summary.get('routing', {}).get('escalated_calls', 'n/a'))} /
    {_esc(summary.get('routing', {}).get('total_calls', 'n/a'))} audited calls) |
    Ledger Reasons: <code>{_esc(
        json.dumps(summary.get('routing', {}).get('reason_counts', {}), sort_keys=True)
    )}</code>
  </div>

  <h2>Dev vs Holdout Generalization</h2>
  <div class="card">
    Dev Macro F1: <strong>{_fmt_float(dev_holdout.get('dev_macro_f1'))}</strong> |
    Holdout Macro F1: <strong>{_fmt_float(dev_holdout.get('holdout_macro_f1'))}</strong> |
    Generalization Drop: <strong>{_fmt_float(dev_holdout.get('drop_macro_f1'))}</strong>
  </div>

  <h2>Per-Policy Confusion &amp; Wilson 95% CIs</h2>
  <p class="muted">Evaluated on {_esc(metrics.get('per_policy_eval', {}).get('n_calls', 'dev'))}
  labelled calls
  (prevalence={_esc(metrics.get('per_policy_eval', {}).get('prevalence', 'n/a'))}).</p>
  <table>
    <thead><tr><th>Policy</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th>
    <th>Precision</th><th>Recall (95% CI)</th><th>F1</th></tr></thead>
    <tbody>{''.join(policy_rows) or '<tr><td colspan="8">n/a</td></tr>'}</tbody>
  </table>

  <h2>Conformal Calibration Cards</h2>
  <table>
    <thead><tr><th>Policy</th><th>Alpha</th><th>cal n+</th><th>k</th><th>tau</th>
    <th>Emp Recall</th><th>Clopper-Pearson 95% CI</th><th>Status</th></tr></thead>
    <tbody>{''.join(cal_rows) or '<tr><td colspan="8">n/a</td></tr>'}</tbody>
  </table>

  <h2>Distribution Shift &amp; Drift Watch {stale_badge}</h2>
  <div class="card">
    PSI: <strong>{_fmt_float(drift.get('psi'), 4)}</strong> |
    Two-sample KS D: <strong>{_fmt_float(drift.get('ks_d'), 4)}</strong>
    (p={_fmt_float(drift.get('ks_p'), 4)}) |
    Page-Hinkley Triggered: <strong>{_esc(drift.get('page_hinkley_triggered', False))}</strong>
  </div>

  <h2>Latency &amp; Multi-Worker Scaling</h2>
  <div class="card">
    Tier-1 p50/p95/p99 (ms):
    <strong>{_fmt_float(latency.get('tier1_p50_ms'), 3)} /
    {_fmt_float(latency.get('tier1_p95_ms'), 3)} /
    {_fmt_float(latency.get('tier1_p99_ms'), 3)}</strong> |
    E2E Cascade p50/p95/p99 (ms):
    <strong>{_fmt_float(latency.get('e2e_p50_ms'), 3)} /
    {_fmt_float(latency.get('e2e_p95_ms'), 3)} /
    {_fmt_float(latency.get('e2e_p99_ms'), 3)}</strong>
  </div>
  <table>
    <thead><tr><th>Workers</th><th>Calls</th><th>Elapsed</th>
    <th>Throughput (calls/s)</th></tr></thead>
    <tbody>{''.join(scale_rows) or '<tr><td colspan="4">n/a</td></tr>'}</tbody>
  </table>

  <h2>Redacted Transcript Drilldowns</h2>
  {_render_drilldowns(drilldowns)}

  <h2>Environment Block</h2>
  <div class="card">
    <code>CPU={_esc(env.get('cpu_model'))} | Cores={_esc(env.get('cpu_cores'))} |
    RAM_MB={_esc(env.get('ram_total_mb'))} | OS={_esc(env.get('os'))} |
    Python={_esc(env.get('python_version'))} | Container={_esc(env.get('in_container'))} |
    Seeds={_esc(env.get('seeds'))} | Libs={_esc(libs)}</code>
  </div>
</div>
</body>
</html>
"""
    out_file.write_text(doc, encoding="utf-8")
    return out_file
