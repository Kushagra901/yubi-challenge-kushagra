---
name: aegis-benchmark-report
description: Phase P8 of AegisTrace. Builds the evaluation harness, honest benchmarks (precision, recall, F1 per policy, kappa, ECE, conformal coverage, latency percentiles, throughput, cost per call, residual miss rate), baselines, bootstrap confidence intervals, environment capture, the time-boxed demo for make run, and the static single-file HTML report. Use whenever the user asks for metrics, benchmarks, performance numbers, the report UI, the demo, throughput at 100,000 calls, or anything about make run timing.
---

# P8: Benchmarks, demo, report

## Evaluation harness (`src/aegis/eval/`)
- `metrics.py`: per-policy confusion matrices, precision, recall, F1 with Wilson CIs; undefined values are `None` (E35). Kappa (judge vs labels), ECE, Brier, conformal coverage via the CalibrationCard, residual miss rate from random audit with Wilson interval, per-mutation-operator detection table, per-agent-version violation rates and drift stats.
- Three systems on the SAME data and seeds: (a) keyword-only baseline, (b) judge-on-everything (measure real offline-judge time; ALSO model an LLM judge cost with explicit stated assumptions, clearly labelled as a model), (c) AegisTrace cascade. Report judge calls saved.
- Prevalence sweep (0.5, 2, 10 percent) and 5 seeds; bootstrap 95 percent CIs (seeded).
- Dev vs HOLDOUT comparison table: report the drop honestly. A large drop is a finding to explain, not hide.
- Latency: per-call Tier-1 and end-to-end, p50/p95/p99 from >= 20k calls after 1k warm-up; throughput in calls/s with 1, 2, 4, N workers (scaling curve).
- `env.py` captures CPU model, core count, RAM, OS, Python and library versions, git SHA, pack hash, seeds, and prints it at the top of every metrics output and inside `out/metrics.json`.

## Time-boxed demo (`aegis demo --budget-seconds 150`)
1. Generate 10k sample calls (seeded) + red-team set.
2. Audit with all cores; verify ledger; calibrate; evaluate on test and holdout.
3. Load profile: scale call count up toward 100k, measuring elapsed; before each chunk estimate remaining time and STOP scaling when the budget is at risk. Print exactly what was run: `scaled from 100000 to N calls to stay inside 150s (measured X calls/s)`. Then extrapolate transparently, labelled as extrapolation (E45).
4. Print summary tables, write `out/metrics.json`, `out/report.html`, `out/alerts.jsonl`, `out/anchors.json`.
5. Exit non-zero if any invariant self-check fails (conservation, ledger verify, determinism spot check on 100 calls).
Total wall time including container start target < 170 s on a 4 vCPU laptop; measure on a throttled setting too (docker `--cpus=2`).

## HTML report (`report/html.py`)
One self-contained file, no external assets, light/dark aware. Sections: header with totals, critical alert banner, severity and per-policy breakdown, per-agent-version trend, drilldown showing redacted transcript with highlighted evidence spans and rule id, ledger verification badge, calibration card, drift panel, environment block. Escape all text (no XSS from transcripts, E29). Include a printable view.

## Honesty rules
- Only numbers written by `make bench` may appear anywhere. Synthetic data is labelled synthetic. Targets are not results.
- If a target is missed, report the miss and the diagnosis; do not retune on the holdout.
- Save `out/metrics.json` copy to `docs/bench_run_<date>.json` for the submission appendix.

## Gate
`make bench` and `make run` both succeed offline; `out/report.html` opens and renders; commit `P8: benchmarks report`.
