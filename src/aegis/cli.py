"""Command-line interface for AegisTrace."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.calibrate.conformal import calibrate_conformal
from aegis.eval.bench import run_benchmark, run_demo
from aegis.gen.generator import generate_dataset, generate_mutation_report, write_dataset_jsonl
from aegis.ingest.ingestor import ingest_path
from aegis.ledger.verify import replay_call, verify_ledger
from aegis.normalize.redact import PIIEngine
from aegis.pipeline import AuditConfig, reaudit_database, run_audit_path, run_demo_stub
from aegis.policy.dsl import load_policy_pack, pack_content_hash
from aegis.policy.lint import lint_policy_yaml
from aegis.queue.sqlite_queue import SQLiteQueue
from aegis.report.html_report import render_html_report
from aegis.score.logreg import Tier2Scorer

SUBCOMMANDS: tuple[str, ...] = (
    "ingest",
    "audit",
    "report",
    "verify",
    "replay",
    "policy",
    "calibrate",
    "bench",
    "redteam",
    "demo",
)


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argparse parser with all AegisTrace subcommands."""
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="AegisTrace: AI Voice Agent Safety and Invariant Verification",
    )
    parser.add_argument("--version", action="version", version=f"aegis {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    for name in SUBCOMMANDS:
        sub = subparsers.add_parser(name, help=f"Run AegisTrace '{name}' command.")
        _add_common_flags(sub)
        if name == "demo":
            sub.add_argument(
                "--budget-seconds",
                type=int,
                default=None,
                help="Time budget in seconds for the end-to-end demo workload.",
            )
            sub.add_argument("--out", default="out", help="Output directory.")
        elif name == "bench":
            sub.add_argument(
                "--out",
                default=None,
                help="Output directory for metrics and report.",
            )
            sub.add_argument(
                "--budget-seconds",
                type=int,
                default=150,
                help="Benchmark time budget.",
            )
        elif name == "report":
            sub.add_argument("--metrics", default=None, help="Path to metrics.json.")
            sub.add_argument("--out", default=None, help="Output report.html path.")
        elif name == "audit":
            sub.add_argument("--input", default=None, help="Input JSONL/JSON file or directory.")
            sub.add_argument("--out", default="out", help="Output directory.")
            sub.add_argument("--pack", default="policies/pack_v1.yaml", help="Policy pack path.")
            sub.add_argument(
                "--model", default="data/models/tier2_v1.npz", help="Tier-2 weights path."
            )
            sub.add_argument("--workers", type=int, default=1, help="Number of spawned workers.")
            sub.add_argument("--batch-size", type=int, default=100, help="Lease batch size.")
            sub.add_argument("--seed", type=int, default=42, help="Deterministic seed.")
            sub.add_argument("--db", default=None, help="Existing SQLite DB for --reaudit.")
            sub.add_argument(
                "--reaudit",
                action="store_true",
                default=False,
                help="Re-audit calls in --db under --pack without mutating prior verdicts.",
            )
        elif name == "verify":
            sub.add_argument(
                "--ledger", default=None, help="Path to ledger (.jsonl or .db) to verify."
            )
            sub.add_argument(
                "--anchors", default=None, help="Optional anchors.json for truncation checks."
            )
        elif name == "replay":
            sub.add_argument("call_id", nargs="?", default=None, help="Call ID to replay.")
            sub.add_argument("--db", default="out/aegis.db", help="SQLite ledger/queue DB path.")
            sub.add_argument("--pack", default=None, help="Target policy pack content hash.")
            sub.add_argument("--policies", default="policies", help="Policy packs directory.")
            sub.add_argument(
                "--model", default="data/models/tier2_v1.npz", help="Tier-2 weights path."
            )
            sub.add_argument("--seed", type=int, default=42, help="Sampling seed.")
        elif name == "ingest":
            sub.add_argument("--input", default=None, help="JSONL, JSON file, or directory.")
            sub.add_argument("--db", default="out/aegis.db", help="SQLite queue database path.")
            sub.add_argument(
                "--shards",
                type=int,
                default=4,
                help="Number of deterministic shards.",
            )
        elif name == "policy":
            sub.add_argument(
                "policy_action",
                nargs="?",
                choices=("lint", "backtest"),
                default=None,
                help="Policy sub-action.",
            )
            sub.add_argument(
                "--pack",
                default="policies/pack_v1.yaml",
                help="Path to YAML policy pack.",
            )
        elif name == "redteam":
            sub.add_argument("--seed", type=int, default=42, help="PRNG seed.")
            sub.add_argument("--n", type=int, default=100, help="Number of synthetic calls.")
            sub.add_argument(
                "--prevalence",
                type=float,
                default=0.10,
                help="Violation prevalence in [0, 1].",
            )
            sub.add_argument("--out", default=None, help="Output directory for dataset.jsonl.")
            sub.add_argument(
                "--mutation-report",
                action="store_true",
                default=False,
                help="Compute per-mutation detection rates.",
            )
        elif name == "calibrate":
            sub.add_argument("--run", action="store_true", default=False, help="Run calibration.")
            sub.add_argument("--alpha", type=float, default=0.05, help="Target miscoverage.")
            sub.add_argument("--seed", type=int, default=2026, help="Calibration data seed.")
            sub.add_argument("--n", type=int, default=600, help="Split size for cal/test.")
            sub.add_argument(
                "--model",
                default="data/models/tier2_v1.npz",
                help="Trained Tier-2 weights path.",
            )

    return parser


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, sort_keys=True))
    else:
        cmd = payload["command"]
        status = payload["status"]
        ver = payload["version"]
        print(f"aegis {ver} [{cmd}]: status={status} (offline, network_enabled=False)")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    command: str = args.command

    if command == "demo":
        if args.budget_seconds is None:
            payload = run_demo_stub(budget_seconds=150)
            payload["version"] = __version__
        else:
            payload = run_demo(budget_seconds=int(args.budget_seconds), out_dir=args.out)
            payload["version"] = __version__
            if not bool(args.json):
                print(payload["scaled_notice"])
            _emit(payload, bool(args.json))
            return 0 if payload["status"] == "ok" else 1
    elif command == "bench" and args.out is not None:
        metrics = run_benchmark(out_dir=args.out)
        payload = {
            "command": "bench",
            "status": "ok",
            "version": __version__,
            "network_enabled": False,
            "summary": metrics["summary"],
            "baselines": {
                k: {
                    "macro_f1": v["macro_f1"],
                    "micro_recall": v["micro_recall"],
                    "judge_calls": v["judge_calls"],
                    "judge_calls_saved_pct": v["judge_calls_saved_pct"],
                }
                for k, v in metrics["baselines"].items()
            },
            "dev_vs_holdout": metrics["dev_vs_holdout"],
            "latency": metrics["latency"],
            "metrics_path": str(Path(args.out) / "metrics.json"),
            "report_path": str(Path(args.out) / "report.html"),
        }
    elif command == "report" and (args.metrics is not None or args.out is not None):
        metrics_path = Path(args.metrics) if args.metrics is not None else Path("out/metrics.json")
        out_html = Path(args.out) if args.out is not None else Path("out/report.html")
        loaded_metrics: dict[str, Any] = json.loads(metrics_path.read_text(encoding="utf-8"))
        rendered = render_html_report(loaded_metrics, output_path=out_html)
        payload = {
            "command": "report",
            "status": "ok",
            "version": __version__,
            "network_enabled": False,
            "report_path": str(rendered),
        }
    elif command == "audit" and (args.input is not None or args.reaudit):
        if args.reaudit:
            db_target = args.db if args.db is not None else f"{args.out}/aegis.db"
            summary = reaudit_database(
                db_path=db_target,
                pack_path=args.pack,
                out_dir=args.out,
                seed=int(args.seed),
                model_path=args.model,
            )
        else:
            summary = run_audit_path(
                args.input,
                out_dir=args.out,
                config=AuditConfig(
                    num_workers=int(args.workers),
                    batch_size=int(args.batch_size),
                    seed=int(args.seed),
                    pack_path=args.pack,
                    model_path=args.model,
                ),
            )
        payload = {
            "command": "audit",
            "version": __version__,
            "network_enabled": False,
            **asdict(summary),
        }
    elif command == "verify" and args.ledger is not None:
        vres = verify_ledger(args.ledger, anchors_path=args.anchors)
        payload = {
            "command": "verify",
            "status": "ok" if vres.ok else "tampered",
            "version": __version__,
            "network_enabled": False,
            **asdict(vres),
        }
        _emit(payload, bool(args.json))
        return 0 if vres.ok else 1
    elif command == "replay" and args.call_id is not None and args.pack is not None:
        rep = replay_call(
            db_path=args.db,
            call_id=args.call_id,
            pack_hash=args.pack,
            policies_dir=args.policies,
            model_path=args.model,
            seed=int(args.seed),
        )
        payload = {
            "command": "replay",
            "status": "ok" if rep["match"] else "mismatch",
            "version": __version__,
            "network_enabled": False,
            **rep,
        }
        _emit(payload, bool(args.json))
        return 0 if rep["match"] else 1
    elif command == "ingest" and args.input is not None:
        queue = SQLiteQueue(args.db, num_shards=int(args.shards))
        stats = ingest_path(args.input, queue, num_shards=int(args.shards), redactor=PIIEngine())
        cons = queue.conservation()
        payload = {
            "command": "ingest",
            "status": "ok",
            "version": __version__,
            "network_enabled": False,
            **asdict(stats),
            "conservation": asdict(cons),
        }
    elif command == "policy" and args.policy_action == "lint":
        yaml_text = Path(args.pack).read_text(encoding="utf-8")
        report = lint_policy_yaml(yaml_text)
        pack_hash = pack_content_hash(load_policy_pack(args.pack)) if report.ok else ""
        payload = {
            "command": "policy",
            "action": "lint",
            "status": "ok" if report.ok else "error",
            "version": __version__,
            "network_enabled": False,
            "pack_hash": pack_hash,
            "errors": [asdict(e) for e in report.errors],
            "warnings": [asdict(w) for w in report.warnings],
        }
        _emit(payload, bool(args.json))
        return 0 if report.ok else 1
    elif command == "redteam" and (args.out is not None or args.mutation_report):
        if args.mutation_report:
            mut_rep = generate_mutation_report(
                seed=int(args.seed),
                n=int(args.n),
                prevalence=float(args.prevalence),
            )
            payload = {
                "command": "redteam",
                "status": "ok",
                "version": __version__,
                "network_enabled": False,
                "seed": int(args.seed),
                "n": int(args.n),
                "mutation_report": mut_rep,
            }
        else:
            calls = generate_dataset(
                seed=int(args.seed),
                n=int(args.n),
                prevalence=float(args.prevalence),
                split="redteam",
            )
            out_file = write_dataset_jsonl(calls, args.out)
            payload = {
                "command": "redteam",
                "status": "ok",
                "version": __version__,
                "network_enabled": False,
                "seed": int(args.seed),
                "count": len(calls),
                "output_path": str(out_file),
            }
    elif command == "calibrate" and args.run:
        pack = load_policy_pack("policies/pack_v1.yaml")
        p_hash = pack_content_hash(pack)
        scorer = Tier2Scorer.load(args.model)
        cal_calls = generate_dataset(
            seed=int(args.seed), n=int(args.n), prevalence=0.40, split="cal"
        )
        test_calls = generate_dataset(
            seed=int(args.seed) + 500, n=int(args.n), prevalence=0.40, split="test"
        )
        cards: dict[str, dict[str, Any]] = {}
        for pol in ("P08", "P10", "P12", "P13"):
            cal_pos = [
                scorer.score_call(gc.record)[pol]
                for gc in cal_calls
                if pol in gc.violated_policies()
            ]
            test_pos = [
                scorer.score_call(gc.record)[pol]
                for gc in test_calls
                if pol in gc.violated_policies()
            ]
            if len(cal_pos) >= 1:
                try:
                    card = calibrate_conformal(
                        policy_id=pol,
                        cal_pos_scores=cal_pos,
                        test_pos_scores=test_pos,
                        alpha=float(args.alpha),
                        pack_hash=p_hash,
                        data_seeds=(int(args.seed), int(args.seed) + 500),
                    )
                    cards[pol] = asdict(card)
                except ValueError as exc:
                    cards[pol] = {"error": str(exc)}
        payload = {
            "command": "calibrate",
            "status": "ok",
            "version": __version__,
            "network_enabled": False,
            "cards": cards,
        }
    else:
        payload = {
            "command": command,
            "status": "stub",
            "version": __version__,
            "network_enabled": False,
        }

    _emit(payload, bool(args.json))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
