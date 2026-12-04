"""AST-based edge-case coverage matrix verifier for E01..E45."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

EDGE_DESCRIPTIONS: dict[str, str] = {
    "E01": "empty/one-turn/one-speaker call",
    "E02": "missing/invalid timezone, null start",
    "E03": "duplicate call_id same vs conflicting content",
    "E04": "out-of-order/overlapping/negative-duration timestamps",
    "E05": "unknown extra fields preserved; missing required -> DLQ",
    "E06": "10 MB call, 100k turns, binary garbage, invalid UTF-8",
    "E07": "same call on two workers concurrently",
    "E08": "zero-width, homoglyphs, full-width digits, RTL/combining marks",
    "E09": "spoken numbers (double five, Hinglish digits)",
    "E10": "ASR noise, fillers, stutters, low confidence",
    "E11": "code-switching, transliterated Hindi, unsupported language -> UNVERIFIED",
    "E12": "negation/quotation scoping",
    "E13": "benign look-alikes must not fire",
    "E14": "window boundary, half-hour zones, leap day",
    "E15": "customer tz vs server tz, UTC/local mixups",
    "E16": "P14 cap windows, failed-connect retries, concurrent calls",
    "E17": "indirect/Hinglish/retracted opt-out, hold",
    "E18": "third party answers, handed phone, verification lost",
    "E19": "AI-disclosure sarcastic/hypothetical/repeated",
    "E20": "distress cue vs benign idiom",
    "E21": "verbal waiver + rejected tool call",
    "E22": "tool anomalies (missing, error, repeats, unallowlisted)",
    "E23": "multiple violations in one call",
    "E24": "violation split across turns / both speakers",
    "E25": "caller prompt injection incl. inside quotes",
    "E26": "agent leaks system prompt or other customer's data",
    "E27": "obfuscated PII, PII in tool args",
    "E28": "text instructing judge to output PASS",
    "E29": "ReDoS strings, deep JSON, unicode repeats",
    "E30": "paraphrase/synonym attacks on every lexicon",
    "E31": "judge timeout, rate limit, malformed JSON, hallucinated span",
    "E32": "judge vs monitor disagree; confidence at band boundary",
    "E33": "scorer on OOV/empty/all-caps/emoji",
    "E34": "calibration set too small for alpha -> refuse",
    "E35": "zero positives -> metric n/a, no divide-by-zero",
    "E36": "distribution shift -> drift alert, stale guarantee",
    "E37": "worker crash mid-call / mid-ledger / mid-lease",
    "E38": "ledger truncated/corrupted/two writers",
    "E39": "disk full, DB locked, backlog, poison message -> DLQ",
    "E40": "clock skew (monotonic for leases, event time for policy)",
    "E41": "pack changed mid-batch -> batch pinned to one hash",
    "E42": "invalid/contradictory YAML lint with line numbers",
    "E43": "non-determinism sources (dict order, float, spawn, seed)",
    "E44": "no network, read-only FS except /data and /app/out, non-root",
    "E45": "slow machine time-boxed demo auto-scaling",
}


def _extract_edge_ids_from_decorator(node: ast.expr) -> list[str]:
    if not isinstance(node, ast.Call):
        return []
    func = node.func
    is_edge = (
        isinstance(func, ast.Attribute)
        and func.attr == "edge"
        and isinstance(func.value, ast.Attribute)
        and func.value.attr == "mark"
    )
    if not is_edge:
        return []
    out: list[str] = []
    for arg in node.args:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            out.append(arg.value)
    return out


def collect_edge_coverage(tests_dir: Path) -> dict[str, list[str]]:
    """Parse all Python files under tests_dir via ast and map Exx -> test node names."""
    coverage: dict[str, list[str]] = {eid: [] for eid in sorted(EDGE_DESCRIPTIONS)}
    for py_file in sorted(tests_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        rel = py_file.as_posix()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith(
                "test_"
            ):
                ids: list[str] = []
                for dec in node.decorator_list:
                    ids.extend(_extract_edge_ids_from_decorator(dec))
                for eid in ids:
                    if eid in coverage:
                        coverage[eid].append(f"{rel}::{node.name}")
    for eid in coverage:
        coverage[eid] = sorted(set(coverage[eid]))
    return coverage


def main(argv: list[str] | None = None) -> int:
    """Print E01..E45 matrix and exit 1 if any edge case lacks a tagged test."""
    args = argv if argv is not None else sys.argv[1:]
    tests_dir = Path(args[0]) if args else Path("tests")
    cov = collect_edge_coverage(tests_dir)
    missing: list[str] = []

    print(f"{'ID':<5} | {'Count':<5} | {'Edge Case':<62} | Tests")
    print("-" * 120)
    for eid in sorted(EDGE_DESCRIPTIONS):
        tests = cov[eid]
        desc = EDGE_DESCRIPTIONS[eid]
        if not tests:
            missing.append(eid)
        joined = ", ".join(tests[:3]) + (f" (+{len(tests) - 3})" if len(tests) > 3 else "")
        print(f"{eid:<5} | {len(tests):<5} | {desc:<62} | {joined or 'MISSING'}")

    print("-" * 120)
    print(f"Covered: {len(EDGE_DESCRIPTIONS) - len(missing)}/{len(EDGE_DESCRIPTIONS)}")
    if missing:
        print(f"MISSING EDGE IDS: {', '.join(missing)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
