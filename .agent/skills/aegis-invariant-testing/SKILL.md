---
name: aegis-invariant-testing
description: Phase P7 of AegisTrace. Hardens the project with the complete invariant suite I-01 to I-15, property-based, metamorphic, chaos (kill -9) and adversarial tests, plus the edge-case coverage matrix that fails the build if any of E01-E45 has no test. Use when the user asks to finish tests, prove invariants, make sure no edge case is left, run chaos tests, check coverage, or before benchmarking and submission.
---

# P7: Invariant and edge-case hardening

## Mandatory structure
- Every invariant has its own file `tests/invariant/test_iXX_*.py` (see `aegis-orchestrator/references/invariants.md`), marked `@pytest.mark.invariant`.
- Every edge case E01..E45 has >= 1 test marked `@pytest.mark.edge("Exx")`. Multiple IDs allowed: `@pytest.mark.edge("E03","E07")`.
- `scripts/edge_matrix.py`: parse all tests with `ast`, collect edge markers, compare to the ID list in `references/edge_cases.md`, print a table `Exx | test names`, exit 1 listing any missing ID. Run in CI. This is the enforcement of "no edge case left".

## Test kinds to add beyond earlier phases
1. Metamorphic (`tests/property/test_metamorphic.py`): verdict unchanged under insertion of silence turns, filler words, case changes, whitespace changes, splitting a turn into two with same speaker, renaming call_id, shuffling call processing order; verdict MUST change (or evidence grow) when a violating phrase is inserted.
2. Chaos (`tests/chaos/`): a harness that launches the pipeline on 5k calls with a seeded schedule of `SIGKILL`s to random workers (including mid-ledger write), restarts until drained, then asserts I-01, I-02, I-07 and that DLQ only contains injected poison. Also disk-full simulation (tmpfs of small size) and a locked DB (E39).
3. Adversarial (`tests/adversarial/`): E25-E30 families using the red-team mutation operators; assert verdicts are as labelled and that judge-instruction injection never changes a verdict.
4. Pathological resources (I-12): subprocess with `resource.setrlimit` (memory) and `timeout`; assert REJECTED or UNVERIFIED rather than hang or OOM.
5. Golden regression: `tests/golden/` frozen expected verdicts for the hand-written gold200 and per-policy positives/negatives; changes require editing the golden file in a separate commit.
6. Statistical tests (I-14, I-15) use fixed seeds and report p-values; tolerances documented in the test docstring, never loosened to make a test pass without logging in AI_LOG.md why.

## Quality gates
`pytest --cov=src/aegis --cov-fail-under=90` on core packages (automata, monitors, verdict, ledger, queue, calibrate). `ruff check`, `mypy --strict src`. Whole suite < 2 minutes in light mode; `make test-heavy` (1M-trace differential) allowed to take longer and is run manually before submission, with the result recorded.
Flaky tests are bugs: run the suite 3 times in a row with different `PYTHONHASHSEED` values EXCEPT the pinned one to confirm no hidden nondeterminism, then keep the pinned seed in CI.

## Anti-cheating rule
Never delete, skip, xfail, or loosen a failing test to get green. Fix the code. If a test is genuinely wrong, explain why in BUILD_STATUS.md and AI_LOG.md.

## Gate
`make test-all && python scripts/edge_matrix.py` exit 0; commit `P7: invariant hardening`.
