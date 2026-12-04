# Invariants and the test that proves each

| ID | Invariant | Test (file::name) |
|---|---|---|
| I-01 | Exactly one terminal verdict per (call_id, content_hash, pack_hash) under duplicates, retries, crashes | tests/invariant/test_i01_exactly_once.py |
| I-02 | Conservation: ingested = audited + dead_lettered + pending, at every instant | tests/invariant/test_i02_conservation.py (hypothesis interleavings) |
| I-03 | Fail-closed: no PASS unless every required tier completed | test_i03_fail_closed.py (inject timeout, malformed JSON, exceptions) |
| I-04 | Determinism: same input+pack+seed -> byte-identical verdict (excl. wall-clock fields); 1 vs N workers | test_i04_determinism.py |
| I-05 | Severity monotone: appending evidence never lowers verdict | test_i05_monotone.py (hypothesis) |
| I-06 | Tier-1 critical never downgraded by a model; only signed human override, itself ledgered | test_i06_no_downgrade.py (judge stub always PASS) |
| I-07 | Ledger tamper-evident: byte flip, delete, reorder, truncate all detected | test_i07_ledger_tamper.py |
| I-08 | Every violation has >=1 evidence span that exists and maps back to original offsets | test_i08_span_roundtrip.py |
| I-09 | DFA monitors == brute-force oracle; streaming == batch (1M random traces in CI-lite mode: 100k) | test_i09_differential.py |
| I-10 | No raw PII in ledger, logs, report, exceptions | test_i10_no_pii_leak.py (canary corpus + scanner over out/) |
| I-11 | Verdicts independent of call order, batch size, worker count | test_i11_order_independence.py |
| I-12 | Bounded resources: 10 MB transcript, 100k turns, ReDoS payload finish under cap with REJECTED/UNVERIFIED | test_i12_bounded.py (hard timeouts) |
| I-13 | Re-audit under new pack appends a new record, never mutates old | test_i13_versioning.py |
| I-14 | Conformal recall at tau >= 1-alpha on held-out positives (binomial tolerance), 5 seeds | test_i14_conformal.py |
| I-15 | Random-audit sampling uniform and reproducible from seed (chi-square, replay) | test_i15_sampling.py |
