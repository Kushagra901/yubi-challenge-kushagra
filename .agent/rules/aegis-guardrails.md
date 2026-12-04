---
trigger: always_on
---

# AegisTrace guardrails (always on)

1. Free tools only: Python stdlib, numpy, pydantic, pyyaml, pytest, hypothesis, ruff, mypy, SQLite, Docker/Podman, GitHub. No paid APIs, no required network at runtime.
2. Never fabricate results, benchmark numbers, names, roll numbers, commit SHAs, or AI_LOG entries. Numbers come only from files written by a real run.
3. Never weaken, skip, delete or xfail a test to make it pass. Fix the code.
4. No hardcoded outputs, lookup tables keyed on test data, or detector strings copied from generator templates (the leak test enforces this).
5. Dependencies only via requirements.in + generated hash-locked requirements.lock. Base image pinned by digest.
6. Determinism: no Python hash(), no unseeded random, no wall-clock in verdict content, sorted iteration, PYTHONHASHSEED=0.
7. Fail closed: errors and missing tiers produce UNVERIFIED, never PASS. Never swallow exceptions silently.
8. Never log or persist raw PII. Redact before storing anything.
9. After each phase update BUILD_STATUS.md and commit. After the deadline never push to the submitted branch.
10. The human owner must be able to defend every design choice live, so keep modules small, name things plainly, and comment non-obvious logic.
