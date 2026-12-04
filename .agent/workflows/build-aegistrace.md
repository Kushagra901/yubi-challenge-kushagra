---
description: Build the whole AegisTrace project (Yubi Problem 4) end to end using the aegis-* skills, phase by phase with test gates. Run with /build-aegistrace. Re-run to resume.
---

1. Read `.agent/skills/aegis-orchestrator/SKILL.md` and its `references/` files. If `BUILD_STATUS.md` exists, resume at the first unfinished phase; otherwise create it.
2. Ask the user ONLY for facts that block progress. Personal details (name, college, roll number, repo URL) can wait until P9. State assumptions in BUILD_STATUS.md.
3. P0: follow `aegis-scaffold-repro`. Run its gate.
4. P1: follow `aegis-ingest-queue`. Run its gate.
5. P2: follow `aegis-normalizer-redactor`. Run its gate.
6. P3: follow `aegis-policy-dfa-engine`. Run its gate.
7. P4: follow `aegis-synthetic-redteam`. Run its gate.
8. P5: follow `aegis-scoring-conformal`. Run its gate.
9. P6: follow `aegis-verdict-ledger`. Run its gate.
10. P7: follow `aegis-invariant-testing`. Run its gate.
11. P8: follow `aegis-benchmark-report`. Run its gate.
12. P9: follow `aegis-submission-writer`. Run its gate.
13. P10: follow `aegis-final-gate`. Run `scripts/clean_room.sh`.
14. After every phase: commit, update BUILD_STATUS.md, print a one-paragraph status. If a gate fails 4 times, stop and show the failing output.
15. At the end print the remaining human to-do list: fill personal details, review the gold200 samples, read AI_LOG.md, rehearse the defense, push and submit before the deadline.
