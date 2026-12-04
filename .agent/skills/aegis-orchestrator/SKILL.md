---
name: aegis-orchestrator
description: Master skill that builds the entire AegisTrace project (Yubi Engineering Campus Challenge, Problem 4, AI Voice Agent Safety and Invariant Verification) end to end. Use this skill whenever the user says build AegisTrace, build the Yubi project, run the full pipeline, continue the build, resume the build, check build status, or asks what to do next on this project. It sequences the eleven specialist aegis-* skills in order, enforces a test gate between phases, keeps BUILD_STATUS.md and AI_LOG.md current, and refuses to fake results.
---

# AegisTrace Orchestrator

## Goal
Produce a complete, reproducible, submission-ready repository for Yubi Problem 4 using only FREE tools (Python, SQLite, numpy, pytest, hypothesis, Docker or Podman, GitHub). No paid API, no network at runtime.

## Read first
1. `references/spec.md` (differentiators, policy pack, metrics targets)
2. `references/invariants.md` (I-01..I-15)
3. `references/edge_cases.md` (E01..E45)
4. `.agent/rules/aegis-guardrails.md` (always-on rules)

## Canonical layout (all skills must obey this)
```
README.md  SUBMISSION.md  AI_LOG.md  BUILD_STATUS.md  Dockerfile  Makefile
requirements.in  requirements.lock  pyproject.toml
policies/pack_v1.yaml
src/aegis/
  schema.py  cli.py  pipeline.py
  ingest/  queue/  normalize/  policy/  automata/  monitors/
  score/  judge/  calibrate/  route/  verdict/  ledger/
  gen/  eval/  report/
tests/{unit,property,invariant,chaos,adversarial,golden}/
scripts/{wordcount.py,clean_room.sh,edge_matrix.py}
data/sample/
```

## Phase plan (execute in order; never skip a gate)
| Phase | Skill to read and follow | Gate command (must exit 0) |
|---|---|---|
| P0 | aegis-scaffold-repro | `make build && make test-smoke` |
| P1 | aegis-ingest-queue | `make test-phase P=1` (I-01, I-02) |
| P2 | aegis-normalizer-redactor | `make test-phase P=2` (I-08, I-10) |
| P3 | aegis-policy-dfa-engine | `make test-phase P=3` (I-05, I-09, I-12) |
| P4 | aegis-synthetic-redteam | `make test-phase P=4` (leak test, determinism of generator) |
| P5 | aegis-scoring-conformal | `make test-phase P=5` (I-03, I-06, I-14, I-15) |
| P6 | aegis-verdict-ledger | `make test-phase P=6` (I-04, I-07, I-11, I-13) |
| P7 | aegis-invariant-testing | `make test-all && python scripts/edge_matrix.py` |
| P8 | aegis-benchmark-report | `make bench` produces `out/metrics.json` and `out/report.html` |
| P9 | aegis-submission-writer | `make wordcount` |
| P10 | aegis-final-gate | `bash scripts/clean_room.sh` |

`make test-phase P=n` runs `pytest -m "phase_n or smoke"`; tag tests with `@pytest.mark.phase_n`.

## Loop protocol for every phase
1. Write a short plan (files, public functions, tests) into `BUILD_STATUS.md` under the phase heading.
2. Write the TESTS FIRST for the phase invariants, watch them fail.
3. Implement until green. Run linters: `ruff check`, `mypy --strict src`.
4. Run the gate. If it fails, diagnose root cause, fix code. Maximum 4 repair attempts per failing test, then STOP and ask the user, quoting the failing output.
5. Commit with message `P<n>: <summary>`. Update `BUILD_STATUS.md` (done, tests passing, open issues).
6. Append to `AI_LOG.md` ONLY real incidents (see AI_LOG protocol).

## AI_LOG protocol (mandatory, honesty critical)
Whenever a test exposes a bug that YOU introduced (wrong logic, wrong assumption, off-by-one, race, unseeded randomness, silent exception), append an entry: date, phase, what was generated, symptom, diagnosis, fix, test added. Never invent entries. If at the end there are zero real entries, tell the user plainly so they can seed and record one honestly.

## Hard stops (ask the user instead of guessing)
- Required decision not in the spec (for example deadline date, domain change).
- A gate fails after 4 repair attempts.
- Any step would need paid services, network at runtime, or weakening a test.

## Status reporting
After each phase print: phase, gate result, test counts, coverage, next phase. Keep `BUILD_STATUS.md` as the single source of truth so the build can resume after interruption ("resume the build" means read BUILD_STATUS.md and continue at the first unfinished phase).

## Definition of done
All gates P0..P10 pass, `bash scripts/clean_room.sh` passes, and the user has been told which numbers in SUBMISSION.md came from which run.
