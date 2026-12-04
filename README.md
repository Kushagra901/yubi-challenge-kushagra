# AegisTrace

**Yubi Engineering Campus Challenge | Problem 4: AI Voice Agent Safety & Invariant Verification**

## One-Command Run

```sh
make run
```

Runs the offline, deterministic pipeline inside a digest-pinned Docker container with `--network none`, `--read-only`, and non-root user `aegis`, writing artifacts to `out/`.

## Architecture Flow

```text
call source -> [Ingest + validate + idempotency] -> queue (leases)
                                                         |
  [Normalizer + redactor] -> [Tier 1: DFA monitors] -> [Tier 2: risk scorer]
                                      |                       |
                                      +------> [Router] <-----+
                                                  |
                       [Tier 3: judge (offline default / LLM adapter)]
                                                  |
       [Verdict aggregator: severity lattice, fail-closed] -> [Ledger (hash chain)]
                                                  |
                     report / alerts / review queue / metrics / drift
```

## Development & Tests

- `make build`: build the pinned container image (`aegis:latest`).
- `make test-smoke`: run smoke tests inside the offline container.
- `make test-phase P=<n>`: run tests for phase `n`.
- `make test-all`: run the full test suite inside the container.
- `make lint`: run `ruff` and strict `mypy` inside the container.
- `make wordcount`: verify `SUBMISSION.md` stays within the 800-word limit.
- `make lock`: regenerate `requirements.lock` inside the pinned `python:3.12-slim` base image.

*Note (Windows):* On Windows with GnuWin32 GNU Make 3.81, invoke `make` from PowerShell or CMD (not Git Bash, where MSYS path conversion alters `-v "$(CURDIR)/out:/app/out"`).
