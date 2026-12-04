---
name: aegis-scaffold-repro
description: Phase P0 of AegisTrace. Creates the repository skeleton, hash-pinned dependencies, digest-pinned Dockerfile, Makefile with the one-command run, CI, and helper scripts. Use this skill first on any new AegisTrace build, and whenever the user mentions Dockerfile, make run, dependency pinning, reproducible build, lockfile, CI, or build failing in a clean container. A failing or unpinned build is an instant disqualification, so use this skill even for small build changes.
---

# P0: Scaffold and reproducibility

## Deliverables
1. Directory tree from the orchestrator's canonical layout, with `__init__.py` in every package.
2. `pyproject.toml`: project metadata, `[tool.pytest.ini_options]` with markers `smoke, invariant, edge, chaos, property, phase_0..phase_10`, `[tool.ruff]`, `[tool.mypy] strict = true`.
3. `requirements.in` with ONLY: `numpy`, `pydantic`, `pyyaml`, `pytest`, `pytest-cov`, `hypothesis`, `ruff`, `mypy`, `types-PyYAML`, `pip-tools`. No scikit-learn, no scipy (we implement stats ourselves, fewer wheels to break).
4. `requirements.lock` generated, never hand-written: `pip-compile --generate-hashes --allow-unsafe -o requirements.lock requirements.in` inside the same base image. Install with `pip install --require-hashes --no-deps -r requirements.lock`.
5. `Dockerfile`:
   - `FROM python:3.12-slim@sha256:<digest>`; obtain digest with `docker pull python:3.12-slim && docker inspect --format '{{index .RepoDigests 0}}' python:3.12-slim`. Write it into the file with a comment containing the date.
   - Create non-root user `aegis`, `WORKDIR /app`, copy lock first (layer caching), install, then copy `src policies scripts tests data`.
   - `ENV PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TZ=UTC`.
   - `ENTRYPOINT ["python","-m","aegis.cli"]`, `CMD ["demo","--budget-seconds","150"]`.
6. `Makefile` targets (all must work from a clean clone): `build`, `run`, `test`, `test-smoke`, `test-phase P=n`, `test-all`, `bench`, `verify`, `wordcount`, `lock`, `clean`.
   - `run`: `docker build -t aegis:latest . && docker run --rm --network none --read-only --tmpfs /tmp -v "$(CURDIR)/out:/app/out" aegis:latest`
   - Tests run in the container too: `docker run --rm --network none aegis:latest pytest ...` via an alternate entrypoint flag `--entrypoint pytest`.
7. `.github/workflows/ci.yml` (free GitHub Actions): checkout, `make build`, `make test-all`, `make wordcount`.
8. `scripts/wordcount.py` (fails if SUBMISSION.md > 800 words, counting words after stripping markdown fences), `scripts/clean_room.sh` (stub now, completed in P10), `scripts/edge_matrix.py` (stub now, completed in P7).
9. `.dockerignore`, `.gitignore` (out/, data/generated/, __pycache__), `README.md` with the ONE run command at the top and an architecture flow section (filled progressively).
10. `src/aegis/cli.py` with argparse subcommands registered as stubs: `ingest audit report verify replay policy calibrate bench redteam demo`. `--json` flag on all.
11. One smoke test: `tests/unit/test_smoke.py::test_import_and_version` marked `smoke`.

## Rules
- Runtime must not need network. If any code path imports something that fetches, fail the build.
- Use only the stdlib plus the pinned list. Add a dependency ONLY by editing `requirements.in` and re-running `make lock`.
- Keep image small and build under ~2 minutes.

## Gate
`make build && make test-smoke` passes inside the container with `--network none`. Then `git init`, first commit `P0: scaffold`.

## Edge cases covered here
E44 (no network, read-only FS, non-root), E43 (PYTHONHASHSEED, TZ pinned), E45 (budget flag exists from day one).
