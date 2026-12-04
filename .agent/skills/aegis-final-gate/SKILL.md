---
name: aegis-final-gate
description: Phase P10 of AegisTrace. Runs the clean-room verification (fresh clone, offline container build and run under 3 minutes, full tests, structure and word-count checks), freezes the submission commit and produces the four items the Yubi form needs. Use before submitting, when the user says final check, freeze, submit, deadline, clean room, or asks whether the project is ready.
---

# P10: Final gate and freeze

## `scripts/clean_room.sh` (implement and run)
1. `tmp=$(mktemp -d); git clone . $tmp/repo; cd $tmp/repo` (clone from the LOCAL repo's committed HEAD so uncommitted files cannot help).
2. `docker build --no-cache -t aegis:clean .` (time it).
3. `time docker run --rm --network none --read-only --tmpfs /tmp --cpus=2 -v $tmp/out:/app/out aegis:clean` must exit 0 and take < 180 s wall on 2 CPUs (this is stricter than the stated 3 minutes on unknown hardware; if it fails, reduce default demo workload, not tests).
4. Run the test suite inside the container offline: `docker run --rm --network none --entrypoint pytest aegis:clean -q`.
5. Reproducibility: build twice, compare `pip freeze` output inside both images and the hash of `requirements.lock`; confirm FROM line has `@sha256:`; grep requirements.lock for `--hash=` on every package.
6. Structure check: README.md, SUBMISSION.md, Dockerfile, src/, tests/ exist; `make wordcount` ok; no files > 50 MB; no secrets (`grep -rEi "api[_-]?key|secret|token"` reviewed).
7. Run `python scripts/edge_matrix.py` and `aegis verify` on the produced ledger.
8. Run `make test-heavy` once manually and record the result in BUILD_STATUS.md.

## Freeze procedure
1. Ensure `git status` is clean, README and SUBMISSION.md final, Target Commit Hash line filled with the CURRENT short SHA only after the final content commit. (The hash cannot be inside the commit it names; use this order: commit all content, record SHA in the submission email/form, and optionally add a follow-up commit ONLY IF it occurs before the deadline and that later SHA becomes the frozen one. Simplest: leave the hash line pointing to the previous SHA and say so, or put the hash only in the form. Ask the user which they prefer.)
2. `git tag submission-freeze` and push branch and tag BEFORE 5:00 PM IST on the deadline Sunday. Confirm the remote shows the same SHA: `git ls-remote origin`.
3. Print `SUBMISSION_FORM.txt` with: Full name and college roll number; Problem 4 - AI Voice Agent Safety & Invariant Verification; Public GitHub repo URL (or reviewer handles granted); Frozen commit SHA (full 40 chars).
4. After freezing: DO NOT push to the submitted branch again. Work on a different branch if more changes are desired.

## Report to the user
Table of every check with PASS/FAIL, measured clean-room runtime, the SHA, and any remaining `[TO FILL]` items. If anything fails, say exactly what and do not call the project ready.
