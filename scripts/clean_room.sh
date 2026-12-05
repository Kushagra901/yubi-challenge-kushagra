#!/usr/bin/env bash
set -euo pipefail

# Prevent MSYS/Git Bash from rewriting container paths like /app/out on Windows hosts.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL="*"

repo_root="$(pwd)"
tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

if command -v cygpath >/dev/null 2>&1; then
  git_src="$(cygpath -m "$repo_root")"
  git_dst="$(cygpath -m "$tmp_dir/repo")"
  host_out="$(cygpath -m "$tmp_dir/out")"
else
  git_src="$repo_root"
  git_dst="$tmp_dir/repo"
  host_out="$tmp_dir/out"
fi

echo "=== [1/7] Cloning committed HEAD to clean temp directory ==="
git clone --quiet "$git_src" "$git_dst"
cd "$tmp_dir/repo"
mkdir -p "$tmp_dir/out"

echo "=== [2/7] Structure, size (<50MB), digest-pinning & secret hygiene ==="
for req in README.md SUBMISSION.md Dockerfile requirements.lock requirements-dev.lock src tests; do
  test -e "$req" || { echo "MISSING required path: $req" >&2; exit 1; }
done
grep -qE '^FROM .*@sha256:[0-9a-f]{64}' Dockerfile || {
  echo "Dockerfile base image is not pinned by sha256 digest!" >&2
  exit 1
}
big_files="$(git ls-files -z | xargs -0 -I{} sh -c 'sz=$(wc -c < "{}"); if [ "$sz" -gt 52428800 ]; then echo "{}"; fi')"
if [ -n "$big_files" ]; then
  echo "ERROR: files > 50MB found: $big_files" >&2
  exit 1
fi
secret_re='(sk-''[A-Za-z0-9]{20}|AIza''[A-Za-z0-9_-]{30}|ghp_''[A-Za-z0-9]{30}|-----''BEGIN .* PRIVATE KEY-----)'
if git grep -nE "$secret_re"; then
  echo "ERROR: possible hardcoded secret detected!" >&2
  exit 1
fi

echo "=== [3/7] Clean-room offline-image build (no cache) ==="
t_build_0="$(date +%s)"
docker build --no-cache -t aegis:clean .
t_build_1="$(date +%s)"
echo "CLEAN_BUILD_S=$((t_build_1 - t_build_0))"

echo "=== [4/7] Timed offline container run (--cpus=2 --network none --read-only, <180s) ==="
t_run_0="$(date +%s)"
docker run --rm --network none --read-only --tmpfs /tmp --cpus=2 \
  -v "${host_out}:/app/out" aegis:clean
t_run_1="$(date +%s)"
run_elapsed=$((t_run_1 - t_run_0))
echo "CLEAN_2CPU_RUN_S=${run_elapsed}"
if [ "$run_elapsed" -ge 180 ]; then
  echo "ERROR: clean 2-CPU run took ${run_elapsed}s >= 180s limit" >&2
  exit 1
fi

echo "=== [5/7] Verify produced ledger, wordcount, edge matrix, and lint (dev stage) ==="
docker build --target dev -t aegis:clean-dev .
docker run --rm --network none --read-only --tmpfs /tmp \
  -v "${host_out}:/app/out" aegis:clean verify --ledger /app/out/ledger.jsonl --json
docker run --rm --network none --read-only --tmpfs /tmp \
  --entrypoint python aegis:clean scripts/wordcount.py SUBMISSION.md
docker run --rm --network none --read-only --tmpfs /tmp \
  --entrypoint python aegis:clean scripts/edge_matrix.py
docker run --rm --network none --read-only --tmpfs /tmp \
  --entrypoint ruff aegis:clean-dev check --no-cache src tests scripts
docker run --rm --network none --read-only --tmpfs /tmp \
  --entrypoint mypy aegis:clean-dev --strict --cache-dir /tmp/mypy_cache src

echo "=== [6/7] Full offline test suite inside aegis:clean ==="
docker run --rm --network none --read-only --tmpfs /tmp \
  --entrypoint pytest aegis:clean -o cache_dir=/tmp/pytest_cache -q

echo "=== [7/7] Build reproducibility & hash-lock check ==="
docker build -t aegis:clean2 . >/dev/null
docker run --rm --network none --entrypoint pip aegis:clean freeze > "$tmp_dir/freeze1.txt"
docker run --rm --network none --entrypoint pip aegis:clean2 freeze > "$tmp_dir/freeze2.txt"
diff -u "$tmp_dir/freeze1.txt" "$tmp_dir/freeze2.txt"
sha256sum requirements.lock requirements-dev.lock

echo "CLEAN-ROOM VERIFICATION: ALL GATES PASSED"
