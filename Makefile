IMAGE := aegis:latest
DEV_IMAGE := aegis:dev
BASE_IMAGE := python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
P ?= 0

ifeq ($(OS),Windows_NT)
PREP_OUT = cmd /c if not exist out mkdir out
CLEAN_CMD = cmd /c "if exist out rmdir /s /q out & if exist data\generated rmdir /s /q data\generated & if exist .pytest_cache rmdir /s /q .pytest_cache & if exist .mypy_cache rmdir /s /q .mypy_cache & if exist .ruff_cache rmdir /s /q .ruff_cache"
else
PREP_OUT = mkdir -p out
CLEAN_CMD = rm -rf out data/generated .pytest_cache .mypy_cache .ruff_cache
endif

.PHONY: build build-dev prep-out run test test-smoke test-phase test-all test-heavy edge-matrix lint lint-ruff lint-mypy bench verify wordcount lock train clean

build:
	docker build -t $(IMAGE) .

build-dev:
	docker build --target dev -t $(DEV_IMAGE) .

prep-out:
	$(PREP_OUT)

run: build prep-out
	docker run --rm --network none --read-only --tmpfs /tmp -v "$(CURDIR)/out:/app/out" $(IMAGE)

test: build
	docker run --rm --network none --read-only --tmpfs /tmp --entrypoint pytest $(IMAGE) -o cache_dir=/tmp/pytest_cache -q

test-smoke: build
	docker run --rm --network none --read-only --tmpfs /tmp --entrypoint pytest $(IMAGE) -o cache_dir=/tmp/pytest_cache -m smoke -q

test-phase: build
	docker run --rm --network none --read-only --tmpfs /tmp --entrypoint pytest $(IMAGE) -o cache_dir=/tmp/pytest_cache -m "phase_$(P) or smoke" -q

test-all: build
	docker run --rm --network none --read-only --tmpfs /tmp --entrypoint pytest $(IMAGE) -o cache_dir=/tmp/pytest_cache -q

test-heavy: build
	docker run --rm --network none --read-only --tmpfs /tmp -e AEGIS_HEAVY=1 --entrypoint pytest $(IMAGE) -o cache_dir=/tmp/pytest_cache -m "invariant or chaos" -q

edge-matrix: build
	docker run --rm --network none --read-only --tmpfs /tmp --entrypoint python $(IMAGE) scripts/edge_matrix.py

lint-ruff: build-dev
	docker run --rm --network none --read-only --tmpfs /tmp --entrypoint ruff $(DEV_IMAGE) check --no-cache src tests scripts

lint-mypy: build-dev
	docker run --rm --network none --read-only --tmpfs /tmp --entrypoint mypy $(DEV_IMAGE) --strict --cache-dir /tmp/mypy_cache src

lint: lint-ruff lint-mypy

bench: build prep-out
	docker run --rm --network none --read-only --tmpfs /tmp -v "$(CURDIR)/out:/app/out" $(IMAGE) bench --out /app/out

verify: build prep-out
	docker run --rm --network none --read-only --tmpfs /tmp -v "$(CURDIR)/out:/app/out" $(IMAGE) verify --ledger /app/out/ledger.jsonl

wordcount: build
	docker run --rm --network none --read-only --tmpfs /tmp --entrypoint python $(IMAGE) scripts/wordcount.py SUBMISSION.md

lock:
	docker run --rm -v "$(CURDIR):/work" -w /work $(BASE_IMAGE) sh -c "pip install --no-cache-dir pip-tools && pip-compile --generate-hashes --allow-unsafe -o requirements.lock requirements.in && pip-compile --generate-hashes --allow-unsafe -o requirements-dev.lock requirements-dev.in"

train: build
	docker run --rm --network none --read-only --tmpfs /tmp -v "$(CURDIR)/data:/app/data" --entrypoint python $(IMAGE) -m aegis.score.train

clean:
	$(CLEAN_CMD)
