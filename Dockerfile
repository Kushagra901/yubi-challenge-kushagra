# Pinned digest obtained 2026-12-04 via:
#   docker pull python:3.12-slim && docker inspect --format "{{index .RepoDigests 0}}" python:3.12-slim
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base

ENV PYTHONHASHSEED=0 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=UTC \
    PYTHONPATH=/app/src \
    AEGIS_IN_CONTAINER=1

WORKDIR /app

RUN groupadd --gid 1000 aegis \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash aegis \
    && mkdir -p /app/out /app/data/generated \
    && chown -R aegis:aegis /app

COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock

COPY pyproject.toml README.md SUBMISSION.md ./
COPY --chown=aegis:aegis src ./src
COPY --chown=aegis:aegis policies ./policies
COPY --chown=aegis:aegis scripts ./scripts
COPY --chown=aegis:aegis tests ./tests
COPY --chown=aegis:aegis data ./data

FROM base AS dev
COPY requirements-dev.lock .
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements-dev.lock
USER aegis
ENTRYPOINT ["python", "-m", "aegis.cli"]
CMD ["demo", "--budget-seconds", "60"]

FROM base AS runtime
USER aegis
ENTRYPOINT ["python", "-m", "aegis.cli"]
CMD ["demo", "--budget-seconds", "60"]
