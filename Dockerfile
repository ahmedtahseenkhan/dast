# Scanner control plane (Phase 1). Multi-stage kept simple; slim runtime image.
FROM python:3.11-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Project metadata + source, then install. (The package builds from source, so the
# source must be present at install time.)
COPY pyproject.toml ./
COPY scanner ./scanner
COPY detection ./detection
COPY reports ./reports
COPY storage ./storage
COPY oast ./oast
COPY cli ./cli
COPY worker ./worker
COPY api ./api
COPY integrations ./integrations
COPY scheduling ./scheduling
COPY mobile ./mobile
COPY migrations ./migrations
COPY alembic.ini ./alembic.ini
# Include the Postgres driver so the shipped image supports both SQLite and Postgres.
RUN pip install --upgrade pip && pip install ".[postgres]"

# Non-root runtime user.
RUN useradd --create-home --uid 10001 scanner && \
    mkdir -p /app/data && chown -R scanner:scanner /app
USER scanner

ENV DAST_AUDIT_LOG=/app/data/audit.jsonl \
    DAST_DATABASE_URL=sqlite:////app/data/dast.db

EXPOSE 48000
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:48000/healthz').status==200 else 1)"

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "48000"]
