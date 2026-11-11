# Scanner control plane (Phase 1). Multi-stage kept simple; slim runtime image.
# The Debian release is pinned: the bare 3.11-slim tag moved to trixie underneath us
# and broke the Playwright step (see libatomic1 below). Changing it is a deliberate
# upgrade, rebuilt and checked, not something a routine pull does.
FROM python:3.11-slim-trixie AS base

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
COPY recon ./recon
COPY api ./api
COPY integrations ./integrations
COPY scheduling ./scheduling
COPY mobile ./mobile
COPY licensing ./licensing
COPY migrations ./migrations
COPY alembic.ini ./alembic.ini
# Include the Postgres driver so the shipped image supports both SQLite and Postgres,
# and Playwright so the JS/SPA crawler works — single-page apps serve an empty shell
# to a plain HTTP client, so without a real browser an authenticated scan of a React/
# Angular/Vue app crawls exactly one page and finds nothing.
RUN pip install --upgrade pip && pip install ".[postgres,browser]"

# Chromium must be installed as root (--with-deps runs apt-get for the system libs).
# PLAYWRIGHT_BROWSERS_PATH puts it outside root's home so the non-root runtime user
# below can still find it; a+rX makes it readable to that user.
# libatomic1 first: the Node runtime Playwright bundles links against it on arm64,
# and the trixie-based slim image no longer ships it, so without it `playwright`
# itself fails to start (exit 127) before --with-deps can install anything.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 && \
    playwright install --with-deps chromium && chmod -R a+rX /ms-playwright && \
    rm -rf /var/lib/apt/lists/*

# nmap gives the recon port-scanner its preferred backend: -sV service/version
# detection, whose version banners drive the component-CVE findings. Without it the
# scanner silently falls back to a pure-Python TCP-connect scan with no versioning.
# Must be installed as root, before the USER switch below.
RUN apt-get update && apt-get install -y --no-install-recommends nmap && \
    rm -rf /var/lib/apt/lists/*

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
