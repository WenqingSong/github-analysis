# syntax=docker/dockerfile:1
# RepoLens runtime base and application image.
# Build context: repository root (see docker-compose.yml).

ARG PYTHON_VERSION=3.12
ARG GITLEAKS_VERSION=8.30.1
ARG RUNTIME_IMAGE=runtime-base

# --- React static bundle --------------------------------------------------
FROM node:22-bookworm-slim AS frontend
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/index.html frontend/vite.config.js frontend/tsconfig.json ./
COPY frontend/src ./src
RUN npm run build

# --- gitleaks binary (verified download) -----------------------------------
FROM python:${PYTHON_VERSION}-slim AS gitleaks
ARG GITLEAKS_VERSION
ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"; \
    case "${TARGETARCH}" in \
        amd64) arch=x64 ;; \
        arm64) arch=arm64 ;; \
        *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    archive="gitleaks_${GITLEAKS_VERSION}_linux_${arch}.tar.gz"; \
    curl -sSfL -o "/tmp/${archive}" "${base}/${archive}"; \
    curl -sSfL -o "/tmp/checksums.txt" "${base}/gitleaks_${GITLEAKS_VERSION}_checksums.txt"; \
    cd /tmp; \
    grep " ${archive}$" checksums.txt > /tmp/selected.txt; \
    sha256sum -c /tmp/selected.txt; \
    tar -xzf "${archive}" gitleaks; \
    install -m 0755 gitleaks /usr/local/bin/gitleaks; \
    /usr/local/bin/gitleaks version

# --- runtime ---------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS runtime-base
ARG GITLEAKS_VERSION
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    GITLEAKS_VERSION=${GITLEAKS_VERSION} \
    TZ=UTC \
    LANG=C.UTF-8

WORKDIR /app

RUN groupadd --gid 1000 app \
    && useradd --uid 1000 --gid app --create-home --shell /bin/bash app

COPY backend/requirements.txt backend/requirements-dev.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt

COPY --from=gitleaks /usr/local/bin/gitleaks /usr/local/bin/gitleaks
RUN mkdir -p /app/data /app/work && chown -R app:app /app

USER app
EXPOSE 8000

# The prebuilt runtime can be reused for application releases.
FROM ${RUNTIME_IMAGE} AS runtime

COPY --chown=app:app --from=frontend /frontend/dist ./web
COPY --chown=app:app backend/pyproject.toml ./
COPY --chown=app:app backend/app ./app

ENV REPOLENS_WEB_DIR=/app/web

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
