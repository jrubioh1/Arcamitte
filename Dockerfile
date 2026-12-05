# syntax=docker/dockerfile:1.7
# ==============================================================================
# Arcamitte — Production Multi-Stage Dockerfile (CIS Docker Benchmark Hardened)
# ==============================================================================

# ------------------------------------------------------------------------------
# Stage 1: Builder (Poetry dependency resolution + production runtime stack)
# ------------------------------------------------------------------------------
FROM python:3.13-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    POETRY_VERSION=2.1.3 \
    POETRY_VIRTUALENVS_CREATE=true \
    POETRY_VIRTUALENVS_IN_PROJECT=true \
    POETRY_NO_INTERACTION=1

WORKDIR /build

# Debian slim elimina versiones antiguas tras parches de seguridad; no fijar versión exacta evita roturas de build y garantiza parches CVE
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libpq-dev \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir "poetry==${POETRY_VERSION}"

COPY pyproject.toml poetry.lock ./

# Instalar dependencias base bloqueadas en poetry.lock + stack de producción
RUN poetry install --only main --no-root --no-ansi \
    && /build/.venv/bin/pip install --no-cache-dir \
        "gunicorn>=23.0.0,<24.0" \
        "psycopg[binary]>=3.2.0,<4.0" \
        "redis>=5.2.0,<6.0" \
        "django-storages[s3]>=1.14.4,<2.0"

# ------------------------------------------------------------------------------
# Stage 2: Minimal Hardened Runtime (Non-Root, Read-Only RootFS Compatible)
# ------------------------------------------------------------------------------
FROM python:3.13-slim AS runtime

LABEL org.opencontainers.image.title="Arcamitte" \
      org.opencontainers.image.description="Microservicio Autónomo de Custodia Criptográfica (AES-256-GCM + MultiFernet)" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    DJANGO_SETTINGS_MODULE="config.settings" \
    GUNICORN_WORKERS="4" \
    GUNICORN_THREADS="2" \
    GUNICORN_TIMEOUT="120"

# Crear grupo y usuario sin privilegios (CIS 4.1) e instalar runtime libpq5 (sin versión fija por política de actualizaciones de seguridad Debian)
# hadolint ignore=DL3008
RUN groupadd --gid 10001 --system arcamitte \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin arcamitte \
    && apt-get update \
    && apt-get install -y --no-install-recommends libpq5 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copiar virtualenv ya compilado desde builder (solo lectura para runtime)
COPY --from=builder --chown=root:arcamitte /build/.venv /opt/venv

# Copiar código fuente de la aplicación y entrypoint
COPY --chown=root:arcamitte manage.py ./
COPY --chown=root:arcamitte config/ ./config/
COPY --chown=root:arcamitte arcamitte/ ./arcamitte/
COPY --chown=root:arcamitte scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Preparar directorios de media/staticfiles y compilar estáticos en tiempo de build
RUN chmod 0555 /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /app/media /app/staticfiles \
    && ARCAMITTE_DEBUG=true ARCAMITTE_ALLOW_EPHEMERAL_DEV_KEY=true \
       /opt/venv/bin/python manage.py collectstatic --noinput --clear \
    && chown -R root:arcamitte /app \
    && chmod -R a-w /app \
    && chown -R arcamitte:arcamitte /app/media \
    && chmod 0750 /app/media

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/opt/venv/bin/python", "-c", "import os, sys, urllib.request; host = os.environ.get('ARCAMITTE_ALLOWED_HOSTS', 'localhost').split(',')[0].strip() or 'localhost'; req = urllib.request.Request('http://127.0.0.1:8000/health/', headers={'Host': host, 'X-Forwarded-Proto': 'https'}); r = urllib.request.urlopen(req, timeout=3); sys.exit(0 if r.status == 200 else 1)"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
