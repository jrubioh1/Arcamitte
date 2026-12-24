# syntax=docker/dockerfile:1.7
# ==============================================================================
# Arcamitte — Production Multi-Stage Dockerfile (CIS Docker Benchmark Hardened)
# ==============================================================================

# ------------------------------------------------------------------------------
# Stage 1: Builder (Locked binary wheels + production runtime stack)
# ------------------------------------------------------------------------------
FROM python:3.13-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml poetry.lock ./

# Exportar dependencias bloqueadas de poetry.lock con hashes SHA-256 e instalar solo wheels binarios
RUN python -m venv /opt/venv \
    && python -c "import pathlib, tomllib; lock = tomllib.loads(pathlib.Path('poetry.lock').read_text()); lines = [p['name'] + '==' + p['version'] + (' ; ' + p['markers'] if p.get('markers') else '') + ' ' + ' '.join('--hash=' + f['hash'] for f in p.get('files', []) if f.get('hash')) for p in lock['package'] if 'main' in p.get('groups', ['main'])]; pathlib.Path('/tmp/requirements.lock.txt').write_text('\n'.join(lines) + '\n')" \
    && /opt/venv/bin/pip install --no-cache-dir --only-binary :all: --require-hashes --no-deps -r /tmp/requirements.lock.txt \
    && rm -f /tmp/requirements.lock.txt \
    && /opt/venv/bin/pip install --no-cache-dir --only-binary :all: \
        "gunicorn==23.0.0" \
        "psycopg[binary]==3.3.9" \
        "redis==5.3.1" \
        "django-storages[s3]==1.14.6" \
        "whitenoise==6.11.0" \
    && rm -rf /opt/venv/bin/pip* \
              /opt/venv/lib/python*/site-packages/pip* \
              /opt/venv/lib/python*/site-packages/setuptools* \
              /opt/venv/lib/python*/site-packages/wheel*

# ------------------------------------------------------------------------------
# Stage 2: Minimal Hardened Runtime (Non-Root, Read-Only RootFS Compatible)
# ------------------------------------------------------------------------------
FROM python:3.13-slim AS runtime

LABEL org.opencontainers.image.title="Arcamitte" \
      org.opencontainers.image.description="Microservicio Autónomo de Custodia Criptográfica (AES-256-GCM ARCA1 + ARCA_KEK_V2)" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    DJANGO_SETTINGS_MODULE="config.settings" \
    GUNICORN_WORKERS="4" \
    GUNICORN_THREADS="2" \
    GUNICORN_TIMEOUT="120"

# Crear grupo y usuario sin privilegios (CIS 4.1), aplicar parches de seguridad Debian e instalar runtime libpq5
# y retirar pip/setuptools/wheel/ensurepip del runtime final (ENS op.exp.2 — mínima funcionalidad)
# hadolint ignore=DL3005,DL3008
RUN groupadd --gid 10001 --system arcamitte \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin arcamitte \
    && apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends libpq5 \
    && rm -rf /var/lib/apt/lists/* \
              /usr/local/bin/pip* \
              /usr/local/lib/python3.13/ensurepip \
              /usr/local/lib/python3.13/site-packages/pip* \
              /usr/local/lib/python3.13/site-packages/setuptools* \
              /usr/local/lib/python3.13/site-packages/wheel*

WORKDIR /app

# Copiar virtualenv ya compilado desde builder (solo lectura para runtime)
COPY --from=builder --chown=root:root /opt/venv /opt/venv

# Copiar código fuente de la aplicación y entrypoint
COPY --chown=root:root --chmod=0444 manage.py ./
COPY --chown=root:root config/ ./config/
COPY --chown=root:root arcamitte/ ./arcamitte/
COPY --chown=root:root --chmod=0555 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Eliminar comandos de staging/demo de la imagen de producción (ENS op.exp.2 — mínima funcionalidad)
# y compilar estáticos con manifiesto en tiempo de build
RUN rm -f /app/arcamitte/management/commands/setup_staging.py \
    && mkdir -p /app/media /app/staticfiles \
    && ARCAMITTE_DEBUG=true ARCAMITTE_ALLOW_EPHEMERAL_DEV_KEY=true ARCAMITTE_COLLECTSTATIC_MANIFEST=true \
       /opt/venv/bin/python manage.py collectstatic --noinput --clear \
    && chown -R root:root /app \
    && chmod -R a-w /app \
    && chown -R arcamitte:arcamitte /app/media \
    && chmod 0750 /app/media

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/opt/venv/bin/python", "-c", "import os, sys, urllib.request; host = os.environ.get('ARCAMITTE_ALLOWED_HOSTS', 'localhost').split(',')[0].strip() or 'localhost'; req = urllib.request.Request('http://127.0.0.1:8000/health/', headers={'Host': host, 'X-Forwarded-Proto': 'https'}); r = urllib.request.urlopen(req, timeout=3); sys.exit(0 if r.status == 200 else 1)"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
