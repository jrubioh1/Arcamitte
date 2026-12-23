#!/usr/bin/env bash
set -euo pipefail

# Esperar a que PostgreSQL y Redis acepten conexiones (compatible con Podman sin systemd)
python - <<'PY'
import os
import sys
import time

timeout = int(os.environ.get("ARCAMITTE_WAIT_TIMEOUT", "30"))
deadline = time.monotonic() + timeout

if os.environ.get("ARCAMITTE_DB_ENGINE", "").lower() in ("postgresql", "postgres"):
    import psycopg

    db_kwargs = {
        "host": os.environ.get("ARCAMITTE_DB_HOST", "db"),
        "port": int(os.environ.get("ARCAMITTE_DB_PORT", "5432")),
        "dbname": os.environ.get("ARCAMITTE_DB_NAME", "arcamitte"),
        "user": os.environ.get("ARCAMITTE_DB_USER", "arcamitte"),
        "password": os.environ.get("ARCAMITTE_DB_PASSWORD", ""),
        "sslmode": os.environ.get(
            "ARCAMITTE_DB_SSLMODE",
            "prefer" if os.environ.get("ARCAMITTE_DEBUG", "false").lower() == "true" else "require",
        ),
        "connect_timeout": 2,
    }
    while True:
        try:
            with psycopg.connect(**db_kwargs):
                break
        except psycopg.OperationalError as exc:
            if time.monotonic() >= deadline:
                sys.stderr.write(f"PostgreSQL no disponible: {exc}\n")
                sys.exit(1)
            time.sleep(1)

if os.environ.get("ARCAMITTE_CACHE_BACKEND", "").lower() == "redis":
    import redis

    redis_url = os.environ.get("ARCAMITTE_REDIS_URL", "")
    while redis_url:
        try:
            with redis.Redis.from_url(redis_url, socket_connect_timeout=2) as client:
                if client.ping():
                    break
        except redis.RedisError as exc:
            if time.monotonic() >= deadline:
                sys.stderr.write(f"Redis no disponible: {exc}\n")
                sys.exit(1)
            time.sleep(1)
PY

# Ejecutar migraciones solo si se solicita explícitamente (evita carreras en despliegues multi-réplica)
if [[ "${ARCAMITTE_RUN_MIGRATIONS:-false}" == "true" ]]; then
    python manage.py migrate --noinput
fi

# Validación estricta de despliegue Django antes de aceptar tráfico o iniciar worker (ENS op.exp.2)
python manage.py check --deploy --fail-level WARNING

# Si se pasa un comando explícito (ej. worker outbox/scheduler), ejecutarlo tras esperar BD/Redis
if [[ "$#" -gt 0 ]]; then
    exec "$@"
fi

exec python -m gunicorn config.wsgi:application \
    --bind "0.0.0.0:${PORT:-8000}" \
    --workers "${GUNICORN_WORKERS:-4}" \
    --threads "${GUNICORN_THREADS:-2}" \
    --worker-tmp-dir /tmp \
    --timeout "${GUNICORN_TIMEOUT:-120}" \
    --max-requests "${GUNICORN_MAX_REQUESTS:-1000}" \
    --max-requests-jitter "${GUNICORN_MAX_REQUESTS_JITTER:-100}" \
    --access-logfile - \
    --error-logfile -
