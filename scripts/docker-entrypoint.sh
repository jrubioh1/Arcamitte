#!/usr/bin/env bash
set -euo pipefail

# Ejecutar migraciones solo si se solicita explícitamente (evita carreras en despliegues multi-réplica)
if [[ "${ARCAMITTE_RUN_MIGRATIONS:-false}" == "true" ]]; then
    python manage.py migrate --noinput
fi

# Validación de arranque Django antes de aceptar tráfico
python manage.py check --deploy --fail-level ERROR

exec gunicorn config.wsgi:application \
    --bind "0.0.0.0:${PORT:-8000}" \
    --workers "${GUNICORN_WORKERS:-4}" \
    --threads "${GUNICORN_THREADS:-2}" \
    --worker-tmp-dir /tmp \
    --timeout "${GUNICORN_TIMEOUT:-120}" \
    --max-requests "${GUNICORN_MAX_REQUESTS:-1000}" \
    --max-requests-jitter "${GUNICORN_MAX_REQUESTS_JITTER:-100}" \
    --access-logfile - \
    --error-logfile -
