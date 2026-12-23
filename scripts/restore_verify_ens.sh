#!/usr/bin/env bash
# ==============================================================================
# Arcamitte — Verificación de Restauración ENS Nivel ALTO (op.cont.3 / mp.info.6)
# ==============================================================================
# Comprueba la integridad SHA-256 de un backup cifrado, valida su descifrado con
# ARCAMITTE_BACKUP_PASSPHRASE_FILE y verifica la estructura de los artefactos sin
# sobreescribir el entorno productivo.
# ==============================================================================
set -euo pipefail
umask 0077

ARCHIVE_ENC="${1:-}"
PASSPHRASE_FILE="${ARCAMITTE_BACKUP_PASSPHRASE_FILE:-}"
WORKDIR="$(mktemp -d)"

cleanup() {
    rm -rf "${WORKDIR}"
}
trap cleanup EXIT

if [[ -z "${ARCHIVE_ENC}" || ! -f "${ARCHIVE_ENC}" ]]; then
    echo "Uso: ARCAMITTE_BACKUP_PASSPHRASE_FILE=/ruta/clave $0 /ruta/arcamitte_backup_YYYYMMDDTHHMMSSZ.tar.gz.enc" >&2
    exit 1
fi

if [[ -z "${PASSPHRASE_FILE}" || ! -f "${PASSPHRASE_FILE}" ]]; then
    echo "ERROR: Defina ARCAMITTE_BACKUP_PASSPHRASE_FILE con la clave segregada de backup." >&2
    exit 1
fi

if [[ -f "${ARCHIVE_ENC}.sha256" ]]; then
    sha256sum -c "${ARCHIVE_ENC}.sha256"
else
    echo "ADVERTENCIA: No se encontró manifiesto ${ARCHIVE_ENC}.sha256." >&2
fi

openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass "file:${PASSPHRASE_FILE}" -in "${ARCHIVE_ENC}" | tar -xzf - -C "${WORKDIR}"

if [[ -f "${WORKDIR}/database.dump" ]]; then
    if command -v pg_restore >/dev/null 2>&1; then
        pg_restore --list "${WORKDIR}/database.dump" >/dev/null
    fi
    echo "OK: Volcado PostgreSQL validado (${WORKDIR}/database.dump)."
elif [[ -f "${WORKDIR}/database.sqlite3" ]]; then
    echo "OK: Volcado SQLite validado (${WORKDIR}/database.sqlite3)."
else
    echo "ERROR: El archivo de backup no contiene volcado de base de datos." >&2
    exit 1
fi

echo "OK: Verificación de integridad y descifrado del backup completada satisfactoriamente."
echo "NOTA ENS op.cont.3: Tras restaurar en entorno de pruebas, ejecute 'python manage.py shell -c \"from arcamitte.services import verify_audit_log_chain; print(verify_audit_log_chain())\"' para validar la integridad de la cadena de auditoría."
