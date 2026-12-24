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

if [[ ! -f "${ARCHIVE_ENC}.sha256" ]]; then
    echo "ERROR: Falta el manifiesto obligatorio ${ARCHIVE_ENC}.sha256 (Fail-Closed ENS mp.info.6)." >&2
    exit 1
fi
(cd "$(dirname "${ARCHIVE_ENC}")" && sha256sum -c "$(basename "${ARCHIVE_ENC}.sha256")")

openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass "file:${PASSPHRASE_FILE}" -in "${ARCHIVE_ENC}" | tar -xzf - -C "${WORKDIR}"

if [[ -f "${WORKDIR}/database.dump" ]]; then
    if [[ ! -s "${WORKDIR}/database.dump" ]]; then
        echo "ERROR: El volcado PostgreSQL está vacío." >&2
        exit 1
    fi
    if command -v pg_restore >/dev/null 2>&1; then
        pg_restore --list "${WORKDIR}/database.dump" >/dev/null
    fi
    echo "OK: Volcado PostgreSQL validado (${WORKDIR}/database.dump)."
elif [[ -f "${WORKDIR}/database.sqlite3" ]]; then
    if [[ ! -s "${WORKDIR}/database.sqlite3" ]]; then
        echo "ERROR: El volcado SQLite está vacío." >&2
        exit 1
    fi
    if command -v sqlite3 >/dev/null 2>&1; then
        INTEGRITY="$(sqlite3 "${WORKDIR}/database.sqlite3" "PRAGMA integrity_check;")"
        if [[ "${INTEGRITY}" != "ok" ]]; then
            echo "ERROR: Fallo en PRAGMA integrity_check de SQLite: ${INTEGRITY}" >&2
            exit 1
        fi
    fi
    echo "OK: Volcado SQLite validado (${WORKDIR}/database.sqlite3)."
else
    echo "ERROR: El archivo de backup no contiene volcado de base de datos." >&2
    exit 1
fi

echo "OK: Verificación de integridad y descifrado del backup completada satisfactoriamente."
echo "NOTA ENS op.cont.3: Tras restaurar en entorno de pruebas, ejecute 'python manage.py shell -c \"from arcamitte.services import verify_audit_log_chain; print(verify_audit_log_chain())\"' para validar la integridad de la cadena de auditoría."
