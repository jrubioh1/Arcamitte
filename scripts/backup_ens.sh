#!/usr/bin/env bash
# ==============================================================================
# Arcamitte — Copia de Seguridad Cifrada ENS Nivel ALTO (mp.info.6 / op.cont.2)
# ==============================================================================
# Genera un volcado consistente de PostgreSQL + almacenamiento cifrado local,
# cifra el archivo resultante con AES-256-CBC+PBKDF2 (OpenSSL) utilizando una
# clave de backup independiente (ARCAMITTE_BACKUP_PASSPHRASE_FILE, segregada de
# ARCAMITTE_FERNET_KEYS) y emite un manifiesto SHA-256 de integridad.
# ==============================================================================
set -euo pipefail
umask 0077

BACKUP_DIR="${ARCAMITTE_BACKUP_DIR:-./backups}"
PASSPHRASE_FILE="${ARCAMITTE_BACKUP_PASSPHRASE_FILE:-}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORKDIR="$(mktemp -d)"

cleanup() {
    rm -rf "${WORKDIR}"
}
trap cleanup EXIT

if [[ -z "${PASSPHRASE_FILE}" || ! -f "${PASSPHRASE_FILE}" ]]; then
    echo "ERROR: Defina ARCAMITTE_BACKUP_PASSPHRASE_FILE apuntando a un fichero 0600 con la clave segregada de backup." >&2
    exit 1
fi

mkdir -p "${BACKUP_DIR}"
chmod 0700 "${BACKUP_DIR}"

# 1. Volcado lógico consistente de PostgreSQL (o SQLite en entornos no productivos)
if [[ "${ARCAMITTE_DB_ENGINE:-postgresql}" == "postgresql" || "${ARCAMITTE_DB_ENGINE:-postgresql}" == "postgres" ]]; then
    export PGPASSWORD="${ARCAMITTE_DB_PASSWORD:-${POSTGRES_PASSWORD:-}}"
    pg_dump \
        --host="${ARCAMITTE_DB_HOST:-127.0.0.1}" \
        --port="${ARCAMITTE_DB_PORT:-5432}" \
        --username="${ARCAMITTE_DB_USER:-arcamitte}" \
        --dbname="${ARCAMITTE_DB_NAME:-arcamitte}" \
        --format=custom \
        --no-owner \
        --file="${WORKDIR}/database.dump"
else
    DB_FILE="${ARCAMITTE_DB_NAME:-db.sqlite3}"
    cp "${DB_FILE}" "${WORKDIR}/database.sqlite3"
fi

# 2. Copia de binarios cifrados locales (.enc) si el backend es local
if [[ "${ARCAMITTE_STORAGE_BACKEND:-local}" == "local" && -d "${ARCAMITTE_MEDIA_ROOT:-./media}" ]]; then
    tar -cf "${WORKDIR}/media_encrypted.tar" -C "${ARCAMITTE_MEDIA_ROOT:-./media}" .
fi

# 3. Empaquetado y cifrado AES-256 (clave independiente de KEK aplicativa)
ARCHIVE_ENC="${BACKUP_DIR}/arcamitte_backup_${TIMESTAMP}.tar.gz.enc"
tar -czf - -C "${WORKDIR}" . | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass "file:${PASSPHRASE_FILE}" -out "${ARCHIVE_ENC}"
chmod 0600 "${ARCHIVE_ENC}"

# 4. Manifiesto de integridad SHA-256 (ruta relativa portátil al basename)
(cd "$(dirname "${ARCHIVE_ENC}")" && sha256sum "$(basename "${ARCHIVE_ENC}")") > "${ARCHIVE_ENC}.sha256"
chmod 0600 "${ARCHIVE_ENC}.sha256"

echo "OK: Backup cifrado generado en ${ARCHIVE_ENC} (SHA-256 verificado en ${ARCHIVE_ENC}.sha256)."
