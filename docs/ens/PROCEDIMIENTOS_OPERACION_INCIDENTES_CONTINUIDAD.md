# Procedimientos de Operación, Gestión de Incidentes (CCN-STIC-817) y Continuidad

**Medidas ENS cubiertas:** `org.3`, `op.pl.3`, `op.pl.4`, `op.exp.3`, `op.exp.4`, `op.exp.5`, `op.exp.7`, `op.exp.9`, `op.cont.1`–`op.cont.4`, `op.mon.2`, `mp.sw.2`, `mp.info.6`

---

## 1. Gestión de Configuración, Parcheo y Cambios (`org.3`, `op.exp.3`–`op.exp.5`, `mp.sw.2`)

### 1.1 Línea Base y Validación de Configuración (`op.exp.3`)
- Toda configuración productiva se gestiona mediante variables de entorno (`.env` con permisos `chmod 600` o gestor de secretos) basándose en [`.env.example`](../../.env.example).
- El arranque del contenedor (`scripts/docker-entrypoint.sh`) valida automáticamente `python manage.py check --deploy --fail-level WARNING` y `validate_production_settings()`, abortando si existe cualquier parámetro inseguro.
- En producción `ARCAMITTE_RUN_MIGRATIONS=false`; las migraciones se ejecutan de forma controlada y aislada antes de desplegar los nuevos contenedores web (`docker compose run --rm web python manage.py migrate --noinput`).

### 1.2 Ventanas de Mantenimiento y Actualizaciones de Seguridad (`op.exp.4`, `op.pl.3`)
| Severidad CVE (CVSS / CCN-CERT) | Plazo Máximo de Remediación | Procedimiento |
| :--- | :---: | :--- |
| **Crítica (9.0–10.0) o explotada activamente** | **24–72 horas** | Parcheo de emergencia, reconstrucción de imagen Docker, verificación `pip-audit` + `Trivy` + `pytest` y despliegue con rollback listo. |
| **Alta (7.0–8.9)** | **15 días** | Revisión PR Dependabot / actualización `poetry.lock`, pruebas CI completas y despliegue en ventana semanal. |
| **Media / Baja (< 7.0)** | **30–90 días** | Integración en ciclo mensual de mantenimiento. |

### 1.3 Gestión de Cambios y Aceptación (`op.exp.5`, `mp.sw.2`)
1. Toda modificación de código/infraestructura se realiza mediante Pull Request con revisión por pares independiente.
2. Criterios obligatorios de aceptación en CI:
   - `tests.yml`: `manage.py check`, `manage.py check --deploy --fail-level WARNING`, `pytest` al 100% en verde.
   - `security.yml`: `ruff`, `mypy`, `bandit`, `semgrep`, `shellcheck`, `pip-audit`, `gitleaks`, `hadolint`, `trivy` (imagen + IaC), generación SBOM CycloneDX y smoke test de contenedor no-root sin comandos de staging.
3. Plan de vuelta atrás (rollback): mantener la etiqueta de imagen anterior inmutable y realizar copia previa de la base de datos (`scripts/backup_ens.sh`) antes de aplicar migraciones destructivas.

---

## 2. Procedimiento de Gestión y Registro de Incidentes (`op.exp.7`, `op.exp.9`, CCN-STIC-817)

### 2.1 Fuentes de Detección en Arcamitte
Eventos críticos emitidos en tiempo real al SIEM (`ARCAMITTE_SIEM_WEBHOOK_URL`) y registrados en `DocumentAccessLog`:
- `log_tamper`: Ruptura o truncamiento detectado por `verify_audit_log_chain()` (ejecución horaria automática en `worker` y bajo demanda por Auditor Global).
- `malware_detected`: Fichero malicioso interceptado por ClamAV en subida o reactivación.
- `session_hijack_detected`: Discrepancia de dirección IP sobre cookie de sesión activa.
- `ip_ban` / `user_lockout`: Ataques de fuerza bruta o credential stuffing.
- `outbox_dlq`: Agotamiento de reintentos en entrega de correos/alertas SIEM.
- `master_key_rotated` / `totp_admin_reset` / `token_created` / `token_revoked` / `governance_policy_updated`: Cambios de alto impacto en seguridad.

### 2.2 Playbooks de Respuesta Rápida
1. **Incidente `log_tamper` (Peligrosidad: CRÍTICA):**
   - **Contención:** Congelar accesos administrativos no esenciales, realizar snapshot forense de PostgreSQL y extraer logs externos del proxy/SIEM.
   - **Análisis:** Comparar `AuditChainHead`, `corrupted_log_id` y último recibo firmado `AuditExportReceipt` + `.tsr` RFC 3161.
   - **Notificación:** Comunicar de inmediato al Responsable de Seguridad y a **CCN-CERT** (plataforma LUCIA, conforme a CCN-STIC-817).
2. **Incidente Compromiso de Clave Maestra o Token M2M (Peligrosidad: CRÍTICA):**
   - **Contención:** Revocar el `APIToken` afectado inmediatamente (`/dashboard/api-tokens/`). Si hay sospecha sobre `ARCAMITTE_FERNET_KEYS`, desplegar nueva clave primaria en cabeza y ejecutar `python manage.py rotate_master_key --use-current-primary`.
   - **Erradicación:** Revocar sesiones activas y forzar restablecimiento de contraseñas / 2FA en cuentas afectadas.
3. **Incidente `malware_detected` o `session_hijack_detected` (Peligrosidad: ALTA):**
   - **Contención:** Verificar bloqueo automático del archivo/sesión, banear IP origen si procede (`/dashboard/seguridad/ips-baneadas/`) y comprobar cuenta afectada.
   - **Notificación RGPD:** Si existiera brecha de datos personales con riesgo para los derechos de los interesados, notificar a la **AEPD en < 72 horas** (art. 33 RGPD).

### 2.3 Plantilla de Registro de Incidentes (`op.exp.9`)
Todo incidente gestionado debe archivarse en el registro institucional del SOC con los campos mínimos:
`ID Incidente | Fecha/Hora detección UTC | Severidad CCN-STIC-817 (Bajo/Medio/Alto/Muy Alto/Crítico) | Evento Arcamitte / Hash evidencia | Activos afectados | Acciones de contención y erradicación | Responsable | Notificación CCN-CERT/AEPD (Sí/No + Ref.) | Fecha cierre | Lecciones aprendidas`.

---

## 3. Análisis de Impacto (BIA), Continuidad y Copias de Seguridad (`op.cont.1`–`op.cont.4`, `mp.info.6`)

### 3.1 Objetivos de Recuperación (`op.cont.1` — Categoría ALTA)
| Escenario de Interrupción | RTO Objetivo | RPO Objetivo | Estrategia Técnica |
| :--- | :---: | :---: | :--- |
| Caída de contenedor `web` o `worker` | < 5 min | 0 | Reinicio automático `restart: unless-stopped` + healthchecks Docker (`web` HTTP y `worker` heartbeat). |
| Corrupción o pérdida de PostgreSQL / `media/` | < 4 horas | <= 24 h (<= 1 h con WAL archiving) | Restauración verificada desde backups cifrados (`scripts/backup_ens.sh` + `scripts/restore_verify_ens.sh`). |
| Pérdida completa de CPD primario (`op.cont.4`) | < 8 horas | <= 1 hora | Reconstrucción desde imagen inmutable + réplica off-site de PostgreSQL/S3 + llavero KEK en KMS/Vault secundario. |

### 3.2 Operación de Copias de Seguridad Cifradas (`mp.info.6`)
- **Regla 3-2-1:** 3 copias (producción + backup local cifrado + copia externa off-site inmutable/WORM), 2 soportes distintos, 1 fuera de las instalaciones.
- **Ejecución de copia:**
  ```bash
  export ARCAMITTE_BACKUP_PASSPHRASE_FILE="/run/secrets/backup_passphrase"
  export ARCAMITTE_BACKUP_DIR="/var/backups/arcamitte"
  ./scripts/backup_ens.sh
  ```
  Genera un volcado lógico PostgreSQL (`pg_dump`) + archivo `media/` cifrados con **AES-256-CBC + PBKDF2-SHA256** (OpenSSL) y manifiesto `<archivo>.tar.gz.enc.sha256` verificable.
- **Separación de claves:** Las copias de seguridad **NUNCA** deben incluir el fichero `.env` ni `ARCAMITTE_FERNET_KEYS`; el llavero maestro se respalda por separado en el gestor de secretos/HSM corporativo (modelo N-2 recomendado).

### 3.3 Pruebas Periódicas de Restauración (`op.cont.3`)
- **Periodicidad:** Mensual automatizada de integridad y **semestral** de simulacro completo con acta firmada.
- **Verificación automatizada:**
  ```bash
  export ARCAMITTE_BACKUP_PASSPHRASE_FILE="/run/secrets/backup_passphrase"
  ./scripts/restore_verify_ens.sh /var/backups/arcamitte/arcamitte_backup_<timestamp>.tar.gz.enc
  ```
  El script valida obligatoriamente en modo fail-closed el manifiesto `.sha256`, descifra el backup en un directorio temporal aislado (`0700`), verifica la integridad del volcado (`pg_restore --list` / `PRAGMA integrity_check`) y elimina el directorio temporal al finalizar. En simulacro semestral, levantar una instancia aislada con el volcado restaurado y ejecutar `verify_audit_log_chain()` + prueba de descarga de documento cifrado.

---

## 4. Métricas Operativas y de Seguridad (`op.mon.2`, `op.pl.4`)

| Indicador (KPI) | Fuente | Umbral de Alerta | Frecuencia |
| :--- | :--- | :--- | :---: |
| Integridad de cadena de auditoría | `verify_audit_log_chain()` (`worker`) | Cualquier valor `is_valid=False` | Horaria |
| Trabajos Outbox en DLQ (`FAILED`) | `/api/v1/health/` (Admin Global) / SIEM `outbox_dlq` | > 0 trabajos nuevos | Tiempo real |
| Disponibilidad de `web`, `worker`, `db`, `redis`, `clamav` | Healthchecks Docker + `/api/v1/health/` | Cualquier servicio `unhealthy` / `degraded` | 1 min |
| Intentos fallidos / IPs baneadas | Dashboard `/dashboard/analitica/` + SIEM | Pico anómalo o > 5 bloqueos/hora | Continua |
| Antigüedad de último backup verificado | Logs de `backup_ens.sh` / `restore_verify_ens.sh` | > 24 h sin backup o > 30 d sin verificación | Diaria |
| Tasa de adopción 2FA | `/dashboard/seguridad/2fa/` | < 100% de cuentas activas | Semanal |
