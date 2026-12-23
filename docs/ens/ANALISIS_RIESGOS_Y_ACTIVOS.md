# Análisis de Riesgos, Inventario de Activos y Conformidad Criptográfica (ENS RD 311/2022)

**Medidas ENS cubiertas:** `op.pl.1` (Análisis de riesgos), `op.pl.5` (Componentes certificados / CCN-STIC-807), `op.exp.1` (Inventario de activos)  
**Metodología de referencia:** MAGERIT v3 / CCN-STIC-803 (Valoración de sistemas) / CCN-STIC-807 (Criptología de empleo en el ENS)

---

## 1. Categorización del Sistema (Anexo I RD 311/2022)

Arcamitte custodia y entrega documentos confidenciales (nóminas, expedientes judiciales, auditorías, contratos, datos especialmente protegidos) con valor probatorio y no repudio.

| Dimensión de Seguridad | Nivel Asignado | Justificación |
| :--- | :---: | :--- |
| **Confidencialidad (C)** | **ALTO** | La revelación no autorizada de documentos custodiados produce perjuicio grave legal, regulatorio (RGPD) e institucional. |
| **Integridad (I)** | **ALTO** | La alteración de documentos, claves DEK o registros de auditoría invalida su valor probatorio. |
| **Trazabilidad (T)** | **ALTO** | Se exige cadena de custodia inmutable, encadenamiento criptográfico y no repudio en accesos y exportaciones. |
| **Autenticidad (A)** | **ALTO** | La suplantación de emisores, auditores o destinatarios compromete el trámite administrativo confidencial. |
| **Disponibilidad (D)** | **ALTO** | La indisponibilidad prolongada bloquea entregas confidenciales con plazos legales perentorios. |

**Categoría resultante del sistema:** **ALTA** (basta con que una dimensión sea ALTA conforme al Anexo I del RD 311/2022).

---

## 2. Inventario de Activos (`op.exp.1`)

| ID Activo | Tipo | Descripción | Ubicación / Componente | Propietario Lógico | Criticidad |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `ACT-01` | Información | Documentos confidenciales cifrados en reposo (`.enc`, formato `ARCA1`) | `media/` o bucket S3/MinIO | UO Emisora | Crítica |
| `ACT-02` | Información | Metadatos de custodia, `encrypted_dek`, correos autorizados, calificación | PostgreSQL (`EncryptedDocument`) | Responsable de la Información | Crítica |
| `ACT-03` | Información | Registros de auditoría encadenados, cabeza de cadena y recibos firmados/sellados | PostgreSQL (`DocumentAccessLog`, `AuditChainHead`, `AuditExportReceipt`) | Responsable de Seguridad / Auditor | Crítica |
| `ACT-04` | Claves | Llavero maestro KEK (`ARCAMITTE_FERNET_KEYS`), clave de firma electrónica (`ARCAMITTE_AUDIT_SIGNING_PRIVATE_KEY_PATH`), `ARCAMITTE_SECRET_KEY` | Gestor de secretos / `.env` (`0600`) | Administrador Global / KMS | Crítica |
| `ACT-05` | Credenciales | Cuentas de usuario, hashes Scrypt, secretos TOTP cifrados, códigos de rescate, hashes `APIToken` y OTP HMAC-SHA256 | PostgreSQL (`auth_user`, `UserProfile`, `APIToken`, `AccessVerificationToken`) | Responsable de Seguridad | Crítica |
| `ACT-06` | Software | Aplicación Django/DRF (`arcamitte`, `config`) y dependencias declaradas en `pyproject.toml`/`poetry.lock` (SBOM CycloneDX en CI) | Contenedores `web` y `worker` | Responsable del Sistema | Alta |
| `ACT-07` | Infraestructura | Proxy inverso Nginx TLS 1.2/1.3, PostgreSQL 16, Redis 7, ClamAV, MinIO/S3 | `docker-compose.yml`, `deploy/nginx/arcamitte.conf` | Responsable del Sistema | Alta |
| `ACT-08` | Servicios Ext. | Servidor SMTP corporativo (TLS/SSL), TSA cualificada RFC 3161, SIEM/SOC webhook | Redes externas autorizadas (`arcamitte_egress`) | Terceros / Operación | Alta |

---

## 3. Análisis de Riesgos y Plan de Tratamiento (`op.pl.1`)

Escala de riesgo residual: **1–4 Bajo**, **5–9 Medio**, **10–15 Alto**, **16–25 Crítico** (`Probabilidad [1-5] × Impacto [1-5]`).

| ID Riesgo | Amenaza (MAGERIT) | Activos | Riesgo Inherente | Salvaguardas Implementadas en Arcamitte | Riesgo Residual | Acción Adicional Externa |
| :--- | :--- | :--- | :---: | :--- | :---: | :--- |
| `RSK-01` | Compromiso de confidencialidad de documentos en reposo (`E.18`/`A.11`) | `ACT-01`, `ACT-02`, `ACT-04` | 20 (Crítico) | Cifrado de sobre streaming AES-256-GCM (`ARCA1` con AAD) + KEK AES-256-GCM (`ARCA_KEK_V2` HKDF-SHA256) + crypto-shredding + NIST SP 800-88 + `SecureSpooledTemporaryFile`. | 4 (Bajo) | Custodiar KEK en HSM/KMS y cifrado de volumen (LUKS/KMS). |
| `RSK-02` | Acceso no autorizado / suplantación de cuentas privilegiadas (`A.5`) | `ACT-05`, `ACT-02` | 20 (Crítico) | 2FA/TOTP HMAC-SHA256 (256 bits) obligatorio por defecto para todos los usuarios (`op.acc.6`), Scrypt, bloqueo 5 fallos, idle timeout 15 min (`mp.eq.2`), enlace IP, sesión única, segregación de funciones (`op.acc.3`). | 4 (Bajo) | Revisión trimestral de altas/bajas y SSO corporativo opcional. |
| `RSK-03` | Alteración o borrado de registros de auditoría (`A.8`/`A.15`) | `ACT-03` | 20 (Crítico) | `ImmutableAuditQuerySet` (bloqueo `update`/`delete`/`bulk_update`), `AuditExportReceipt.save()` inmutable, hash chaining JSON canónico v2 + `AuditChainHead`, verificación horaria en `worker`, RFC 3161 fail-closed y sello electrónico Ed25519. | 4 (Bajo) | Replicación externa WORM/SIEM y sincronización NTP/ROA. |
| `RSK-04` | Ingesta y distribución de malware o contenido activo (`A.8`) | `ACT-01`, `ACT-06` | 16 (Crítico) | Validación Magic Bytes, anti-Zip-Bomb real, bloqueo de PDF JS/Launch/RichMedia y macros Office (`vbaProject.bin`), ClamAV `zINSTREAM` fail-closed obligatorio en producción, limpieza de metadatos (`mp.info.5`). | 4 (Bajo) | Mantener firmas ClamAV actualizadas y EDR en puestos receptores. |
| `RSK-05` | Fuga por canal web o correo en claro (`A.14`/`E.19`) | `ACT-01`, `ACT-05`, `ACT-08` | 16 (Crítico) | TLS 1.2/1.3 Nginx CCN-STIC-807, SMTP TLS/SSL obligatorio en producción, eliminación de contraseñas en claro en correos de reset, `Cache-Control: no-store`, CSP con nonce sin Google Fonts, `/api/docs/` deshabilitado en prod. | 3 (Bajo) | Configurar SPF/DKIM/DMARC y certificado TLS cualificado en proxy. |
| `RSK-06` | Compromiso de cadena de suministro / dependencias vulnerables (`A.24`) | `ACT-06`, `ACT-07` | 15 (Alto) | GitHub Actions fijadas por SHA, `poetry.lock`, Dependabot, `pip-audit`, Trivy (`ignore-unfixed: false`), SBOM CycloneDX, Bandit, Semgrep, Gitleaks y contenedor non-root `read_only`. | 4 (Bajo) | Firma de imágenes Docker (Cosign) y registry privado con digest SHA-256. |
| `RSK-07` | Denegación de servicio / agotamiento de recursos (`A.24`/`A.25`) | `ACT-06`, `ACT-07` | 15 (Alto) | Throttling atómico compartido vía Redis, `limit_req`/`limit_conn` en Nginx, límites de archivo/PDF/lote JSON, límites `cpus`/`mem_limit`/`pids_limit` en Compose, worker resiliente. | 6 (Medio) | Mitigación DDoS L3/L4/L7 en perímetro/ISP y réplica HA. |
| `RSK-08` | Pérdida de datos o indisponibilidad prolongada por fallo grave (`I.5`/`A.25`) | `ACT-01`, `ACT-02`, `ACT-03` | 16 (Crítico) | `scripts/backup_ens.sh` (backups cifrados AES-256 + SHA-256) y `scripts/restore_verify_ens.sh`, arquitectura stateless lista para recuperación. | 6 (Medio) | Copias off-site inmutables (3-2-1) y CPD secundario (RTO/RPO). |

---

## 4. Conformidad Criptográfica (`op.pl.5`, `op.exp.11` y CCN-STIC-807)

| Función Criptográfica | Algoritmo / Primitiva Implementada | Conformidad CCN-STIC-807 (Nivel ALTO) | Referencia en Código |
| :--- | :--- | :--- | :--- |
| Cifrado simétrico de documentos (DEK) | **AES-256-GCM** por bloques de 64 KB (`ARCA1` con AAD por bloque y bandera `is_final`) | ✅ Admitido (AEAD 256 bits) | `arcamitte/crypto.py` (`encrypt_stream_to_file`, `decrypt_stream`) |
| Envoltura de claves maestras (KEK) | **AES-256-GCM** con derivación **HKDF-SHA256** (`ArcamitteKeyring`, `ARCA_KEK_V2:`) | ✅ Admitido (256 bits AEAD; compatibilidad solo descifrado para tokens `MultiFernet` previos) | `arcamitte/crypto.py` (`ArcamitteKeyring`) |
| Derivación / Hash de contraseñas | **Scrypt** (`ScryptPasswordHasher` primario) + fallback PBKDF2-SHA256 | ✅ Admitido (resistente a GPU/ASIC) | `config/settings.py` (`PASSWORD_HASHERS`) |
| Integridad y encadenamiento de auditoría | **SHA-256** sobre JSON canónico + `AuditChainHead` | ✅ Admitido (>= 256 bits) | `arcamitte/models.py`, `arcamitte/services.py` |
| Autenticación 2FA / TOTP | **HMAC-SHA256** (RFC 6238) con secreto CSPRNG de **256 bits** | ✅ Admitido | `arcamitte/totp.py` |
| OTP de entrega documental | CSPRNG (`secrets`) + persistencia **HMAC-SHA256** salado | ✅ Admitido | `arcamitte/models.py`, `arcamitte/services.py` |
| Firma / Sello electrónico de recibos | **Ed25519**, **ECDSA (P-256/P-384)** o **RSA-PSS (>= 2048/3072 bits) con SHA-256+** | ✅ Admitido (en Nivel ALTO se recomienda Ed25519 / ECDSA P-384 / RSA >= 3072) | `arcamitte/crypto.py` (`sign_audit_payload`) |
| Sellado de tiempo | **RFC 3161 / CMS SignedData** con SHA-256/384/512, verificación X.509 en `TSTInfo.genTime` | ✅ Admitido (requiere TSA cualificada eIDAS en producción) | `arcamitte/timestamping.py` |
| Transporte TLS | **TLS 1.3** y **TLS 1.2** con suites ECDHE+AES-GCM/CHACHA20 | ✅ Admitido | `deploy/nginx/arcamitte.conf`, `arcamitte/utils.py` |

### Nota sobre Productos Certificados (CPSTIC — `op.pl.5`)
El microservicio Arcamitte se construye sobre primitivas criptográficas estándar (`cryptography` / OpenSSL) y ofrece interfaces limpias para integrarse en producción con componentes incluidos en el **Catálogo de Productos y Servicios de Seguridad de las TIC (CPSTIC)** del CCN:
1. **HSM / KMS certificado** para custodia y rotación de `ARCAMITTE_FERNET_KEYS` y clave privada de sello electrónico.
2. **TSA cualificada eIDAS** (ej. FNMT-RCM) para `ARCAMITTE_RFC3161_TSA_URL` y `ARCAMITTE_RFC3161_CA_BUNDLE`.
3. **Cortafuegos / WAF y SIEM** certificados o cualificados en el perímetro de la organización.
