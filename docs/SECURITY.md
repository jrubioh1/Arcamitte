# Modelo y Controles de Seguridad de Arcamitte

> 📖 **Guía Didáctica para Operadores y Administradores:**  
> Para una explicación pedagógica paso a paso orientada a usuarios no criptógrafos (explicación del Cifrado de Sobre, cómo funciona la rotación de claves maestras y el diccionario exhaustivo de variables de entorno `ARCAMITTE_*`), consulte el **[Manual de Ciberseguridad y Guía de Configuración para Operadores (docs/SECURITY_CONFIG_GUIDE.md)](SECURITY_CONFIG_GUIDE.md)**.

Este documento expone los controles técnicos de ciberseguridad implementados en **Arcamitte**, alineados con **ENS Categoría ALTA**, **NIST SP 800-53 Rev. 5**, **NIST SP 800-57 Part 1**, **NIST SP 800-63B**, **NIST SP 800-88 Rev. 1** y **OWASP API Security Top 10 (2023)**.

---

## 1. Mapeo de Mitigaciones OWASP API Security Top 10 (2023)

| Identificador OWASP | Vector de Riesgo | Controles Implementados en Arcamitte |
| :--- | :--- | :--- |
| **API1:2023 – Broken Object Level Authorization (BOLA)** | Acceso a documentos de otros departamentos mediante manipulación de identificadores. | • **Malla Departamental (UO Mesh):** Un usuario solo puede visualizar documentos cuya `origin_uo` o `target_uo` coincida con sus membresías activas.<br>• **Identificación Opaca:** El acceso público se referencia exclusivamente por el hash criptográfico SHA-256 del binario original, impidiendo la enumeración de IDs secuenciales. |
| **API2:2023 – Broken Authentication** | Compromiso de credenciales o suplantación de identidad en peticiones de API. | • **Tokens de Conocimiento Cero:** Las claves M2M (`arca_live_...`) se guardan únicamente como resumen SHA-256.<br>• **OTPs Efímeros Hasheados:** Códigos de 6 dígitos generados mediante CSPRNG (`secrets`), persistidos en BD únicamente como HMAC-SHA256 con sal aleatoria (nunca en claro), vida útil de 15 minutos y bloqueo tras 3 intentos fallidos.<br>• **Comparación en Tiempo Constante:** Validación con `secrets.compare_digest` para neutralizar ataques de canal lateral. |
| **API3:2023 – Broken Object Property Level Authorization** | Exposición o alteración indebida de atributos internos sensibles (DEK, flags). | • Los serializers de Django REST Framework aíslan los campos internos (`encrypted_dek`, `salt`, `internal_id`).<br>• El estado criptográfico público no expone listas de correos ni metadatos de custodia. |
| **API4:2023 – Unrestricted Resource Consumption** | Denegación de servicio por subida masiva de archivos o saturación de peticiones. | • **Límites de Tasa (Throttling):** Restricción de peticiones por IP en memoria caché (15 req/min para solicitudes, 30 req/min para canje).<br>• **Tamaño Máximo Estricto:** Validación de tamaño en streaming previa al procesamiento en memoria (por defecto 50 MB, configurable mediante `ARCAMITTE_MAX_FILE_SIZE`). |
| **API5:2023 – Broken Function Level Authorization** | Usuarios con permisos básicos ejecutando acciones administrativas o de auditoría. | • Segregación estricta de funciones (`ENS op.acc.3`): rol `OPERATOR` (emisión y gestión de su UO sin acceso a auditoría), rol `AUDITOR` (solo inspección y descarga forense preservada sin capacidad de emisión), rol `Auditor Global` (`is_global_auditor`, lectura y verificación global de cadena sin escritura) y `ADMIN`.<br>• Las descargas de auditoría requieren verificación concurrente en base de datos de la membresía y permisos del usuario antes de descifrar. |
| **API6:2023 – Unrestricted Access to Sensitive Business Flows** | Deducción de existencia de archivos mediante análisis de tiempos de respuesta (*Timing Attacks*). | • **Retardo Criptográfico Sintético:** Ante hashes inexistentes o correos no autorizados, el microservicio calcula síncronamente `hashlib.pbkdf2_hmac("sha256", ..., iterations=20000)` para equiparar la latencia con peticiones legítimas (CWE-208).<br>• **Respuestas Genéricas:** El sistema devuelve siempre el mismo mensaje indistinguible independientemente de si el documento existe o no. |
| **API7:2023 – Server Side Request Forgery (SSRF)** | Peticiones arbitrarias inducidas hacia servicios internos. | • El microservicio no realiza descargas ni peticiones HTTP salientes basadas en URLs provistas por el usuario.<br>• Todas las salidas HTTPS hacia TSA RFC 3161 y SIEM webhook se validan mediante `validate_outbound_https_url()` (bloqueo de esquemas inseguros, redirecciones HTTP 30x e IPs privadas/loopback/link-local en producción) y `build_hardened_ssl_context()` (TLS >= 1.2). |
| **API8:2023 – Security Misconfiguration** | Claves criptográficas por defecto o entornos de producción mal configurados. | • **Validación Fail-Closed en Arranque (`validate_production_settings()` y `ArcamitteConfig.ready()`):** Con `DEBUG=False`, la aplicación bloquea el arranque ante `SECRET_KEY` débil, `ALLOWED_HOSTS` inseguro, `ARCAMITTE_FERNET_KEYS` inválido/placeholder, SMTP sin TLS/SSL o backend de consola, S3/SIEM/TSA sin HTTPS, ClamAV en modo fail-open, MFA desactivado o falta de CA bundle RFC 3161. |
| **API9:2023 – Improper Inventory Management** | Exposición de endpoints obsoletos o superficies administrativas innecesarias. | • Enrutamiento unificado bajo espacios de nombres explícitos (`arcamitte:`, `dashboard:`, `api/v1/`).<br>• Panel nativo `/admin/` deshabilitado por defecto (`ARCAMITTE_ENABLE_DJANGO_ADMIN=false`), documentación OpenAPI (`/api/schema/`, `/api/docs/`, `/api/redoc/`) deshabilitada por defecto en producción (`ARCAMITTE_ENABLE_API_DOCS=false`) y protegida con `IsAuthenticated`, y `/api/v1/health/` con respuesta pública mínima sin detalles internos. |
| **API10:2023 – Unsafe Consumption of APIs** | Confianza ciega en entradas de sistemas externos. | • Validación rigurosa de tipos y esquemas mediante formularios y serializers antes de interactuar con la capa criptográfica. |

---

## 2. Validación de Archivos en Profundidad (*Defense in Depth*)

Para neutralizar la subida de ejecutables camuflados (por ejemplo, renombrar `malware.exe` a `documento.pdf`), el validador `arcamitte/validators.py` ejecuta una inspección en tres niveles:

1. **Nivel 1 (Tamaño y Extensión):** Verifica el límite `ARCAMITTE_MAX_FILE_SIZE` antes de leer el flujo y restringe la extensión a la lista blanca de documentos corporativos admitidos (`.pdf`, `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.odg`, `.doc`, `.xls`, `.ppt`).
2. **Nivel 2 (MIME Type Declarado):** Comprueba el encabezado `Content-Type` enviado por el navegador o cliente API frente al conjunto permitido para la extensión declarada.
3. **Nivel 3 (Firma Binaria Real, Inspección Estructural y Bloqueo de Contenido Activo en Python Puro):** Lee la cabecera del archivo (sin depender de `libmagic` externo) para verificar firmas mágicas (`%PDF-`, OLE2 `\xd0\xcf\x11\xe0`, ZIP `PK\x03\x04`), valida la estructura interna y el tamaño real descomprimido (anti-Zip-Bomb por lectura acotada) de contenedores OOXML/ODF y bloquea contenido activo (`ARCAMITTE_BLOCK_ACTIVE_CONTENT=true`: `/JavaScript`, `/JS`, `/Launch`, `/RichMedia` en PDF y `vbaProject.bin`, `/macrosheets/`, `basic/` en Office/ODF):
   - Ejecutables ELF, PE (Windows EXE/DLL), scripts, contenedores ZIP falsificados o documentos con macros/JavaScript son rechazados de inmediato con `ValidationError`.
4. **Nivel 4 (Antivirus ClamAV y Limpieza de Metadatos):** Escaneo en memoria vía ClamAV `zINSTREAM` (fail-closed obligatorio en producción) y depuración automática de metadatos originales (`/Info`, XMP, `docProps/*`, `meta.xml`) previa a la entrega (`ARCAMITTE_STRIP_DOCUMENT_METADATA=true`, ENS `mp.info.5`).

---

## 3. Sanitización Física de Medios (NIST SP 800-88 Rev. 1)

El borrado de un archivo en la mayoría de los sistemas operativos modernos únicamente desvincula el puntero del inodo, dejando los sectores físicos del disco accesibles para recuperación forense.

Arcamitte neutraliza este riesgo mediante el procedimiento `shred_and_delete_file`:
1. Identifica el tamaño exacto del archivo cifrado.
2. Abre el descriptor existente en modo binario de lectura/escritura sin truncado (`r+b`), posiciona el cursor en `0` y sobrescribe cada bloque in-place con bytes aleatorios criptográficos (`os.urandom`).
3. Ejecuta `f.flush()`, `os.fsync()`, `f.truncate(0)` y un segundo `os.fsync()` para garantizar el vaciado en almacenamiento.
4. Ejecuta `os.remove(path)` desvinculando el inodo. En almacenamiento remoto S3/MinIO, el borrado irreversible de la DEK (*Crypto-Shredding*) se complementa con `storage.delete()`.

---

## 4. Trazabilidad Forense en Metadatos y Mitigación de DoS en PDFs

Para cumplir con **ENS Nivel ALTO** y **NIST SP 800-53 (AC-21 / AU-10)** sin degradar la experiencia visual del usuario:
1. **Marcas en Metadatos (Sin alteración visual):** El módulo `arcamitte.watermark` inyecta las evidencias de entrega (`/ArcamitteRecipient`, `/ArcamitteClientIP`, `/ArcamitteTimestamp`, `/ArcamitteDocHash`) exclusivamente en el diccionario `/Info` del PDF. Las páginas permanecen 100% limpias e intactas.
2. **Mitigación CVE-2026-119204 y Alertas GHSA (`pypdf >= 7.0.0`):** El entorno utiliza `pypdf 7.0.0`, que incorpora límites duros al análisis y copias del árbol de páginas (`/Pages`), límites a formularios XFA y decodificación estricta de imágenes, eliminando riesgos de denegación de servicio por consumo masivo de memoria o bucles infinitos.
3. **Hardening Anti-DoS en Aplicación:** Se impone un umbral máximo de 1.000 páginas (`MAX_PDF_PAGES_TO_WATERMARK = 1000`) y captura defensiva de `MemoryError`/`RecursionError` para proteger la disponibilidad de los workers de Django.

---

## 5. Recomendaciones de Despliegue en Producción

Para entornos corporativos de producción:
1. **Terminación TLS:** Desplegar detrás de un proxy inverso (Nginx, Envoy o Caddy) con TLS 1.3 forzado y conjuntos de cifrado seguros (*Forward Secrecy*).
2. **Servidor WSGI/ASGI:** Ejecutar Django bajo Gunicorn o Uvicorn con usuarios sin privilegios (`nobody` o usuario de servicio dedicado `arcamitte`).
3. **Almacenamiento Cifrado:** Montar el directorio de archivos cifrados (`media/`) en un volumen con cifrado de disco completo (LUKS / BitLocker).
4. **Custodia de Claves:** Suministrar la variable `ARCAMITTE_FERNET_KEY` (o `ARCAMITTE_FERNET_KEYS`) mediante inyección en tiempo de ejecución desde un gestor de secretos (HashiCorp Vault, AWS Secrets Manager o GCP Secret Manager) o `.env` restringido (`chmod 600`).
5. **Contenedores Hardened (CIS Docker Benchmark):** El `Dockerfile` y `docker-compose.yml` ejecutan la aplicación como usuario sin privilegios (`10001:10001`), con raíz en solo lectura (`read_only: true`), `cap_drop: [ALL]`, `no-new-privileges:true`, `/tmp` montado con `noexec,nosuid`, límites de recursos (`mem_limit`, `cpus`, `pids_limit`), rotación de logs y redes segmentadas (`arcamitte_db`, `arcamitte_cache`, `arcamitte_storage`, `arcamitte_av`, `arcamitte_egress`, `arcamitte_edge`). El comando `setup_staging.py` queda excluido de la imagen de producción.
6. **Caché Multi-Worker y Rate Limiting:** Por defecto, en local y pruebas se usa `ARCAMITTE_CACHE_BACKEND=locmem` (`LocMemCache`, sin requerir Redis). En despliegues productivos multi-worker (preconfigurado en `docker-compose.yml` con `redis:7-alpine`, política `volatile-lru`), configurar `ARCAMITTE_CACHE_BACKEND=redis` y `ARCAMITTE_REDIS_URL` (obligatorio en modo fail-closed) para compartir entre workers Gunicorn el throttling de API Tokens (`APITokenRateThrottle`), el límite por correo destinatario OTP y el caché perimetral de `IPBanMiddleware`. En despliegues fuera de Docker, instalar adicionalmente el cliente Python `redis` (incluido en `Dockerfile`, no en `pyproject.toml`).
7. **Cabeceras HTTP, Outbox, Sesiones y Fail-Secure:** `SecurityHeadersMiddleware` inyecta un nonce criptográfico por petición en `Content-Security-Policy` (sin `'unsafe-inline'` en `script-src` y sin fuentes externas de Google Fonts) junto a `Permissions-Policy`, `Cache-Control: no-store` en respuestas autenticadas y `/api/v1/`, `X-Permitted-Cross-Domain-Policies: none` y `Cross-Origin-Resource-Policy: same-origin`. `SessionSecurityMiddleware` impone expiración de cuenta (`op.acc.4`), tiempo máximo de inactividad (`ARCAMITTE_SESSION_IDLE_TIMEOUT=900`, `mp.eq.2`), enlace de sesión a IP en modo fail-closed y sesión concurrente única. Los envíos SMTP y webhooks SIEM se persisten cifrados con `ArcamitteKeyring` (AES-256-GCM) en PostgreSQL (`OutboundJob`) y se despachan mediante `manage.py run_outbox_worker` (con purga automática de payloads en DLQ, verificación horaria de la cadena de auditoría y purga diaria de sesiones/Outbox). Véase [`docs/ens/DECLARACION_APLICABILIDAD_SOA.md`](ens/DECLARACION_APLICABILIDAD_SOA.md) para la matriz completa de cumplimiento ENS RD 311/2022 Categoría ALTA.
