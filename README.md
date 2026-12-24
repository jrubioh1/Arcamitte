# Arcamitte — Microservicio Criptográfico de Custodia y Entrega Desatendida

<p align="center">
  <img src="arcamitte/static/arcamitte/img/logo.jpg" alt="Arcamitte Logo" width="160" style="border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.5);">
</p>

<p align="center">
  <strong>Plataforma Segura de Custodia Efímera de Archivos, Cifrado de Sobre, Malla Departamental y Destrucción Física (NIST SP 800-88 & OWASP Top 10)</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%20%7C%203.13%20%7C%203.14-blue?logo=python" alt="Python Version">
  <img src="https://img.shields.io/badge/Django-5.2-green?logo=django" alt="Django Version">
  <img src="https://img.shields.io/badge/Security-AES--256--GCM%20%2B%20KEK%20v2-red?logo=security" alt="Cryptography">
  <img src="https://img.shields.io/badge/Standard-NIST%20SP%20800--88%20Sanitization-purple" alt="NIST Sanitization">
  <img src="https://img.shields.io/badge/Architecture-Zero--Trust%20Mesh-orange" alt="Zero Trust">
  <img src="https://img.shields.io/badge/Coverage-100%25%20Pytest%20Green-success" alt="Pytest Status">
</p>

---

## 1. Etimología y Fundamento Filosófico: *Arca + Mittere*

El nombre **Arcamitte** se construyó a partir de dos términos en latín clásico que describen de forma directa el funcionamiento técnico de la aplicación:

### 1. La primera raíz: *Arca / Arcanum*
- **Origen latino:**
  - En su sentido material (*arca*), era el cofre de madera reforzada o hierro, la caja fuerte donde los romanos guardaban bajo llave el dinero, joyas y documentos de máximo valor.
  - En su sentido abstracto (*arcanum*), dio origen a la palabra "arcano", que significa secreto profundo, misterio impenetrable o algo reservado únicamente para quien posee el conocimiento o la clave.
- **Sentido técnico en Arcamitte:** Representa el archivo cifrado de extremo a extremo. Es el contenedor hermético donde los datos viajan sellados; si no se posee la clave efímera, es matemáticamente imposible abrirlo.

### 2. La segunda raíz: *Mittere*
- **Origen latino:**
  - Es el verbo en latín que significa enviar, despachar, remitir o lanzar hacia un destino.
  - De esta misma raíz derivan en español palabras como remitente, emisión, misión o transmitir.
- **Sentido técnico en Arcamitte:** Representa el tránsito o envío seguro del archivo a través de la red hacia el destinatario legítimo.

### El significado conjunto
Al unir ambas piezas morfológicas (**Arca + Mittere**):
> **Arcamitte** significa literalmente *"Enviar el arca"* o *"Despachar el secreto"*.

Describe con exactitud técnica la arquitectura: el cliente cifra el contenido dentro de una "caja fuerte" (el arca) y el servidor actúa únicamente como transportista que la despacha (*mittere*) sin poder ver jamás qué contiene en su interior.

---

## 2. Visión General del Sistema

**Arcamitte** es un microservicio autónomo y de alta seguridad diseñado para la **custodia criptográfica y entrega desatendida de documentos confidenciales**. Elimina de raíz la necesidad de contraseñas humanas legibles, transportes inseguros de binarios y almacenamiento indefinido de datos sensibles.

### Principios Fundamentales de Seguridad:
1. **Entrega Referenciada por Hash SHA-256:** El cliente o sistema integrador nunca envía el documento original por canales inseguros para solicitarlo; únicamente referencia su identificador criptográfico unívoco SHA-256.
2. **Cero Contraseñas Humanas (Zero-Knowledge):** No existen contraseñas memorizables. Cada documento se cifra en streaming por bloques mediante **AES-256-GCM (formato `ARCA1` con AAD anti-reordenamiento/truncamiento)** usando una clave simétrica efímera única de 256 bits (DEK) generada en RAM y protegida bajo cifrado de sobre (Envelope Encryption) con el llavero maestro **`ArcamitteKeyring` (`ARCA_KEK_V2`, AES-256-GCM derivado mediante HKDF-SHA256 sobre `ARCAMITTE_FERNET_KEYS`)**.
3. **Malla Departamental Aislada (UO Mesh):** Soporte multi-entidad mediante Unidades Organizativas (UO). Los documentos viajan cifrados de una UO emisora a una UO receptora con segregación estricta de funciones (`op.acc.3`: Operador emite/consulta, Auditor inspecciona/audita sin emitir, Auditor Global verifica la cadena global sin privilegios de escritura, Admin de UO gobierna su departamento).
4. **Verificación Desatendida con OTP Efímero:** El destinatario legítimo solicita el archivo mediante su correo corporativo previamente autorizado y recibe un código OTP de 6 dígitos con caducidad estricta (15 min) y límite de intentos (máx. 3). El código se almacena exclusivamente como HMAC-SHA256 con sal aleatoria (nunca en claro).
5. **Destrucción Segura Física y Crypto-Shredding (*Burn-After-Read* & Sanitización):** Al completarse el consumo (o alcanzarse la fecha de caducidad), la DEK se destruye irreversiblemente en base de datos (*Crypto-Shredding*, compatible con almacenamiento local y S3/MinIO) y, en almacenamiento local, el binario cifrado en disco es sobrescrito con bytes aleatorios criptográficos (`os.urandom`) + `fsync` antes de eliminarlo, garantizando cumplimiento **NIST SP 800-88**.
6. **Tokens M2M de Conocimiento Cero:** La API de integración utiliza credenciales de máquina con prefijo `arca_live_...`. Solo se persiste el hash SHA-256 en base de datos.
7. **Protección Contra Canales Laterales (Anti-Timing Attacks):** Los intentos de enumeración contra hashes inexistentes ejecutan retardos criptográficos sintéticos (PBKDF2) idénticos al cálculo de verificación real para mitigar ataques de temporización (CWE-208).

---

## 3. Arquitectura de Cifrado y Flujo de Vida

```mermaid
sequenceDiagram
    autonumber
    actor Emisor as Emisor / Sistema M2M
    participant Arca as Microservicio Arcamitte
    participant DB as Base de Datos Cifrada
    participant Storage as Disco (Sanitizable)
    actor Receptor as Destinatario Final
    participant Mail as Servidor SMTP

    Note over Emisor,Arca: 1. Fase de Ingesta y Cifrado
    Emisor->>Arca: Envío de archivo + UO Origen/Destino + Correos autorizados
    Arca->>Arca: Generar DEK única de 256 bits (CSPRNG en RAM)
    Arca->>Arca: Cifrar archivo en streaming AES-256-GCM por bloques (ARCA1)
    Arca->>Arca: Cifrar DEK con ArcamitteKeyring KEK v2 (AES-256-GCM)
    Arca->>Storage: Guardar binario cifrado (.enc en Local o S3/MinIO)
    Arca->>DB: Registrar metadatos, SHA-256, DEK cifrada y UO Mesh

    Note over Receptor,Mail: 2. Fase de Solicitud y Verificación
    Receptor->>Arca: Petición pública con SHA-256 y correo
    Arca->>Arca: Validar pertenencia del correo y disponibilidad
    Arca->>Arca: Generar OTP temporal (6 dígitos, CSPRNG)
    Arca->>Mail: Despachar OTP vía SMTP corporativo
    Receptor->>Arca: Canjear código OTP

    Note over Arca,Storage: 3. Descifrado en Memoria y Destrucción Física
    Arca->>Arca: Comparación en tiempo constante (compare_digest)
    Arca->>Storage: Leer binario cifrado a memoria RAM
    Arca->>Arca: Descifrar DEK -> Descifrar archivo en RAM
    Arca-->>Receptor: Stream binario descifrado (FileResponse)
    Arca->>Storage: Sobrescritura aleatoria (os.urandom) + Desvinculación física
    Arca->>DB: Marcar is_consumed=True, registrar log inmutable de auditoría
```

---

## 4. Matriz de Roles y Modelo de Gobernanza Departamental

Arcamitte implementa un modelo jerárquico inclusivo con separación de responsabilidades y soberanía departamental delegada:

| Rol | Ámbito | Cifrar y Tramitar | Consultar Asientos | Descarga de Auditoría Forense Preservada | Terminar y Destruir Asiento | Gestión de Personal |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Operador** | UO Asignada | ✅ Sí | ✅ Sí (de su UO) | ❌ No | ❌ No | ❌ No |
| **Auditor** | UO Asignada | ❌ No *(segregado `op.acc.3`)* | ✅ Sí (de su UO) | ✅ **Sí (Solo su UO)** | ❌ No | ❌ No |
| **Auditor Global** | Global | ❌ No *(solo lectura `op.acc.3`)* | ✅ Sí (Global) | ✅ **Sí (Global)** | ❌ No | ❌ No |
| **Admin de UO** | UO Asignada | ✅ Sí | ✅ Sí (de su UO) | ✅ Sí (de su UO) | ✅ **Sí (Solo de su UO)** | ✅ Sí (Personal UO) |
| **Admin Global** | Global | ✅ Sí | ✅ Sí (Global) | ✅ Sí (Global) | ✅ **Sí (Cualquier asiento)** | ✅ Sí (Global) |

### Atribuciones y Distinciones Específicas:
1. **Operador Departamental (`Role.OPERATOR`):** Cifra y remite trámites entre departamentos. Consulta el estado de canje de los asientos asignados a su Unidad Organizativa. No tiene acceso a logs de auditoría, descargas periciales ni destrucción manual anticipada.
2. **Auditor Departamental (`Role.AUDITOR`):** Rol estrictamente segregado de solo inspección y control (`ENS op.acc.3`). No puede emitir ni modificar documentos; puede consultar asientos/logs de su UO y realizar **Descargas de Auditoría Forense Preservadas** sin consumir el asiento ni destruir el archivo físico del servidor (`ADMIN_DESCARGA_PRESERVADA`).
3. **Auditor Global de Seguridad (`UserProfile.is_global_auditor`):** Rol segregado de alcance global y solo lectura (`ENS op.acc.3`): consulta asientos, logs, recibos y ejecuta la verificación forense global de la cadena criptográfica sin permisos de escritura ni administración.
4. **Administrador de UO (`Role.ADMIN`):** Conduce la gobernanza departamental: gestiona los miembros de su UO (altas, bajas, roles, enlaces seguros de restablecimiento) y puede revocar/clausurar anticipadamente («Terminar y Destruir por Vicisitud») los asientos emitidos por su departamento.
5. **Administrador Global de Seguridad (`UserProfile.is_global_admin`):** Ostenta autoridad global sobre la configuración del sistema, alta de UOs, directorio maestro de usuarios, expedición de tokens M2M, trazabilidad forense completa y clausura de cualquier asiento.

### Principios de Seguridad en la UI y el Backend:
- **Ocultación Dinámica de Acciones:** Si un usuario no tiene facultades para una acción (ej. destruir un documento o acceder a la gobernanza), los botones correspondientes (papelera de destrucción, sección de gobernanza, tokens M2M) no se renderizan en la interfaz de usuario.
- **Protección contra Bloqueos y Auto-Degradación:** Ningún administrador puede auto-revocarse privilegios ni desactivar su propia cuenta. Ningún usuario puede asignar a terceros un nivel de privilegio superior al suyo.
- **Cierre Automático por Vicisitud Física:** Si el archivo cifrado desaparece del almacenamiento físico de forma sobrevenida, el sistema clausura formalmente el documento (`is_consumed=True`) y genera automáticamente un registro inmutable en `DocumentAccessLog` constatando la retirada física.

---

## 5. Puntos de Entrada e Interfaces

Arcamitte proporciona tres interfaces diseñadas para distintos propósitos operativos:

| Interfaz | Ruta | Descripción |
| :--- | :--- | :--- |
| **Bespoke Cyber-Ops Dashboard** | `/dashboard/` | Panel de control moderno en tema oscuro/claro (*Arcamitte Design System* CSS nativo sin dependencias externas de Tailwind), estadísticas de custodia, subida de documentos, gestión de UOs, usuarios, directivas 2FA (TOTP HMAC-SHA256), auditoría y tokens de API. El panel nativo `/admin/` de Django permanece deshabilitado por defecto (`ARCAMITTE_ENABLE_DJANGO_ADMIN=false`). |
| **Portal Público de Canje** | `/arcamitte/solicitar/` | Pasarela ligera y adaptada a móviles para que los destinatarios soliciten su OTP e introduzcan su código para descargar el archivo. |
| **Machine-to-Machine REST API** | `/api/v1/` | Endpoints seguros para automatizaciones con autenticación por encabezado `X-API-Key: arca_live_...`. |

---

## 6. Requisitos y Dependencias

- **Python:** 3.12, 3.13 o 3.14
- **Gestor de Paquetes:** [Poetry](https://python-poetry.org/) (o `pip`)
- **Librerías Criptográficas y Web (producción):**
  - `django >= 5.2.20, < 7.0`
  - `djangorestframework >= 3.18.3`
  - `cryptography >= 50.0.2`
  - `drf-spectacular ^0.30.0`
  - `segno ^1.6.6` (generación QR SVG para 2FA/TOTP)
  - `pypdf ^7.2.0` (estampado forense de metadatos PDF y mitigación CVE-2026-150312)

---

## 7. Instalación y Configuración Rápida

### Paso 1: Clonar el Repositorio
```bash
git clone https://github.com/jrubioh1/arcamitte.git
cd arcamitte
```

### Paso 2: Instalar Dependencias con Poetry
```bash
poetry install
```

### Paso 3: Configurar variables de entorno (`.env`)
Arcamitte sigue el patrón **Twelve-Factor App**: toda la configuración reside exclusivamente en variables de entorno (del SO o de un fichero `.env` local en la raíz).

Copie la plantilla de variables de entorno:
```bash
cp .env.example .env
```

Genere una clave maestra simétrica de 256 bits (32 bytes en formato url-safe base64):
```bash
poetry run python -c "from arcamitte.crypto import generate_master_key; print(generate_master_key())"
```
Para desarrollo local, edite `.env` con los ajustes mínimos:
```dotenv
ARCAMITTE_DEBUG=true
ARCAMITTE_ALLOWED_HOSTS=127.0.0.1,localhost
ARCAMITTE_BASE_URL=http://127.0.0.1:8000
ARCAMITTE_EMAIL_BACKEND=django.core.mail.backends.console.EmailBackend
ARCAMITTE_FERNET_KEY=TU_CLAVE_GENERADA_AQUI=
```

> **Nota sobre caché en local:** En desarrollo local y tests **no es necesario Redis**. Por defecto `ARCAMITTE_CACHE_BACKEND` utiliza `locmem` (`django.core.cache.backends.locmem.LocMemCache`), manteniendo la caché en memoria del proceso Django.

### Paso 4: Inicializar la Base de Datos y el Entorno Staging
El microservicio incluye un comando idempotente de arranque (restringido a desarrollo/staging; bloqueado en producción salvo `ARCAMITTE_ALLOW_STAGING_SETUP=true` y excluido de la imagen Docker productiva) que crea la base de datos, aplica migraciones, provisiona la malla inicial de UOs (`DIRECCION`, `RRHH`, `LEGAL`, `AUDITORIA`), crea los perfiles de prueba y genera documentos de demostración:

```bash
poetry run python manage.py setup_staging --clean
```
> **Credenciales de Staging creadas:**
> - **Superadmin:** `admin` / `AdminMaster#2026`
> - **Admin Dirección:** `admin_dir` / `PasswordDir#2026`
> - **Operador RRHH:** `gestor_rrhh` / `PasswordRRHH#2026`
> - **Auditor RRHH:** `auditor_rrhh` / `PasswordAuditor#2026`

### Paso 5: Ejecutar el Servidor de Desarrollo
```bash
poetry run python manage.py runserver 0.0.0.0:8000
```

Acceda a:
- **Dashboard Operativo:** [http://127.0.0.1:8000/dashboard/](http://127.0.0.1:8000/dashboard/)
- **Portal Público:** [http://127.0.0.1:8000/arcamitte/solicitar/](http://127.0.0.1:8000/arcamitte/solicitar/)
- **Documentación OpenAPI 3 / Swagger:** [http://127.0.0.1:8000/api/docs/](http://127.0.0.1:8000/api/docs/)
- **Sonda de Salud (Healthcheck):** [http://127.0.0.1:8000/health/](http://127.0.0.1:8000/health/) y [http://127.0.0.1:8000/api/v1/health/](http://127.0.0.1:8000/api/v1/health/)

---

## 8. Despliegue en Producción (Docker CIS Hardened + Compose)

Arcamitte incluye un [`Dockerfile`](Dockerfile) multi-stage endurecido (usuario no-root UID `10001`, sistema de archivos de solo lectura, `HEALTHCHECK` nativo) y un [`docker-compose.yml`](docker-compose.yml) listo para producción con **PostgreSQL 16**, **Redis 7** (caché/throttling/IPBan multi-worker), servicio dedicado **`worker`** (drenaje del Outbox transaccional cifrado para SMTP/SIEM y tareas periódicas de caducidad/purga) y perfiles opcionales para **MinIO/S3** (`--profile s3`) y **ClamAV** (`--profile av`):

```bash
cp .env.example .env
# Rellene ARCAMITTE_SECRET_KEY, ARCAMITTE_FERNET_KEY, POSTGRES_PASSWORD, REDIS_PASSWORD y ARCAMITTE_BASE_URL
docker compose up -d --build
```

Con almacenamiento S3 (MinIO) y antivirus en memoria (ClamAV):
```bash
docker compose --profile s3 --profile av up -d --build
```

### Controles de Seguridad Aplicados en Producción
- **Cifrado de Sobre AEAD en Streaming (`ARCA1`):** AES-256-GCM por bloques de 64 KB con AAD anti-reordenamiento/truncamiento + envoltura de DEKs de 256 bits con `ArcamitteKeyring` (`ARCA_KEK_V2`, AES-256-GCM vía HKDF-SHA256).
- **Sanitización Física + Crypto-Shredding:** Sobrescritura NIST SP 800-88 en local y destrucción irreversible de `encrypted_dek` en BD para cualquier storage (local o S3/MinIO).
- **Concurrencia y Auditoría Inmutable:** Bloqueos `select_for_update()` en canje OTP y en cabeza de cadena (`AuditChainHead`) para prevenir bifurcaciones de hash chaining; verificación streaming desde génesis.
- **API M2M Zero-Trust:** Validación estricta de `scopes`, IP allowlist CIDR opcional y `APITokenRateThrottle` compartido vía Redis.
- **Outbox Transaccional y Scheduler Integrado:** Los envíos SMTP y webhooks SIEM se persisten cifrados con `ArcamitteKeyring` (`ARCA_KEK_V2`) en PostgreSQL (`OutboundJob`) dentro de la misma transacción y se despachan de forma resiliente con reintentos exponenciales desde el contenedor `worker` (`manage.py run_outbox_worker`), que también ejecuta periódicamente `close_expired_documents`, `verify_audit_log_chain()`, `purge_expired_tokens`, `clearsessions` y `purge_old_outbox_jobs`.
- **Hardening Perimetral y Fail-Secure:** `DEBUG=False` y `/admin/` deshabilitado por defecto, validación obligatoria de `SECRET_KEY`, `ALLOWED_HOSTS`, `ARCAMITTE_FERNET_KEYS`, `ARCAMITTE_RFC3161_CA_BUNDLE` (si RFC 3161 está activo) y `ARCAMITTE_BASE_URL` HTTPS; cabeceras `CSP` con nonce por petición, `Permissions-Policy`, `HSTS`, `CORP`; marca de agua PDF en streaming en modo fail-closed antes del burn; verificación estricta de cadena X.509 y EKU `TIME_STAMPING` en RFC 3161.
- **Endurecimiento de Contenedores (CIS Docker Benchmark):** `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs` noexec/nosuid, límites de RAM/CPU/PIDs, rotación de logs Docker, redes segmentadas (`arcamitte_db`, `arcamitte_cache`, `arcamitte_storage`, `arcamitte_av`, `arcamitte_egress`, `arcamitte_edge`) y perfil opcional `--profile proxy` con Nginx TLS 1.2/1.3 endurecido (`deploy/nginx/arcamitte.conf`).

### Caché Multi-Worker y Uso de Redis (Docker vs. Local / Sin Docker)

La caché de Django (`config/settings.py` → `build_cache_config`) respalda el estado compartido de **`APITokenRateThrottle`**, el límite de solicitudes OTP por destinatario (`ARCAMITTE_OTP_EMAIL_LIMIT_PER_MINUTE`) y el caché perimetral de **`IPBanMiddleware`**:

| Entorno | Backend (`ARCAMITTE_CACHE_BACKEND`) | Comportamiento y Requisitos |
| :--- | :--- | :--- |
| **Desarrollo local / Tests** | `locmem` *(por defecto)* | Usa `LocMemCache` en memoria del proceso. **No requiere Redis** ni instalar el paquete `redis`. |
| **Docker (`docker-compose.yml`)** | `redis` *(preconfigurado)* | El `Dockerfile` instala `redis==5.3.1`, `docker-compose.yml` levanta `redis:7-alpine` autenticado con `REDIS_PASSWORD` en red interna y configura `ARCAMITTE_REDIS_URL` automáticamente. |
| **Producción sin Docker (multi-worker)** | `redis` *(recomendado)* | Debe instalarse el cliente Python `redis` aparte (junto con `gunicorn`/`psycopg`, ya que solo se instalan en `Dockerfile` y no en `pyproject.toml`) y definir `ARCAMITTE_CACHE_BACKEND=redis`, `ARCAMITTE_REDIS_URL` y opcionalmente `ARCAMITTE_CACHE_KEY_PREFIX`. |

- **Validación fail-secure al arranque:**
  - Si `ARCAMITTE_CACHE_BACKEND=redis` y `ARCAMITTE_REDIS_URL` está vacío, o si se especifica un backend no soportado (distinto de `redis` o `locmem`), Django aborta el arranque con `ImproperlyConfigured`.
  - Si se ejecuta con `DEBUG=False` y `ARCAMITTE_CACHE_BACKEND=locmem`, la aplicación arranca pero emite un aviso de seguridad (`[ARCAMITTE SECURITY WARNING]`) recordando configurar Redis en despliegues multi-worker.

---

## 9. M2M API Gate (Integración con Sistemas Externos)

Los sistemas corporativos (CRM, ERP, Gestores Documentales) pueden automatizar la subida y custodia de archivos mediante la API REST v1.

### Generación de Token
Genere un token desde el Dashboard (`/dashboard/api-tokens/`) o mediante el comando de administración. El token generado tendrá el formato:
`arca_live_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX`

### Ejemplo de Subida de Documento
La aplicación integradora externa únicamente necesita enviar el archivo y los correos autorizados:
```bash
curl -X POST http://127.0.0.1:8000/api/v1/documents/ \
  -H "X-API-Key: arca_live_SU_TOKEN_AQUI" \
  -F "original_file=@contrato_confidencial.pdf" \
  -F "allowed_emails=destinatario@empresa.com"
```

Respuesta JSON:
```json
{
  "id": "e5b8d28a-7cb2-4a0b-9df6-2be5188f6194",
  "status": "created",
  "file_hash": "c5f590b2b80041d8e1f5f3e9c68c34fba3f5e5529f7cf7c65d63f47e09961dbf",
  "original_filename": "contrato_confidencial.pdf",
  "burn_policy": "FIRST_ACCESS",
  "expires_at": "2026-11-07T12:00:00Z"
}
```

> **Nota sobre UOs:** Las Unidades Organizativas (`origin_uo`, `target_uo`) son 100% opcionales. La aplicación externa no necesita saber nada de departamentos si no los utiliza; Arcamitte se encarga de la custodia criptográfica y la entrega segura de forma totalmente autónoma.

### Consultar Estado Criptográfico (Sin exponer contenido)
```bash
curl -X GET http://127.0.0.1:8000/api/v1/documents/c5f590b2b80041d8e1f5f3e9c68c34fba3f5e5529f7cf7c65d63f47e09961dbf/status/ \
  -H "X-API-Key: arca_live_SU_TOKEN_AQUI"
```

---

## 10. Verificación de Seguridad y Pruebas Unitarias

La suite de pruebas incluye **263 tests automatizados** con verificación rigurosa de controles de seguridad, cumplimiento ENS RD 311/2022 Categoría ALTA, validación de formatos mágicos, sanitización NIST SP 800-88, aislamiento de mallas UO, Outbox transaccional cifrado, ciclo de vida de usuarios/contraseñas, gobernanza jerárquica, defensas anti-fuerza bruta, autenticación multifactor 2FA (TOTP con HMAC-SHA256 de 256 bits y anti-replay), control de secuestro de sesiones (Session Hijacking), rotación dinámica de claves maestras (AES-256-GCM KEK v2), limpieza de metadatos, bloqueo de contenido activo, sello electrónico asimétrico, RFC 3161 fail-closed y telemetría SIEM:

```bash
poetry run pytest -v
```

Resultado verificado:
```text
============================= 263 passed, 13 subtests passed =============================
```

### Casos de Prueba Avanzados y Escenarios de Abuso (Adversarial Testing)
La batería de tests incluye pruebas específicas contra vectores de ataque y escenarios de abuso:
- **Autenticación Multifactor Nativa (RFC 6238 / RFC 4226):** Verificación de derivas temporales, validación contra vectores oficiales de prueba del NIST/RFC 6238 Apéndice B y consumo único de códigos de rescate con hashes SHA-256 (`test_advanced_security_phase_a.py`).
- **Marcas de Agua Forenses en Metadatos (Invisible Stamping) y Hardening Anti-DoS:** Inyección indeleble de trazabilidad forense en el diccionario de metadatos (`/Info`) del PDF sin alterar visualmente las páginas del documento, junto con protección de límite de 1.000 páginas frente a ataques de agotamiento de recursos (`test_advanced_security_phase_b.py`).
- **Prevención de Secuestro de Sesión (Session Hijacking):** Detección perimetral de discrepancia de IP en peticiones HTTP con cookies activas, invalidación inmediata de sesión, alerta SIEM y registro forense inalterable en `SessionSecurityMiddleware`.
- **Control de Concurrencia (Single Concurrent Session):** Revocación automática de sesiones anteriores al detectarse un nuevo inicio de sesión desde otro navegador o dispositivo.
- **Rotación Criptográfica en Caliente (`ArcamitteKeyring` AES-256-GCM):** Recifrado transaccional atómico de claves de datos (DEK), secretos TOTP y trabajos `OutboundJob` en reposo sin pérdida de disponibilidad mediante `python manage.py rotate_master_key`.
- **Ataques de Fuerza Bruta y Credential Stuffing:** Bloqueo automático de cuentas tras 5 intentos fallidos consecutivos, baneo de IPs tras 10 fallos e intercepción perimetral con `HTTP 403 Forbidden` en `IPBanMiddleware`.
- **Evasión de Contraseñas (Password Reuse Bypass):** Verificación con `PasswordHistoryValidator` impidiendo alternar o reutilizar cualquiera de las últimas 5 contraseñas previas.
- **Manipulación de Base de Datos (Data Tampering):** Detección inmediata de adulteración de registros mediante verificación de cadena criptográfica (*Hash Chaining* secuencial).
- **Inyección de Fórmulas CSV (CWE-1236):** Neutralización de comandos y macros DDE (`=CMD`, `+SUM`, `@IMPORTXML`, `-FORMULA`) en todas las exportaciones certificadas.
- **Falsificación Documental de Auditoría:** Detección de alteraciones en volcados CSV mediante contraste del hash SHA-256 contra el recibo oficial inmutable `AuditExportReceipt`.
- **Bypass de Privilegios:** Intentos de desbloqueo no autorizados o revocación de baneo por usuarios sin rol adecuado rechazados con `403 Forbidden`.

### Controles de Seguridad Automatizados en CI/CD (SAST, SCA, Secretos y Contenedores)
El pipeline de GitHub Actions ([`.github/workflows/tests.yml`](.github/workflows/tests.yml) y [`.github/workflows/security.yml`](.github/workflows/security.yml)) ejecuta automáticamente en cada push, pull request y auditoría semanal:
- **Tests y System Check:** `manage.py check` y suite completa `pytest` en Python 3.13 y 3.14.
- **Lint y Shell:** `ruff check` sobre `arcamitte/`, `config/`, `scripts/` y `manage.py`, y `shellcheck` sobre `scripts/docker-entrypoint.sh`, `scripts/backup_ens.sh` y `scripts/restore_verify_ens.sh`.
- **SCA (`pip-audit`):** auditoría estricta de CVEs sobre las dependencias bloqueadas en `poetry.lock`.
- **SAST Python (`bandit`):** análisis estático bloqueante para severidades Media y Alta.
- **SAST OWASP + Reglas Custom (`semgrep`):** reglas `p/python`, `p/django`, `p/owasp-top-ten` y reglas propias en [`.semgrep/arcamitte-rules.yml`](.semgrep/arcamitte-rules.yml) (prohibición de `print()`, `mark_safe()`, RNG/hash débil y cifrado en RAM heredado).
- **Detección de Secretos (`gitleaks`):** escaneo del historial Git con reglas específicas para tokens `arca_live_` y claves Fernet en [`.gitleaks.toml`](.gitleaks.toml).
- **Seguridad de Contenedores (`hadolint` + `trivy`):** validación CIS del `Dockerfile`, sintaxis `docker compose config` y escaneo de imagen bloqueando vulnerabilidades `HIGH`/`CRITICAL`.
- **Subresource Integrity (SRI) y Cabeceras HTTP:** atributos `integrity="sha384-..."` en recursos CDN, `CSP`, `Permissions-Policy`, `CORP`, `X-Frame-Options: DENY`, `HSTS` y cookies endurecidas.

---

## 11. Cumplimiento de Estándares de Seguridad

> **Nota sobre alcance ENS (RD 311/2022):** Arcamitte implementa los controles técnicos, arquitectónicos y documentales aplicables al microservicio en Categoría ALTA. La conformidad institucional plena y la certificación ENS (arts. 28 y 31 RD 311/2022) requieren adicionalmente medidas organizativas, físicas, contractuales y de operación bajo responsabilidad de la organización desplegadora. Véase la documentación completa de cumplimiento en [`docs/ens/DECLARACION_APLICABILIDAD_SOA.md`](docs/ens/DECLARACION_APLICABILIDAD_SOA.md).

- **Esquema Nacional de Seguridad (ENS vigente, RD 311/2022 — Categoría ALTA) & eIDAS:**
  - `op.acc.1 / op.acc.2 / op.acc.3 / op.acc.4`: Identificación única (correo/username case-insensitive), mínimo privilegio y aislamiento multi-tenant UO, segregación de funciones estricta (Operador vs. Auditor de solo inspección vs. Auditor Global vs. Admin UO/Global), caducidad de cuentas (`account_expires_at`), revocación inmediata de sesiones y control de tokens M2M con ámbito UO y vigencia máxima de 365 días.
  - `op.acc.6`: Autenticación reforzada 2FA/TOTP (RFC 6238 HMAC-SHA256 con secreto de 256 bits y anti-replay) obligatoria por defecto para todos los usuarios (`PlatformSecurityPolicy`), hashing de contraseñas `ScryptPasswordHasher` + `PBKDF2`, política de contraseñas (12+ caracteres, historial de 5, caducidad 90 días), bloqueo tras 5 intentos fallidos, sesión concurrente única, enlace de sesión a IP y aviso post-login del último acceso y fallos previos.
  - `mp.eq.2`: Bloqueo automático de sesión por inactividad (`ARCAMITTE_SESSION_IDLE_TIMEOUT=900` s).
  - `op.exp.6 / op.exp.8 / op.exp.10 / op.exp.11`: Inspección antimalware ClamAV fail-closed en producción, bloqueo de contenido activo PDF/macros Office, registro exhaustivo de eventos (`who/when/what/where/result`) con cadena SHA-256 canónica + `AuditChainHead` anti-truncamiento, inmutabilidad en ORM (`ImmutableAuditQuerySet`) y cifrado de sobre AES-256-GCM en datos (`ARCA1`) y en KEK (`ARCA_KEK_V2`, HKDF-SHA256, rotación atómica con Outbox).
  - `mp.info.2 / mp.info.3 / mp.info.4 / mp.info.5`: Calificación documental (`PUBLICO`, `USO_INTERNO`, `CONFIDENCIAL`, `RESTRINGIDO`), firma/sello electrónico asimétrico (Ed25519/ECDSA/RSA-PSS) en recibos de auditoría, sellado de tiempo RFC 3161 fail-closed con validación histórica sobre `TSTInfo.genTime`, y limpieza de metadatos PDF/Office (`ARCAMITTE_STRIP_DOCUMENT_METADATA=true`).
  - `mp.si.5`: Sanitización NIST SP 800-88 + crypto-shredding + `SecureSpooledTemporaryFile` para ficheros temporales en disco.
  - `mp.com.1–4 / mp.s.1 / mp.s.2`: Segmentación de redes en Docker Compose, TLS 1.2/1.3 CCN-STIC-807 en proxy Nginx, SMTP TLS/SSL obligatorio en producción sin contraseñas en claro en correos, `Cache-Control: no-store`, CSP estricta sin orígenes externos de fuentes, `/api/docs/` deshabilitado en producción por defecto y healthcheck público mínimo.
- **NIST SP 800-88 Rev. 1 (Media Sanitization):** Sobrescritura aleatoria de almacenamiento físico previa desvinculación de inodo y crypto-shredding de DEK.
- **NIST SP 800-63B (Digital Identity Guidelines - AAL2):** Verificación en dos pasos (TOTP con HMAC-SHA256 y secreto de 256 bits), contraseñas robustas y caducidad temporal.
- **NIST SP 800-57 Part 1 Rev. 5 (Key Management):** Rotación de claves maestras criptográficas y separación de claves de cifrado de datos (DEK) y claves de cifrado de claves (KEK).
- **NIST SP 800-53 Rev. 5:**
  - `AC-7`: Bloqueo automático de cuentas ante intentos no exitosos y alertas de seguridad.
  - `AC-10 / AC-11`: Control de concurrencia de sesiones, cierre por inactividad e invalidación por discrepancia de origen.
  - `SC-13 / SC-28`: Cifrado criptográfico fuerte AES-256-GCM en reposo y TLS 1.2/1.3 en tránsito.
  - `AC-3 / AC-6`: Menor privilegio, segregación de funciones y aislamiento departamental por UO.
  - `AU-2 / AU-6 / AU-9 / AU-10 / AU-12`: Registro inmutable de eventos de acceso, conectores SIEM en tiempo real, sellado RFC 3161, firma electrónica e integridad de registros de auditoría.
- **OWASP API Security Top 10 (2023):**
  - `API1:2023 (BOLA)`: Aislamiento estricto de documentos y destinatarios UO por pertenencia y alcance de token.
  - `API2:2023 (Broken Auth)`: Tokens de conocimiento cero, OTPs efímeros hasheados y 2FA obligatorio.
  - `API4:2023 (Unrestricted Resource Consumption)`: Limitación de tasa (throttling) atómica en peticiones públicas y de API.
  - `API8:2023 (Security Misconfiguration)`: Validación fail-closed en arranque (`validate_production_settings()`).

---

## 12. Documentación Técnica y Cumplimiento ENS

Para consultar la documentación completa de cada subsistema y los artefactos ENS RD 311/2022:
- [Declaración de Aplicabilidad ENS (RD 311/2022) Categoría ALTA — SoA](docs/ens/DECLARACION_APLICABILIDAD_SOA.md)
- [Informe de Auditoría, Análisis de Brechas y Remediación ENS Alto](docs/ens/INFORME_AUDITORIA_ENS_ALTO.md)
- [Análisis de Riesgos, Inventario de Activos y Conformidad Criptográfica](docs/ens/ANALISIS_RIESGOS_Y_ACTIVOS.md)
- [Gobernanza, Normativa y Matriz de Responsabilidad Compartida ENS](docs/ens/GOBERNANZA_Y_NORMATIVA_ENS.md)
- [Procedimientos de Operación, Gestión de Incidentes (CCN-STIC-817) y Continuidad](docs/ens/PROCEDIMIENTOS_OPERACION_INCIDENTES_CONTINUIDAD.md)
- [Documentación Técnica y de Arquitectura Completa del MVP](docs/DOCUMENTACION_TECNICA_ARQUITECTURA_MVP.md)
- [Guía de Arquitectura Criptográfica](docs/ARCHITECTURE.md)
- [Referencia Completa de la API REST](docs/API_REFERENCE.md)
- [Manual de Administración y Operaciones](docs/ADMIN_GUIDE.md)
- [Manual de Ciberseguridad y Guía de Configuración para Operadores (Didáctico)](docs/SECURITY_CONFIG_GUIDE.md)
- [Controles Técnicos y Modelo de Seguridad](docs/SECURITY.md)

---

## Licencia

Distribuido bajo licencia GNU General Public License v3.0. Consulte `LICENSE` para más información.
Arcamitte Project &copy; 2026.
