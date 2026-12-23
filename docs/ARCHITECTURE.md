# Arquitectura del Sistema Arcamitte

Este documento detalla la arquitectura técnica, los componentes internos, el flujo criptográfico de Cifrado de Sobre (*Envelope Encryption*), el aislamiento de malla departamental (*UO Mesh*), la política de borrado seguro (*Burn-After-Read / Sanitización NIST SP 800-88*) y el subsistema de auditoría inmutable de **Arcamitte**.

---

## 0. Etimología y Fundamento Arquitectónico: *Arca + Mittere*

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

## 1. Visión Arquitectónica y Capas de Servicio

Arcamitte está concebido como un microservicio autónomo y desacoplado estructurado en capas estrictamente delimitadas:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        CAPA DE ENTRADA Y ACCESO                        │
│                                                                        │
│  [ Dashboard Web GUI ]   [ Portal Público OTP ]    [ REST API v1 Gate ]│
│     /dashboard/...        /arcamitte/solicitar/        /api/v1/...     │
│                           /arcamitte/canjear/                          │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
┌───────────────────────────────────▼────────────────────────────────────┐
│                  CAPA DE SEGURIDAD Y AUTENTICACIÓN                     │
│                                                                        │
│  [ Zero-Knowledge Tokens ]  [ Throttling / Anti-Flood ]  [ RBAC / UO ] │
│    APIToken (SHA-256)        AnonRateThrottle (Cache)     IsAuthenticated│
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
┌───────────────────────────────────▼────────────────────────────────────┐
│                 CAPA DE SERVICIOS CRIPTOGRÁFICOS Y NEGOCIO             │
│                                                                        │
│  [ arcamitte.services / timestamping / totp / watermark / security_utils ] │
│    • Envelope Encryption (DEK + ARCAMITTE_FERNET_KEY)                  │
│    • Forensic Metadata PDF Watermarking Engine (ISO 32000-1 /Info)      │
│    • NIST SP 800-88 File Sanitization (os.urandom shredder)           │
│    • Anti-Timing PBKDF2 Dummy Compute Engine (random salt secrets)     │
│    • RFC 3161 Qualified Timestamping Engine (ASN.1 DER)                │
│    • Native TOTP 2FA Engine (RFC 6238 HMAC-SHA256)                     │
│    • Centralized Anti-Open Redirect & Anti-Traversal Controls          │
│    • OTP Lifecycle & Burn Policy Coordinator                           │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
┌───────────────────────────────────▼────────────────────────────────────┐
│                   CAPA DE PERSISTENCIA Y AISLAMIENTO                   │
│                                                                        │
│  [ UO Mesh Multi-Tenant ]      [ Metadatos & DEK ]   [ Audit Engine ]  │
│    OrganizationalUnit           EncryptedDocument     DocumentAccessLog│
│    UserUOMembership                                  (WORM inmutable)  │
│                                                       AuditExportReceipt│
└────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Flujo Criptográfico: Cifrado de Sobre (*Envelope Encryption*)

Arcamitte aplica el patrón criptográfico de **Cifrado de Sobre** recomendado por NIST y CIS:

### 2.1 Clave de Datos por Documento (DEK - Data Encryption Key)
1. Para cada documento subido al sistema, se genera en memoria RAM una clave simétrica única de **256 bits (32 bytes)** mediante CSPRNG (`arcamitte.crypto.generate_dek()`):
   ```python
   dek = generate_dek()  # secrets.token_bytes(32)
   ```
2. El archivo original en claro se cifra **en streaming por bloques de 64 KB** utilizando **AES-256-GCM (NIST SP 800-38D)** en el formato binario autenticado **`ARCA1`** (cabecera de 17 bytes + `nonce_prefix` de 8 bytes + contador de bloque de 32 bits + AAD vinculando índice de bloque y bandera `is_final` contra reordenamiento y truncamiento).
3. El binario cifrado se almacena en el backend de `Storage` configurado (disco local o S3/MinIO) con extensión `.enc`. En ningún momento se persiste el archivo en claro en disco ni se requiere cargarlo íntegramente en memoria RAM.

### 2.2 Clave Maestra del Servidor (KEK - Key Encryption Key)
1. La DEK de 32 bytes generada en RAM nunca se almacena en texto plano en la base de datos.
2. La DEK se envuelve utilizando el llavero maestro **`ArcamitteKeyring`** (`ARCA_KEK_V2`, AES-256-GCM con claves de 256 bits derivadas vía HKDF-SHA256 desde `ARCAMITTE_FERNET_KEYS` y compatibilidad de descifrado retroactivo para tokens heredados `MultiFernet`, conforme a ENS `op.exp.11` / CCN-STIC-807):
   ```python
   engine = get_fernet_engine()  # ArcamitteKeyring
   encrypted_dek = engine.encrypt(dek).decode("utf-8")  # prefijo ARCA_KEK_V2:...
   ```
3. El valor resultante (`encrypted_dek`) se guarda en la base de datos junto a los metadatos del documento y **se destruye irreversiblemente (`encrypted_dek = ""`, Crypto-Shredding)** cuando el asiento se consume, caduca o finaliza manualmente.
4. Para descifrar el documento, el servidor requiere de ambas piezas:
   - La `encrypted_dek` almacenada en base de datos.
   - La clave `ARCAMITTE_FERNET_KEYS` (o `ARCAMITTE_FERNET_KEY`) custodiada en gestor de secretos o `.env` (`chmod 600`).

---

## 3. Destrucción Física Segura (NIST SP 800-88 Rev. 1)

Cuando un documento cumple su ciclo de vida (canjeado bajo política *Burn-After-Read*, caducado o terminado por vicisitud), Arcamitte ejecuta una sanitización física del medio de almacenamiento antes de liberar el inodo del sistema de archivos:

```python
def shred_and_delete_file(file_path: Union[str, Path]) -> bool:
    path = Path(file_path)
    if not path.is_file():
        return False
    
    file_size = path.stat().st_size
    # Paso 1: Sobrescritura física con entropía aleatoria criptográfica
    with open(path, "wb") as f:
        f.write(os.urandom(file_size))
        f.flush()
        os.fsync(f.fileno())  # Fuerza el volcado físico a los platos/bloques de almacenamiento
    
    # Paso 2: Desvinculación del inodo a nivel de sistema operativo
    path.unlink()
    return True
```

Esto impide la recuperación forense de datos residuales en sectores no reasignados.

---

## 4. Arquitectura de Malla Departamental (*UO Mesh*)

Arcamitte organiza el acceso institucional mediante **Unidades Organizativas (UO)** formando una malla segura:

### 4.1 Dimensiones de la Malla
- **UO Emisora (`origin_uo`):** El departamento que custodia y sube el archivo confidencial.
- **UO Receptora (`target_uo`):** El departamento facultado para recibir, gestionar y auditar el documento.

### 4.2 Modelo de Roles y Matriz de Atribuciones
Los usuarios se asocian a las UOs mediante la entidad `UserUOMembership` definiendo su rol operativo:

| Rol | Ámbito | Cifrar y Tramitar | Consultar Asientos | Descarga de Auditoría Forense Preservada | Terminar y Destruir Asiento | Gestión de Personal UO |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Operador (`OPERATOR`)** | UO Asignada | ✅ Sí | ✅ Sí (de su UO) | ❌ No | ❌ No | ❌ No |
| **Auditor (`AUDITOR`)** | UO Asignada | ❌ No *(segregado `op.acc.3`)* | ✅ Sí (de su UO) | ✅ **Sí (Solo su UO)** | ❌ No | ❌ No |
| **Auditor Global** | Global | ❌ No *(solo lectura `op.acc.3`)* | ✅ Sí (Global) | ✅ **Sí (Global)** | ❌ No | ❌ No |
| **Admin de UO (`ADMIN`)** | UO Asignada | ✅ Sí | ✅ Sí (de su UO) | ✅ Sí (de su UO) | ✅ **Sí (Solo de su UO)** | ✅ Sí (Personal UO) |
| **Admin Global** | Global | ✅ Sí | ✅ Sí (Global) | ✅ Sí (Global) | ✅ **Sí (Cualquier asiento)** | ✅ Sí (Global) |

#### Distinciones Operativas Clave:
1. **Operador:** Cifra y remite trámites entre departamentos. Consulta el estado de canje de los asientos asignados a su Unidad Organizativa. No tiene acceso a logs de auditoría, descargas periciales ni destrucción manual anticipada.
2. **Auditor:** Rol segregado de solo inspección y control (`ENS op.acc.3`). No puede emitir ni modificar documentos; consulta asientos/logs de su UO y ejecuta **Descargas de Auditoría Forense Preservadas** sin consumir el asiento ni destruir el archivo físico (`ADMIN_DESCARGA_PRESERVADA`).
3. **Auditor Global (`UserProfile.is_global_auditor`):** Rol segregado de lectura global: consulta asientos, logs, recibos y verifica la cadena criptográfica global sin permisos de escritura ni administración.
4. **Administrador de UO:** Conduce la gobernanza departamental: gestiona los miembros de su UO y puede clausurar anticipadamente («Terminar y Destruir por Vicisitud») los asientos emitidos por su departamento.
5. **Administrador Global (`UserProfile.is_global_admin`):** Ostenta autoridad global sobre la configuración, alta de UOs, directorio maestro, tokens M2M y clausura de cualquier asiento.

### 4.3 Salvaguardas en la Interfaz de Usuario y Cierre Automático
- **Ocultación Dinámica de Acciones:** Si un usuario carece de privilegios (ej. Operador o Auditor ante la destrucción de asientos), los controles visuales no se renderizan en la UI (`can_terminate`).
- **Detección de Pérdida Física y Auto-Cierre:** Si un archivo físico deja de existir en disco, el servicio `check_and_auto_close_if_file_missing()` detecta la inconsistencia, clausura formalmente el documento (`is_consumed=True`) y asienta una vicisitud inmutable en `DocumentAccessLog`.

### 4.4 Aislamiento a Nivel de Fila (Row-Level Security)
Las consultas en el Dashboard y la API filtran automáticamente los documentos accesibles según la pertenencia del usuario solicitante:
```python
# Referencia conceptual (ver implementación exacta en arcamitte/selectors.py y arcamitte/permissions.py)
if not (is_global_admin(user) or is_global_auditor(user)):
    user_uos = user.uo_memberships.filter(is_active=True, uo__is_active=True).values_list("uo_id", flat=True)
    qs = qs.filter(Q(origin_uo_id__in=user_uos) | Q(target_uo_id__in=user_uos) | Q(origin_uo__isnull=True, uploaded_by=user))
```

---

## 5. Tokens de Máquina (Zero-Knowledge M2M API Gate)

Para integraciones automatizadas (sistemas de RRHH, gestores documentales, ERPs), Arcamitte implementa tokens con el patrón de **Conocimiento Cero**:

1. **Generación Segura:**
   ```python
   raw_token = f"arca_live_{secrets.token_urlsafe(32)}"
   ```
2. **Almacenamiento Criptográfico:**
   El valor plano `raw_token` solo se muestra una única vez en la respuesta de creación. En base de datos únicamente se almacena su función resumen criptográfica SHA-256 (`hashed_token`).
3. **Autenticación en Tiempo Constante:**
   Al recibir una petición con el encabezado `X-API-Key: arca_live_...`, el microservicio calcula el SHA-256 del token provisto y realiza una búsqueda indexada. El token original nunca se encuentra en los registros del servidor ni en la base de datos.
4. **Control de Ámbitos (Scopes):**
   Cada token posee permisos granulares (`documents:create`, `documents:read`, `uos:read`), ámbito opcional de Unidad Organizativa (`uo`), lista blanca CIDR opcional (`allowed_ips`) y vigencia máxima de 365 días (`ENS op.acc.4`). Los tokens globales huérfanos o cuyo emisor perdió privilegios de Administrador Global son rechazados automáticamente.

---

## 6. Mitigación de Canales Laterales y Ataques de Temporización (CWE-208)

Si un atacante realiza peticiones concurrentes contra el endpoint de solicitud (`/arcamitte/solicitar/`) variando el hash SHA-256, podría deducir qué documentos existen midiendo diferencias de tiempo entre una respuesta fallida inmediata y una búsqueda exitosa que procesa destinatarios.

Para neutralizar este vector:
1. Cuando el hash no existe o el correo no coincide, el servicio ejecuta de forma síncrona una rutina sintética de PBKDF2 con sal aleatoria generada criptográficamente (CSPRNG):
   ```python
   random_salt = secrets.token_bytes(16)
   hashlib.pbkdf2_hmac(
       "sha256",
       email.encode("utf-8"),
       random_salt,
       iterations=TIMING_ATTACK_PBKDF2_ITERATIONS,  # 20,000 iteraciones
   )
   ```
2. La duración de la respuesta para hashes inexistentes es indistinguible de una solicitud legítima.
3. El mensaje devuelto es genérico en todos los casos:
   > *"Si los datos indicados corresponden a un documento disponible y una dirección de correo autorizada, recibirá en breve un código de verificación en su buzón."*

---

## 7. Registro de Auditoría Inmutable (WORM)

Cada interacción relevante queda registrada en `DocumentAccessLog` con resultado explícito (`SUCCESS` / `FAILURE` / `DENIED`), actor (`actor_username`), sello temporal UTC, IP, User-Agent y encadenamiento criptográfico obligatorio (JSON canónico SHA-256 + `AuditChainHead` anti-truncamiento):
- **Principales Tipos de Evento (`DocumentAccessLog.Action`):** `DOCUMENTO_SUBIDO`, `SOLICITUD_OTP`, `OTP_ENVIADO`, `OTP_INTENTO_FALLIDO`, `DESCARGA_EXITOSA`, `ADMIN_DESCARGA_PRESERVADA`, `FINALIZACION_MANUAL`, `CADUCIDAD_AUTOMATICA`, `LOGIN_EXITOSO`, `LOGIN_FALLIDO`, `LOGOUT`, `TOTP_CONFIGURADO`, `TOTP_FALLIDO`, `PASSWORD_CAMBIADO`, `PASSWORD_RESETEADO`, `ACCESO_DENEGADO`, `SESION_EXPIRADA_INACTIVIDAD`, `SECUESTRO_SESION_DETECTADO`, `MALWARE_DETECTADO`, `ROTACION_CLAVE_MAESTRA`, `CARGA_MASIVA_EJECUTADA`, entre otros.
- **Inmutabilidad Absoluta en ORM (`ENS op.exp.10`):** Tanto `DocumentAccessLog` como `AuditExportReceipt` emplean `ImmutableAuditQuerySet`/`ImmutableAuditManager`, bloqueando `.update()`, `.delete()` y `.bulk_update()` a nivel de QuerySet y sobrescribiendo `.save()` y `.delete()` a nivel de instancia (con borrado físico prohibido en producción cuando `DEBUG=False`).
- **Preservación de Evidencias (`mp.info.3` / `mp.info.4`):** Las exportaciones certificadas (`AuditExportReceipt`) admiten sellado de tiempo cualificado RFC 3161 en modo fail-closed y firma/sello electrónico asimétrico (Ed25519 / ECDSA / RSA-PSS).

---

## 8. Marcas de Agua Forenses en Metadatos (Trazabilidad Invisible)

Para garantizar la no alteración visual del documento confidencial preservando simultáneamente la trazabilidad legal del receptor (ENS ALTO / NIST SP 800-53 AU-10):
- **Cero alteración de páginas:** Las páginas del documento se transfieren 100% limpias e intactas, sin texto oblicuo visible que degrade la legibilidad.
- **Inyección estricta en el diccionario `/Info`:** Toda la trazabilidad forense se incrusta en los metadatos del estándar PDF (ISO 32000-1):
  - `/ArcamitteAuditTrail`: `"ARCAMITTE AUDIT TRAIL - COPIA CONTROLADA"`
  - `/ArcamitteRecipient`: Identificador del solicitante o auditor.
  - `/ArcamitteClientIP`: Dirección IP de la descarga.
  - `/ArcamitteTimestamp`: Fecha y hora exacta UTC.
  - `/ArcamitteDocHash`: Hash SHA-256 del documento confidencial.
  - `/Producer`: `"Arcamitte Cryptographic Microservice"`
- **Hardening Anti-DoS:** Límite máximo acotado a 1.000 páginas (`MAX_PDF_PAGES_TO_WATERMARK = 1000`) y captura defensiva de `MemoryError`/`RecursionError`.

---

## 9. Subsistema de Caché (`LocMemCache` vs. Redis Multi-Worker)

La capa de caché (`django.core.cache`, construida mediante `build_cache_config()` en `config/settings.py`) coordina tres controles de seguridad perimetral y anti-abuso:

1. **Throttling de API M2M (`APITokenRateThrottle`):** Cuotas de peticiones por token en `/api/v1/...`.
2. **Límite de emisión OTP por destinatario:** Control de inundación por correo electrónico (`ARCAMITTE_OTP_EMAIL_LIMIT_PER_MINUTE`).
3. **Caché de baja latencia de `IPBanMiddleware`:** Respuesta inmediata `403 Forbidden` para IPs baneadas sin consultar la base de datos relacional en cada petición.

### Modos de Operación
- **Desarrollo local y pruebas (`ARCAMITTE_CACHE_BACKEND=locmem`, valor por defecto):** Utiliza `django.core.cache.backends.locmem.LocMemCache` en la RAM del proceso. No requiere instancia de Redis ni el paquete Python `redis` (que no figura en `pyproject.toml`).
- **Despliegue Docker (`docker-compose.yml`):** El `Dockerfile` instala `redis==5.3.1` y el stack levanta `redis:7-alpine` aislado en la red dedicada `arcamitte_cache` (protegido con `REDIS_PASSWORD` mediante variable de entorno, AOF activado y límite `maxmemory=128mb` con política `volatile-lru`), forzando `ARCAMITTE_CACHE_BACKEND=redis` y `ARCAMITTE_REDIS_URL`.
- **Producción sin Docker (Gunicorn multi-worker):** Aunque por defecto Redis solo viene cableado en Docker, el soporte es agnóstico del entorno. Para despliegues *bare-metal* o VM con varios workers basta instalar el paquete `redis` (`pip install "redis==5.3.1"`) y declarar `ARCAMITTE_CACHE_BACKEND=redis`, `ARCAMITTE_REDIS_URL` y opcionalmente `ARCAMITTE_CACHE_KEY_PREFIX` (por defecto `arcamitte`).

### Salvaguardas Fail-Secure en Arranque
- Si `ARCAMITTE_CACHE_BACKEND=redis` y `ARCAMITTE_REDIS_URL` está vacío, o si se indica un backend distinto de `redis`/`locmem`, Django bloquea el arranque lanzando `ImproperlyConfigured`.
- Si `DEBUG=False` con `ARCAMITTE_CACHE_BACKEND=locmem`, el arranque continúa pero registra `[ARCAMITTE SECURITY WARNING]` advirtiendo que cada worker mantendrá su propia caché aislada.
