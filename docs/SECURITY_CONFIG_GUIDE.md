# Manual de Ciberseguridad y Guía de Configuración para Operadores (Arcamitte)

> **Destinatarios:** Operadores de sistemas, administradores de TI, auditores de cumplimiento y desarrolladores.  
> **Nivel técnico:** Explicado de forma didáctica, clara y con ejemplos prácticos para usuarios no criptógrafos.  
> **Estándares aplicados:** ENS Categoría ALTA, NIST SP 800-53 Rev. 5, NIST SP 800-57, NIST SP 800-63B, NIST SP 800-88 y OWASP Top 10.

---

## Índice
1. [El Gran Misterio: ¿Cómo Cifra Arcamitte? (Cifrado de Sobre)](#1-el-gran-misterio-c%C3%B3mo-cifra-arcamitte-cifrado-de-sobre)
2. [La Rotación de Claves al Detalle: ¿Cómo Funciona y Cómo se Tratan las Viejas?](#2-la-rotaci%C3%B3n-de-claves-al-detalle-c%C3%B3mo-funciona-y-c%C3%B3mo-se-tratan-las-viejas)
3. [Diccionario Completo de Configuraciones de Seguridad (`.env`)](#3-diccionario-completo-de-configuraciones-de-seguridad-env)
4. [Control de Sesiones: Anti-Secuestro e Inicio Único](#4-control-de-sesiones-anti-secuestro-e-inicio-%C3%BAnico)
5. [Autenticación de Doble Factor (2FA / TOTP) y Códigos de Rescate](#5-autenticaci%C3%B3n-de-doble-factor-2fa--totp-y-c%C3%B3digos-de-rescate)
6. [No Repudio e Integridad de Logs: La Cadena Criptográfica (*Hash Chaining*)](#6-no-repudio-e-integridad-de-logs-la-cadena-criptogr%C3%A1fica-hash-chaining)
7. [Defensa Perimetral: Bloqueo de Cuentas y Baneo de IPs](#7-defensa-perimetral-bloqueo-de-cuentas-y-baneo-de-ips)
8. [Conector SIEM / Webhooks en Tiempo Real](#8-conector-siem--webhooks-en-tiempo-real)
9. [Destrucción Física de Archivos (NIST SP 800-88)](#9-destrucci%C3%B3n-f%C3%ADsica-de-archivos-nist-sp-800-88)
10. [Marcas de Agua Forenses en Metadatos: Trazabilidad Legal sin Alteración Visual](#10-marcas-de-agua-forenses-en-metadatos-trazabilidad-legal-sin-alteraci%C3%B3n-visual)

---

## 1. El Gran Misterio: ¿Cómo Cifra Arcamitte? (Cifrado de Sobre)

Para entender cómo funciona la seguridad y por qué se rota una clave sin romper los archivos, primero debemos comprender el concepto de **Cifrado de Sobre (*Envelope Encryption*)**.

### La metáfora de la caja fuerte y el sobre cerrado

Imagina que una empresa guarda miles de documentos importantes:
- **Opción mala (cifrado simple con una sola clave):**  
  Cifras los 10.000 archivos con la contraseña del servidor. Si un día alguien sospecha que esa contraseña se ha filtrado y decides cambiarla, **tienes que descifrar y volver a cifrar los 10.000 archivos gigantes en el disco duro**. Si tienes 500 Gigabytes, el servidor tardaría horas o colapsaría, dejando la pasarela caída.
- **Opción Arcamitte (Cifrado de Sobre - Estándar Militar NIST SP 800-57):**  
  En Arcamitte existen **dos llaves distintas**:

```mermaid
flowchart TD
    subgraph Archivo["1. Documento Original"]
        Doc[PDF / Office Original]
    end

    subgraph DEK_Proc["2. Cifrado del Contenido"]
        DEK["Llave DEK Efímera (Única por archivo)"]
        EncDoc["Archivo Cifrado (.enc) en disco"]
        Doc -->|Cifrado con DEK| EncDoc
    end

    subgraph KEK_Proc["3. Cifrado de la Llave (El Sobre)"]
        MasterKey["Clave Maestra del Servidor (.env / ARCAMITTE_FERNET_KEY)"]
        EncDEK["Sobre Cifrado: DEK cifrada en Base de Datos"]
        DEK -->|Cifrada con Clave Maestra| EncDEK
    end
```

1. **La Llave del Archivo (DEK - *Data Encryption Key*):**  
   Cada vez que subes un archivo, Arcamitte genera una clave matemática única de 256 bits al azar en la memoria RAM. El archivo se cifra con esa clave. **Esa clave nunca se reutiliza para ningún otro archivo**.
2. **La Clave Maestra del Servidor (KEK - *Key Encryption Key*):**  
   Esta es la clave que tú configuras en `.env` (`ARCAMITTE_FERNET_KEY`). Su único trabajo es **cifrar la pequeña llave DEK** (que solo mide unos pocos bytes) y meterla en un "sobre cerrado".
3. **El resultado:**  
   En el disco duro solo hay un archivo cifrado ininteligible (`.enc`). En la base de datos se guarda el "sobre" cerrado con la DEK dentro. **Nadie puede leer el archivo sin abrir el sobre con la Clave Maestra**.

---

## 2. La Rotación de Claves al Detalle: ¿Cómo Funciona y Cómo se Tratan las Viejas?

Esta es una de las dudas más habituales: **¿Qué pasa cuando roto la clave maestra? ¿Las claves viejas se tiran solas o qué tengo que hacer?**

### La respuesta corta:
> **Las claves maestras antiguas NO se descartan automáticamente**. Y está pensado así a propósito por seguridad absoluta: si se eliminaran solas antes de que confirmes que todo está en orden, o si tuvieras una copia de seguridad antigua, perderías los datos para siempre.

### ¿Cómo funciona el "Llavero" (`ArcamitteKeyring` AES-256-GCM + compatibilidad `MultiFernet`)?
Arcamitte maneja en memoria un **Llavero Criptográfico (`ArcamitteKeyring`)** alimentado por `ARCAMITTE_FERNET_KEYS` (claves de 32 bytes en base64 url-safe):
- **Cifrado activo (`ARCA_KEK_V2:`):** Deriva una KEK dedicada de 256 bits vía HKDF-SHA256 y cifra cada DEK, secreto TOTP y payload de Outbox con **AES-256-GCM** (conforme a ENS `op.exp.11` / CCN-STIC-807).
- **Descifrado retroactivo transparente:** Si encuentra un token legado en formato `MultiFernet` (AES-128-CBC + HMAC-SHA256), lo descifra de forma transparente y `rotate_master_key` lo actualiza automáticamente a `ARCA_KEK_V2:`.

```bash
# Llavero de claves maestras separadas por coma (.env)
ARCAMITTE_FERNET_KEYS=Clave_NUEVA_Primaria,Clave_VIEJA_Secundaria,Clave_ANTIGUA_Backup
```

El motor de Arcamitte sigue dos reglas inquebrantables:
1. **Para CIFRAR cosas nuevas:** El sistema SIEMPRE utiliza la **primera clave de la lista** (la clave primaria activa).
2. **Para DESCIFRAR cosas existentes:** El sistema toma el sobre cerrado y prueba primero con la clave primaria. Si ese sobre fue creado con una clave anterior, prueba con la segunda clave de la lista, luego con la tercera... **El usuario ni se entera; la descarga se produce con total normalidad**.

---

### ¿Qué hace exactamente el comando `python manage.py rotate_master_key`?

Cuando ejecutas el comando de rotación en el servidor:
```bash
poetry run python manage.py rotate_master_key --generate
```

Ocurre la siguiente secuencia atómica:

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Administrador
    participant CLI as rotate_master_key
    participant Engine as MultiFernet Keyring
    participant DB as Base de Datos

    Admin->>CLI: Ejecuta comando de rotación
    CLI->>CLI: Genera o valida la NUEVA clave maestra
    CLI->>DB: Inicia Transacción Atómica (SELECT FOR UPDATE)
    loop Por cada documento registrado
        CLI->>Engine: Descifra la DEK del sobre usando la clave VIEJA
        CLI->>Engine: Vuelve a meter la DEK en un sobre cifrado con la clave NUEVA
        CLI->>DB: Actualiza el campo encrypted_dek en la base de datos
    end
    loop Por cada usuario con 2FA
        CLI->>Engine: Recifra el secreto TOTP con la clave NUEVA
        CLI->>DB: Actualiza totp_secret en UserProfile
    end
    CLI->>DB: Registra asiento de auditoría ROTACION_CLAVE_MAESTRA
    CLI->>DB: Confirma transacción (COMMIT)
    CLI-->>Admin: Muestra huella SHA-256 e instrucciones de .env
```

**Ventaja colosal:**  
Como los archivos grandes en disco están cifrados con su DEK y esa DEK no ha cambiado de contenido (solo se ha vuelto a meter en un sobre nuevo cerrado con la nueva llave maestra), el recifrado de 10.000 documentos tarda **menos de un segundo**, sin riesgo de corromper los binarios.

---

### Guía Práctica de Rotación Segura en 2 Fases (Sin Downtime y Sin Imprimir Claves)

Para evitar que un reinicio o fallo deje sobres cifrados con una clave no desplegada (y evitar imprimir secretos en `stdout`/logs de consola), en producción se sigue el procedimiento en **2 fases**:

#### Fase 1: Desplegar la nueva clave en cabeza del llavero `.env` (o Gestor de Secretos)
Genere la nueva clave en su gestor de secretos y antepóngala en `ARCAMITTE_FERNET_KEYS`:
```dotenv
# La nueva clave va PRIMERA (cifra lo nuevo); las antiguas permanecen detrás para descifrar lo previo.
ARCAMITTE_FERNET_KEYS=NUEVA_CLAVE_GENERADA=,VIEJA_CLAVE_ANTERIOR=
```
Reinicie el servicio (`web` y `worker`). Desde este instante todos los nuevos documentos ya se envuelven con la nueva clave primaria.

#### Fase 2: Recifrar los sobres existentes hacia la nueva clave primaria
```bash
poetry run python manage.py rotate_master_key --use-current-primary
```
El comando verifica que la clave destino ya esté presente en `ARCAMITTE_FERNET_KEYS`, recifra por lotes atómicos todos los `encrypted_dek`, secretos TOTP y trabajos pendientes del Outbox, y registra únicamente la huella SHA-256 (nunca la clave en claro).

*(En entornos de desarrollo/pruebas locales con `DEBUG=true`, `--generate` sigue disponible para pruebas rápidas).*

#### Paso 3: Retiro seguro y custodia de la clave vieja
- **¿Puedo borrar ya la clave vieja de `.env`?**  
  Sí, porque el comando ya ha recifrado todos los registros de la base de datos actual.
- **¿Qué debo hacer con la clave vieja antes de quitarla?**  
  **Nunca la tires a la basura.** Cópiala y guárdala en el gestor de contraseñas seguro de tu entidad (KeePass, Bitwarden corporativo o HashiCorp Vault), etiquetándola con la fecha (ej. `Clave Maestra Arcamitte 2025-2026`).  
  *¿Por qué?* Si dentro de 8 meses tienes un desastre informático y tienes que restaurar un backup de la base de datos del año pasado, esa copia antigua de la base de datos tendrá los sobres cifrados con la clave vieja. Con tenerla apuntada en tu caja fuerte, podrás descifrarla cuando quieras.

---

### ¿Cuántas claves viejas conviene mantener en `.env`? (La Regla de las 3 Claves: Modelo N-2)

**Sí, mantener exactamente las 3 últimas claves en `.env` es la recomendación de oro de la industria (el modelo N-2 adoptado por AWS KMS, Google Cloud KMS y NIST SP 800-57):**

```bash
# Llavero recomendado: Clave Activa Actual + Las 2 Anteriores
ARCAMITTE_FERNET_KEYS=Clave_Actual_2026,Clave_Anterior_2025,Clave_Previa_2024
```

#### ¿Por qué 3 es el número perfecto?

1. **Cobertura total del ciclo de Backups y Recuperación ante Desastres (DR):**  
   Si rotas la clave una vez al año (o cada 6 meses), tener 3 claves en el llavero cubre entre **1 y 2 años de historial de copias de seguridad**. Si mañana tienes que restaurar una base de datos antigua de hace 10 meses para una auditoría o un peritaje judicial, Arcamitte arrancará y la podrá leer a la primera sin que nadie tenga que buscar llaves contrarreloj.
2. **Cero impacto en rendimiento:**  
   Probar 3 claves en memoria RAM mediante el motor Fernet tarda microsegundos imperceptibles (0.0001 segundos). No hay sobrecarga alguna para el servidor.
3. **Regla de purga según la Política de Retención de Backups:**  
   La regla para sacar una clave de `.env` es muy sencilla:  
   > *«Solo retira una clave vieja de `.env` cuando todos los backups que fueron cifrados con ella hayan sido legalmente destruidos o purgados por caducidad (ej. pasados 2 años).»*  
   Incluso al quitarla de `.env`, mantén siempre una copia en tu KeePass/Vault corporativo de contingencia.

---

---

## 3. Diccionario Completo de Configuraciones de Seguridad (`.env`)

A continuación se detalla cada parámetro de seguridad del archivo `.env`, su propósito, valor por defecto y qué ocurre ante un intento de ataque:

```dotenv
# ------------------------------------------------------------------------------
# 1. CLAVES CRIPTOGRÁFICAS MAESTRAS
# ------------------------------------------------------------------------------
ARCAMITTE_FERNET_KEY=REEMPLAZAR_CON_CLAVE_FERNET_32_BYTES_URLSAFE_BASE64=
ARCAMITTE_FERNET_KEYS=

# ------------------------------------------------------------------------------
# 2. CONTROL DE ACCESO, PANEL ADMIN Y POLÍTICA DE CONTRASEÑAS (ENS ALTA / NIST SP 800-63B)
# ------------------------------------------------------------------------------
ARCAMITTE_ENABLE_DJANGO_ADMIN=false
ARCAMITTE_USER_MAX_FAILED_LOGINS=5
ARCAMITTE_USER_LOCKOUT_DURATION_MINUTES=30
ARCAMITTE_PASSWORD_MIN_LENGTH=12
ARCAMITTE_PASSWORD_HISTORY_LIMIT=5
ARCAMITTE_PASSWORD_EXPIRATION_DAYS=90

# ------------------------------------------------------------------------------
# 3. DEFENSA PERIMETRAL Y BANEO DE DIRECCIONES IP (Anti-DDoS / Anti-Brute Force)
# ------------------------------------------------------------------------------
ARCAMITTE_IP_BAN_FAILED_ATTEMPTS_THRESHOLD=10
ARCAMITTE_IP_BAN_WINDOW_MINUTES=10
ARCAMITTE_IP_BAN_DEFAULT_DURATION_HOURS=24

# ------------------------------------------------------------------------------
# 4. SEGURIDAD DE SESIÓN (Anti-Session Hijacking, Inactividad & Concurrencia)
# ------------------------------------------------------------------------------
ARCAMITTE_SESSION_IP_BINDING=true
ARCAMITTE_SINGLE_SESSION_PER_USER=true
ARCAMITTE_SESSION_COOKIE_AGE=28800
ARCAMITTE_SESSION_IDLE_TIMEOUT=900

# ------------------------------------------------------------------------------
# 5. AUTENTICACIÓN MULTIFACTOR (2FA / TOTP HMAC-SHA256, 256-bit)
# ------------------------------------------------------------------------------
# Por defecto true: 2FA obligatorio para staff y, mediante PlatformSecurityPolicy,
# para todos los usuarios en despliegue ENS Categoría ALTA (op.acc.6).
ARCAMITTE_MFA_REQUIRED_FOR_STAFF=true
ARCAMITTE_ENFORCE_SESSION_MFA=true

# ------------------------------------------------------------------------------
# 6. CANAL DE ALERTAS, OUTBOX TRANSACCIONAL Y TELEMETRÍA SIEM / WEBHOOKS
# ------------------------------------------------------------------------------
ARCAMITTE_SECURITY_ALERTS_EMAIL=
ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY=false
ARCAMITTE_OUTBOX_MAX_ATTEMPTS=5
ARCAMITTE_SIEM_WEBHOOK_URL=
ARCAMITTE_SIEM_WEBHOOK_TOKEN=
ARCAMITTE_SIEM_WEBHOOK_EVENTS=ip_ban,user_lockout,log_tamper,audit_export,master_key_rotated,malware_detected,session_hijack_detected,token_created,token_revoked,user_suspended,totp_admin_reset,governance_policy_updated,outbox_dlq

# ------------------------------------------------------------------------------
# 7. PARÁMETROS CRIPTOGRÁFICOS, CONTENIDO ACTIVO, METADATOS Y SELLADO (ENS ALTO)
# ------------------------------------------------------------------------------
ARCAMITTE_MAX_FILE_SIZE=52428800
ARCAMITTE_MAX_RECIPIENTS=200
ARCAMITTE_MAX_AUDIT_EXPORT_ROWS=50000
ARCAMITTE_OTP_EMAIL_HOURLY_LIMIT=10
ARCAMITTE_TIMING_PBKDF2_ITERATIONS=20000
ARCAMITTE_STRIP_DOCUMENT_METADATA=true
ARCAMITTE_BLOCK_ACTIVE_CONTENT=true
ARCAMITTE_RFC3161_FAIL_OPEN=false
ARCAMITTE_AUDIT_SIGNING_PRIVATE_KEY_PATH=
ARCAMITTE_AUDIT_SIGNING_PUBLIC_KEY_PATH=
ARCAMITTE_ENABLE_API_DOCS=false
ARCAMITTE_LOG_FORMAT=json
ARCAMITTE_TRUST_X_FORWARDED_FOR=false
ARCAMITTE_TRUST_PROXY_HEADERS=false
ARCAMITTE_TRUSTED_PROXIES=
ARCAMITTE_TRUSTED_PROXY_COUNT=1

# ------------------------------------------------------------------------------
# 8. MARCA DE AGUA FORENSE EN METADATOS DE PDF (ENS ALTO / NIST SP 800-53 AU-10)
# ------------------------------------------------------------------------------
ARCAMITTE_WATERMARK_ENABLED=true
ARCAMITTE_WATERMARK_FAIL_OPEN=false
```

---

## 4. Control de Sesiones: Anti-Secuestro e Inicio Único

### A. Detección de Secuestro de Sesión (`session_ip_binding = true`)
- **El ataque:** Un atacante intercepta una cookie de sesión válida de un operador (vía malware en el cliente o sniffing de red local no cifrada).
- **Cómo lo neutraliza Arcamitte:** En el momento del inicio de sesión, el sistema anota la dirección IP de origen en la sesión cifrada (`_arca_client_ip`). El middleware intercepta cada petición HTTP subsecuente. Si la cookie es presentada desde una dirección IP diferente:
  1. Destruye la sesión de inmediato (`logout`).
  2. Registra un evento forense en auditoría: `SECUESTRO_SESION_DETECTADO`.
  3. Despacha una alerta de alta prioridad al SIEM.
  4. Redirige a la pantalla de login informando del incidente.

### B. Sesión Concurrente Única (`single_session_per_user = true`)
- **El ataque:** Credenciales compartidas indebidamente o un intruso conectado simultáneamente mientras el usuario legítimo trabaja.
- **Cómo lo neutraliza Arcamitte:** Cada vez que un usuario inicia sesión, se genera un identificador de sesión único (`current_session_key`) que se anota en su perfil. Si se produce un inicio de sesión posterior en otro dispositivo:
  1. La sesión antigua queda revocada en el acto.
  2. Al realizar la siguiente petición, el usuario del primer dispositivo ve cerrada su sesión con el mensaje: *"Su sesión ha expirado porque se ha iniciado sesión desde otro navegador o dispositivo"*.
  3. Queda constancia en los registros con la vicisitud `SESION_CONCURRENTE_TERMINADA`.

---

## 5. Autenticación de Doble Factor (2FA / TOTP) y Códigos de Rescate

### ¿Cómo sabe el servidor qué código sale en mi móvil si no están conectados por internet?
Arcamitte implementa el estándar **RFC 6238 (TOTP - *Time-Based One-Time Password*)** con algoritmo reforzado **HMAC-SHA256**:
1. Durante la vinculación inicial, el servidor y tu aplicación móvil compatible con SHA-256 (**Aegis Authenticator, 2FAS, Ente Auth, Bitwarden, FreeOTP+**) comparten un **secreto criptográfico de 256 bits** (32 bytes, conforme a RFC 6238 para HMAC-SHA256, mediante el código QR con parámetro `algorithm=SHA256`).
2. Ambos dispositivos conocen la hora universal UTC dividida en bloques de 30 segundos: `bloque = tiempo_actual / 30`.
3. Ambos calculan de forma idéntica: `HMAC-SHA256(secreto, bloque)`.
4. El resultado matemático genera los mismos 6 dígitos en tu pantalla y en el servidor. **No hace falta cobertura móvil ni conexión de datos**.
5. Arcamitte admite una ventana de deriva de $\pm 1$ intervalo (30 segundos antes o después) y registra `last_totp_step` de forma atómica para impedir la reutilización (anti-replay) de un código ya consumido dentro de la misma ventana.

### Códigos de Rescate de Emergencia (*Scratch Codes*)
- **¿Qué pasa si el operador pierde el móvil o se le rompe la pantalla?**  
  Al activar 2FA, Arcamitte entrega **8 códigos de rescate unívocos** de 16 caracteres Base32 (80 bits de entropía, ej. `A7B2-9K4P-M3QX-5R8N`).
- **Seguridad de Grado Gubernamental:**  
  El servidor **NUNCA guarda los códigos de rescate en texto claro**. En la base de datos se almacena exclusivamente un hash lento con sal aleatoria (**Scrypt** como hasher primario configurado en Django, con soporte retroactivo PBKDF2-SHA256 mediante `make_password()`). Incluso si un atacante volcara la base de datos completa, no podría precalcular ni recuperar los códigos de rescate.
- **Consumo único:**  
  Cada código de rescate solo sirve **una única vez**. Al usarse, se elimina de la base de datos y se anota la vicisitud en la auditoría inalterable.

---

## 6. No Repudio e Integridad de Logs: La Cadena Criptográfica (*Hash Chaining*)

El principio de **No Repudio (ENS op.exp.8 / eIDAS)** significa que nadie (ni siquiera el administrador de sistemas con acceso root a la base de datos) puede manipular o borrar un registro histórico sin ser descubierto.

### ¿Cómo funciona la cadena de bloques interna?

Cada asiento en la tabla de auditoría (`DocumentAccessLog`) incluye el hash del registro anterior:

```mermaid
flowchart LR
    subgraph Log1["Registro #1"]
        H1["log_hash: a1b2..."]
        P1["previous_hash: 0000..."]
    end
    subgraph Log2["Registro #2"]
        H2["log_hash: c3d4..."]
        P2["previous_hash: a1b2..."]
    end
    subgraph Log3["Registro #3"]
        H3["log_hash: e5f6..."]
        P3["previous_hash: c3d4..."]
    end

    Log1 -->|Enlaza| Log2 -->|Enlaza| Log3
```

El hash de cada fila se calcula combinando:
$$\text{Hash} = \text{SHA-256}(\text{ID} + \text{Fecha UTC} + \text{Acción} + \text{Actor} + \text{IP} + \text{Detalles} + \text{Hash Anterior})$$

- **¿Qué pasa si un intruso entra a la base de datos y altera un registro?**  
  Si alguien modifica el texto de un log antiguo o borra una fila, el hash recalculado ya no coincidirá con el siguiente eslabón.
- **Herramienta de Auditoría Integrada:**  
  El auditor puede pulsar en **"Verificar Integridad de Cadena"** en el panel o ejecutar la comprobación vía API. Si hay una alteración, el sistema señala exactamente en qué registro se produjo la ruptura y despacha una alerta al SIEM (`LOG_TAMPER`).

### Recibos Oficiales de Exportación (`AuditExportReceipt`)
Cuando se exporta un informe de auditoría en CSV:
1. El sistema sanitiza cada celda contra **CSV Injection (CWE-1236)** neutralizando fórmulas maliciosas (`=`, `+`, `-`, `@`).
2. Calcula la huella binaria **SHA-256 exacta** del archivo descargado.
3. Emite un **Recibo Inalterable con código de custodia** (ej. `ARCA-EXP-20261026-A1B2C3D4`), protegido opcionalmente con sello de tiempo cualificado RFC 3161 (fail-closed) y firma/sello electrónico asimétrico (Ed25519 / ECDSA / RSA-PSS).
4. Cualquier juez, auditor externo o perito judicial puede subir el archivo CSV a la herramienta de verificación de Arcamitte: si el archivo fue alterado aunque sea en una sola coma, el sistema certificará que el documento ha sido manipulado.

---

## 7. Defensa Perimetral: Bloqueo de Cuentas y Baneo de IPs

Arcamitte aplica una estrategia de defensa en capas (*Defense in Depth*) contra ataques automatizados de fuerza bruta y *Credential Stuffing*:

### Capa 1: Bloqueo de Cuenta de Usuario
- Si una cuenta acumula 5 intentos fallidos (`user_max_failed_logins = 5`), la cuenta se bloquea por 30 minutos.
- El servidor envía automáticamente un correo al usuario afectado avisándole del intento de acceso.
- El panel de administración permite a los administradores autorizados desbloquear al usuario manualmente si se confirma que fue un despiste legítimo.

### Capa 2: Baneo Perimetral de IP de Ultra-Baja Latencia
- Si una dirección IP sospechosa acumula 10 fallos en 10 minutos (incluso probando nombres de usuario distintos), entra automáticamente en la lista negra (`BannedIP`).
- **Aceleración en Caché (0 milisegundos de latencia):**  
  Para evitar que miles de peticiones de un ataque DoS sobrecarguen la base de datos relacional, el middleware `IPBanMiddleware` consulta el estado de la IP en `django.core.cache`. Las peticiones bloqueadas reciben un `403 Forbidden` instantáneo sin tocar la base de datos ni consumir CPU.
- **Selección de Backend de Caché (`locmem` vs. `redis`):**
  - **Desarrollo local (`ARCAMITTE_CACHE_BACKEND=locmem`, por defecto):** Utiliza `LocMemCache` en la memoria RAM del proceso Django. No requiere Redis ni dependencias adicionales.
  - **Docker y Producción Multi-Worker (`ARCAMITTE_CACHE_BACKEND=redis`):** En `docker-compose.yml` viene preconfigurado con `redis:7-alpine` (en red segmentada `arcamitte_cache`, con contraseña `REDIS_PASSWORD` y política `volatile-lru`) y el paquete `redis==5.3.1` instalado en el `Dockerfile`. Esto garantiza que todos los workers de Gunicorn compartan el estado de `IPBanMiddleware`, `APITokenRateThrottle` y el límite OTP por correo (`ARCAMITTE_OTP_EMAIL_LIMIT_PER_MINUTE` / `ARCAMITTE_OTP_EMAIL_HOURLY_LIMIT`).
  - **Producción sin Docker:** También es compatible fuera de Docker instalando el cliente Python `redis` (no incluido en `pyproject.toml`) y configurando `ARCAMITTE_CACHE_BACKEND=redis`, `ARCAMITTE_REDIS_URL` y opcionalmente `ARCAMITTE_CACHE_KEY_PREFIX`.
  - **Validación fail-secure (`config/settings.py`):** Si `ARCAMITTE_CACHE_BACKEND=redis` sin `ARCAMITTE_REDIS_URL` (o con un backend no soportado), el servicio detiene el arranque con `ImproperlyConfigured`. Si se usa `locmem` con `DEBUG=False`, se registra un `WARNING` indicando que el estado no se compartirá entre workers.

---

## 8. Conector SIEM / Webhooks en Tiempo Real

Arcamitte se integra de forma nativa con Centros de Operaciones de Seguridad (SOC) y herramientas SIEM como **Splunk, Elastic Security, Datadog o Azure Sentinel**.

### Formato de Telemetría JSON Normalizado
Cada vez que ocurre un evento de seguridad crítico, el conector despacha un payload asíncrono (sin retrasar la respuesta al usuario) vía HTTP POST con encabezado `Authorization: Bearer <token>`:

```json
{
  "timestamp": "2026-10-26T21:40:00.123456Z",
  "event": "IP_BAN",
  "actor": "Sistema",
  "client_ip": "198.51.100.22",
  "service": "arcamitte",
  "details": {
    "ip_address": "198.51.100.22",
    "reason": "Exceso de intentos fallidos de autenticación (10 fallos en ventana)",
    "duration_hours": 24,
    "banned_until": "2026-10-27T21:40:00Z"
  }
}
```

---

## 9. Destrucción Física de Archivos (NIST SP 800-88)

### ¿Por qué el borrado estándar de un sistema operativo es inseguro?
Cuando el comando `rm` de Linux o la papelera de Windows borran un archivo, **el contenido del archivo no se borra**. Simplemente se marca el espacio como "disponible" en la tabla de asignación. Mediante herramientas forenses sencillas (como Autopsy, Photorec o Foremost), cualquier persona que acceda al disco duro puede recuperar los documentos íntegros.

### El Protocolo de Destrucción de Arcamitte
Cuando un documento se consume (política *Burn-After-Read*) o vence su fecha de caducidad, el procedimiento [`shred_and_delete_file`](../arcamitte/services.py) ejecuta:
1. Averigua el tamaño exacto en bytes del archivo cifrado.
2. Abre el descriptor físico del archivo y **sobrescribe todos sus sectores con bytes aleatorios criptográficos** generados por `/dev/urandom` (`os.urandom`).
3. Invoca `os.fsync()` forzando a la controladora de disco físico y a la memoria caché a escribir los bytes aleatorios en las celdas magnéticas o chips de memoria flash.
4. Solo tras confirmar la sobrescritura física, desvincula el inodo del sistema de archivos (`unlink`).

Cualquier intento posterior de recuperación forense solo encontrará ruido blanco criptográfico irrecuperable.

---

## 10. Marcas de Agua Forenses en Metadatos: Trazabilidad Legal sin Alteración Visual

### ¿Por qué Arcamitte inyecta la marca de agua en metadatos y no sobre las páginas?
En muchas pasarelas tradicionales, las marcas de agua se imprimen como texto semitransparente oblicuo sobre cada página del documento. Aunque esto es visual, introduce dos graves problemas:
1. **Deterioro de la legibilidad:** El texto superpuesto puede tapar cláusulas contractuales, números de cuentas, importes económicos, sellos oficiales o firmas digitales, dificultando la lectura normal.
2. **Impacto en recursos y vulnerabilidades de parsing:** Superponer texto en cada página (`merge_page`) obliga a reescribir y aplanar el árbol de páginas y recursos gráficos de todo el PDF.

Por diseño estricto (**"siempre en metadatos"**), Arcamitte resuelve ambos dilemas:
* **Páginas 100% limpias e intactas:** El documento visual se entrega exactamente como fue emitido por su autor.
* **Trazabilidad forense inalterable:** Toda la cadena de custodia legal se incrusta en el diccionario de metadatos oficial (`/Info` dictionary) del estándar PDF (ISO 32000-1).

### Diccionario Forense Inyectado en el PDF

Cada vez que un destinatario canjea un documento con su código OTP o un auditor autorizado realiza una descarga pericial, el módulo [`arcamitte.watermark`](../arcamitte/watermark.py) inyecta de forma indeleble:

| Clave de Metadatos | Descripción y Propósito Legal | Ejemplo de Valor |
| :--- | :--- | :--- |
| `/ArcamitteAuditTrail` | Declaración formal de custodia y copia controlada. | `ARCAMITTE AUDIT TRAIL - COPIA CONTROLADA` |
| `/ArcamitteRecipient` | Correo electrónico corporativo o identificador oficial del receptor. | `director.financiero@empresa.com` |
| `/ArcamitteClientIP` | Dirección IP desde la que se solicitó y completó la descarga. | `192.168.1.50` |
| `/ArcamitteTimestamp` | Marca temporal universal exacta (UTC) del canje o inspección. | `2026-11-09 19:12:00 UTC` |
| `/ArcamitteDocHash` | Hash criptográfico SHA-256 del documento confidencial original. | `c5f590b2b80041d8e1f5f3e9c68c34f...` |
| `/Producer` | Firma institucional del microservicio generador. | `Arcamitte Cryptographic Microservice` |

### ¿Cómo puede un perito o auditor verificar esta información?
Cualquier auditor, perito judicial o administrador puede constatar la trazabilidad del archivo descargado mediante herramientas estándar:
* **Desde terminal con `pdfinfo`:**
  ```bash
  pdfinfo -meta documento_descargado.pdf
  ```
* **Desde Adobe Acrobat Reader o visores PDF estándar:**
  Menú *Archivo* &rarr; *Propiedades* &rarr; pestaña *Descripción / Avanzadas*.
* **Programáticamente desde Python con `pypdf`:**
  ```python
  import pypdf
  reader = pypdf.PdfReader("documento_descargado.pdf")
  print("Destinatario :", reader.metadata.get("/ArcamitteRecipient"))
  print("IP Descarga  :", reader.metadata.get("/ArcamitteClientIP"))
  print("Fecha UTC    :", reader.metadata.get("/ArcamitteTimestamp"))
  print("Hash SHA-256 :", reader.metadata.get("/ArcamitteDocHash"))
  ```

### Protección Defensiva Anti-DoS (*Defense in Depth*)
Para prevenir ataques de denegación de servicio por agotamiento de recursos o descompresión maliciosa (*PDF Bombs*), el módulo incorpora un límite duro de páginas (`MAX_PDF_PAGES_TO_WATERMARK = 1000`) y captura defensiva de `MemoryError` y `RecursionError`. Si un documento supera este umbral, el sistema rechaza el procesamiento con un error controlado protegiendo la disponibilidad del microservicio.
