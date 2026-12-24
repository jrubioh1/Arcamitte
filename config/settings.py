from __future__ import annotations

import base64
import importlib.util
import ipaddress
import logging
import os
import secrets
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from django.core.exceptions import ImproperlyConfigured

logger = logging.getLogger("arcamitte.config")

BASE_DIR = Path(__file__).resolve().parent.parent


# ==============================================================================
# CARGA DE CONFIGURACIÓN TWELVE-FACTOR (Variables de Entorno OS > .env > fallback)
# ==============================================================================
def _parse_dotenv_line(raw_line: str) -> tuple[str, str] | None:
    """Parsea una línea KEY=VALUE de un archivo .env ignorando comentarios y vacíos."""
    line = raw_line.strip()
    if not line or line.startswith("#") or "=" not in line:
        return None
    if line.startswith("export "):
        line = line[7:].strip()
    key, value = line.split("=", 1)
    key = key.strip()
    value = value.strip()
    if not key:
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
    return key, value


def _load_dotenv(env_path: Path) -> None:
    """Carga variables de un archivo .env local sin sobrescribir el entorno del SO."""
    if not env_path.is_file():
        return
    try:
        st_mode = env_path.stat().st_mode
        if st_mode & 0o077 and not _is_test_runtime():
            logger.warning(
                "[ARCAMITTE SECURITY WARNING] El fichero '%s' tiene permisos demasiado amplios (%o). "
                "Restrínjalo a 0600 (ENS op.exp.3).",
                env_path,
                st_mode & 0o777,
            )
        with env_path.open("r", encoding="utf-8") as fh:
            for raw_line in fh:
                parsed = _parse_dotenv_line(raw_line)
                if parsed is not None:
                    key, value = parsed
                    os.environ.setdefault(key, value)
    except OSError as exc:
        logger.warning("No se pudo leer el archivo de entorno local '%s': %s", env_path, exc)


_load_dotenv(BASE_DIR / ".env")


def _get_setting(env_var: str, fallback: str = "") -> str:
    env_val = os.environ.get(env_var)
    if env_val is not None:
        return env_val.strip()
    return fallback.strip()


def _get_bool_setting(env_var: str, fallback: bool = False) -> bool:
    env_val = os.environ.get(env_var)
    if env_val is not None and env_val.strip():
        return env_val.strip().lower() in ("1", "true", "yes", "on")
    return fallback


def _get_int_setting(env_var: str, fallback: int) -> int:
    env_val = os.environ.get(env_var)
    if env_val is not None and env_val.strip():
        return int(env_val.strip())
    return fallback


def _is_test_runtime() -> bool:
    return ("pytest" in sys.modules) or ("test" in sys.argv)


def _validate_master_key_material(candidate: str) -> None:
    raw_bytes = candidate.encode("ascii")
    decoded = base64.urlsafe_b64decode(raw_bytes)
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded) != raw_bytes:
        raise ValueError("La clave debe decodificar exactamente 32 bytes en base64 url-safe.")


def resolve_fernet_keys(
    raw_single_key: str,
    raw_keyring: str,
    debug: bool,
    allow_ephemeral: bool = False,
) -> list[str]:
    """
    Valida y resuelve el llavero maestro AES-256-GCM (ArcamitteKeyring) del servidor.
    - En DEBUG=False: prohíbe claves vacías, placeholders o inválidas (ImproperlyConfigured).
    - En DEBUG=True: exige clave válida salvo ejecución de tests o allow_ephemeral explícito.
    """
    placeholder = "cambiame-cambiame-cambiame-cambiame-cambiame="
    if raw_keyring:
        candidates = [k.strip() for k in raw_keyring.split(",") if k.strip()]
    elif raw_single_key and raw_single_key != placeholder:
        candidates = [raw_single_key]
    else:
        candidates = []

    validated: list[str] = []
    for idx, candidate in enumerate(candidates):
        try:
            _validate_master_key_material(candidate)
            validated.append(candidate)
        except (TypeError, ValueError) as exc:
            raise ImproperlyConfigured(
                f"[ARCAMITTE SECURITY CRITICAL] Clave maestra #{idx + 1} inválida: {exc}. "
                "Configure claves simétricas reales de 32 bytes base64 url-safe."
            ) from exc

    if validated:
        return validated

    if debug and allow_ephemeral:
        logger.warning(
            "[ARCAMITTE SECURITY WARNING] Usando clave maestra efímera solo para tests/desarrollo."
        )
        return [base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")]

    raise ImproperlyConfigured(
        "[ARCAMITTE SECURITY CRITICAL] Falta una clave maestra válida de 256 bits en "
        "ARCAMITTE_FERNET_KEY / ARCAMITTE_FERNET_KEYS (no se permite fallback aleatorio)."
    )


def validate_production_settings(
    debug: bool,
    secret_key: str,
    allowed_hosts: list[str],
    fernet_keys: list[str],
    base_url: str,
    rfc3161_enabled: bool = False,
    rfc3161_ca_bundle: str = "",
    email_backend: str = "",
    email_use_tls: bool = True,
    email_use_ssl: bool = False,
    allow_insecure_smtp: bool = False,
    storage_backend: str = "local",
    s3_endpoint_url: str = "",
    clamav_enabled: bool = False,
    clamav_fail_open: bool = False,
    siem_webhook_url: str = "",
    enforce_session_mfa: bool = True,
    mfa_required_for_staff: bool = True,
) -> None:
    """Valida invariantes fail-secure obligatorios cuando DEBUG=False (ENS RD 311/2022 Nivel ALTO)."""
    if debug:
        return

    if (
        not secret_key
        or len(secret_key) < 32
        or secret_key.startswith("django-insecure-")
        or "cambiame" in secret_key.lower()
        or "reemplazar" in secret_key.lower()
    ):
        raise ImproperlyConfigured(
            "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) ARCAMITTE_SECRET_KEY debe tener "
            "al menos 32 caracteres y no puede usar un valor de plantilla inseguro."
        )

    if not allowed_hosts or "*" in allowed_hosts:
        raise ImproperlyConfigured(
            "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) ARCAMITTE_ALLOWED_HOSTS debe listar "
            "dominios explícitos y no puede contener '*'."
        )

    if not fernet_keys:
        raise ImproperlyConfigured(
            "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) ARCAMITTE_FERNET_KEYS no puede estar vacío."
        )

    parsed_base = urlparse(base_url or "")
    host = (parsed_base.hostname or "").lower()
    is_disallowed_host = host == "localhost"
    if host and not is_disallowed_host:
        try:
            parsed_ip = ipaddress.ip_address(host)
            is_disallowed_host = parsed_ip.is_loopback or parsed_ip.is_unspecified
        except ValueError:
            is_disallowed_host = False
    if parsed_base.scheme != "https" or not host or is_disallowed_host:
        raise ImproperlyConfigured(
            "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) ARCAMITTE_BASE_URL debe "
            "configurarse con esquema 'https://' y un dominio público/corporativo real (no localhost)."
        )

    if rfc3161_enabled and not (rfc3161_ca_bundle or "").strip():
        raise ImproperlyConfigured(
            "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) ARCAMITTE_RFC3161_CA_BUNDLE "
            "es obligatorio cuando ARCAMITTE_RFC3161_ENABLED=true para validar la cadena de confianza TSA."
        )

    if email_backend:
        lower_eb = email_backend.lower()
        if any(tok in lower_eb for tok in ("console", "locmem", "dummy", "filebased")):
            raise ImproperlyConfigured(
                "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) no se permiten backends de "
                "correo de desarrollo (console/locmem/dummy/filebased) (ENS mp.s.1)."
            )
        if "smtp" in lower_eb and not allow_insecure_smtp:
            if email_use_tls and email_use_ssl:
                raise ImproperlyConfigured(
                    "[ARCAMITTE SECURITY CRITICAL] ARCAMITTE_EMAIL_USE_TLS y ARCAMITTE_EMAIL_USE_SSL "
                    "son mutuamente excluyentes (ENS mp.s.1)."
                )
            if not email_use_tls and not email_use_ssl:
                raise ImproperlyConfigured(
                    "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) SMTP requiere cifrado en tránsito "
                    "(ARCAMITTE_EMAIL_USE_TLS=true o ARCAMITTE_EMAIL_USE_SSL=true) (ENS mp.s.1 / mp.com.2)."
                )

    if storage_backend == "s3" and s3_endpoint_url:
        parsed_s3 = urlparse(s3_endpoint_url)
        if parsed_s3.scheme != "https":
            raise ImproperlyConfigured(
                "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) ARCAMITTE_S3_ENDPOINT_URL "
                "debe utilizar 'https://' (ENS op.nub.1 / mp.com.2)."
            )

    if clamav_enabled and clamav_fail_open:
        raise ImproperlyConfigured(
            "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) no se permite "
            "ARCAMITTE_CLAMAV_FAIL_OPEN=true cuando ClamAV está activo (ENS op.exp.6)."
        )

    if siem_webhook_url:
        parsed_siem = urlparse(siem_webhook_url)
        if parsed_siem.scheme != "https":
            raise ImproperlyConfigured(
                "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) ARCAMITTE_SIEM_WEBHOOK_URL "
                "debe utilizar 'https://' (ENS op.exp.10 / mp.com.2)."
            )

    if not enforce_session_mfa or not mfa_required_for_staff:
        raise ImproperlyConfigured(
            "[ARCAMITTE SECURITY CRITICAL] En producción (DEBUG=False) ARCAMITTE_ENFORCE_SESSION_MFA y "
            "ARCAMITTE_MFA_REQUIRED_FOR_STAFF deben permanecer activos (ENS op.acc.6)."
        )


def build_cache_config(
    backend: str,
    redis_url: str,
    key_prefix: str = "arcamitte",
    debug: bool = False,
) -> dict[str, dict[str, Any]]:
    """Construye el diccionario CACHES de Django soportando Redis multi-worker y LocMemCache."""
    normalized = (backend or "locmem").strip().lower()
    if normalized == "redis":
        if not redis_url:
            raise ImproperlyConfigured(
                "[ARCAMITTE SECURITY CRITICAL] 'ARCAMITTE_REDIS_URL' es obligatorio cuando ARCAMITTE_CACHE_BACKEND=redis."
            )
        return {
            "default": {
                "BACKEND": "django.core.cache.backends.redis.RedisCache",
                "LOCATION": redis_url,
                "KEY_PREFIX": key_prefix or "arcamitte",
            }
        }
    if normalized == "locmem":
        if not debug:
            logger.warning(
                "[ARCAMITTE SECURITY WARNING] Usando LocMemCache con DEBUG=False. "
                "Para despliegues multi-worker configure ARCAMITTE_CACHE_BACKEND=redis."
            )
        return {
            "default": {
                "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
                "LOCATION": "arcamitte-cache",
            }
        }
    raise ImproperlyConfigured(
        f"[ARCAMITTE SECURITY CRITICAL] Backend de caché no soportado: '{normalized}'. Use 'redis' o 'locmem'."
    )


# Fail-closed por defecto: DEBUG=False si no se declara ARCAMITTE_DEBUG=true (salvo runtime de tests)
DEBUG = _get_bool_setting("ARCAMITTE_DEBUG", fallback=_is_test_runtime())

SECRET_KEY = _get_setting(
    "ARCAMITTE_SECRET_KEY",
    fallback="django-insecure-dev-only-key-do-not-use-in-production" if DEBUG else "",
)

allowed_hosts_str = _get_setting(
    "ARCAMITTE_ALLOWED_HOSTS",
    fallback="127.0.0.1,localhost" if DEBUG else "",
)
ALLOWED_HOSTS = [h.strip() for h in allowed_hosts_str.split(",") if h.strip()]

ARCAMITTE_BASE_URL = _get_setting(
    "ARCAMITTE_BASE_URL",
    fallback="http://127.0.0.1:8000" if DEBUG else "",
).rstrip("/")

# Orígenes confiables para protección CSRF (OWASP A05 & Django 4+)
csrf_trusted_origins_str = _get_setting("ARCAMITTE_CSRF_TRUSTED_ORIGINS", fallback="")
if csrf_trusted_origins_str:
    CSRF_TRUSTED_ORIGINS = [
        o.strip() for o in csrf_trusted_origins_str.split(",") if o.strip()
    ]
elif ARCAMITTE_BASE_URL.startswith(("http://", "https://")):
    CSRF_TRUSTED_ORIGINS = [ARCAMITTE_BASE_URL]
else:
    CSRF_TRUSTED_ORIGINS = [
        "https://localhost:8000",
        "https://127.0.0.1:8000",
    ]

# Control explícito de cabeceras de proxy inverso (Anti-IP/Proto Spoofing CWE-348)
ARCAMITTE_TRUST_X_FORWARDED_FOR = _get_bool_setting(
    "ARCAMITTE_TRUST_X_FORWARDED_FOR", fallback=False
)
ARCAMITTE_TRUST_PROXY_HEADERS = _get_bool_setting(
    "ARCAMITTE_TRUST_PROXY_HEADERS",
    fallback=ARCAMITTE_TRUST_X_FORWARDED_FOR,
)
_raw_trusted_proxies = _get_setting("ARCAMITTE_TRUSTED_PROXIES", fallback="")
ARCAMITTE_TRUSTED_PROXIES = [
    p.strip() for p in _raw_trusted_proxies.split(",") if p.strip()
]
ARCAMITTE_TRUSTED_PROXY_COUNT = _get_int_setting(
    "ARCAMITTE_TRUSTED_PROXY_COUNT", fallback=1
)
if ARCAMITTE_TRUST_PROXY_HEADERS:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# Panel nativo de Django Admin deshabilitado por defecto (superficie reducida; solo /dashboard/)
ARCAMITTE_ENABLE_DJANGO_ADMIN = _get_bool_setting(
    "ARCAMITTE_ENABLE_DJANGO_ADMIN", fallback=False
)
# Documentación interactiva OpenAPI/Swagger/ReDoc deshabilitada en producción por defecto (ENS mp.s.2)
ARCAMITTE_ENABLE_API_DOCS = _get_bool_setting(
    "ARCAMITTE_ENABLE_API_DOCS", fallback=DEBUG
)

# Hardening de cookies de sesión, CSRF e idioma (NIST SP 800-63B / ENS op.acc.6 / mp.eq.2 / OWASP A05)
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = not DEBUG
SESSION_COOKIE_AGE = _get_int_setting("ARCAMITTE_SESSION_COOKIE_AGE", fallback=28800)
ARCAMITTE_SESSION_IDLE_TIMEOUT = _get_int_setting(
    "ARCAMITTE_SESSION_IDLE_TIMEOUT", fallback=900
)
SESSION_EXPIRE_AT_BROWSER_CLOSE = True

CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = not DEBUG

# Caducidad corta de enlaces de restablecimiento de contraseña (30 min, ENS op.acc.6)
PASSWORD_RESET_TIMEOUT = _get_int_setting(
    "ARCAMITTE_PASSWORD_RESET_TIMEOUT", fallback=1800
)

LANGUAGE_COOKIE_HTTPONLY = True
LANGUAGE_COOKIE_SAMESITE = "Lax"
LANGUAGE_COOKIE_SECURE = not DEBUG

# Endurecimiento de cabeceras HTTP de seguridad (OWASP A05 / ENS mp.com.2 / mp.s.2)
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"

DEFAULT_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)
ARCAMITTE_CSP_POLICY = _get_setting("ARCAMITTE_CSP_POLICY", fallback=DEFAULT_CSP_POLICY)
ARCAMITTE_PERMISSIONS_POLICY = _get_setting(
    "ARCAMITTE_PERMISSIONS_POLICY",
    fallback="camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=()",
)

# Control de Bloqueos, Baneo de IPs y Ciclo de Vida de Credenciales (ENS / NIST SP 800-63B / AC-7)
ARCAMITTE_USER_MAX_FAILED_LOGINS = _get_int_setting(
    "ARCAMITTE_USER_MAX_FAILED_LOGINS", fallback=5
)
ARCAMITTE_USER_LOCKOUT_DURATION_MINUTES = _get_int_setting(
    "ARCAMITTE_USER_LOCKOUT_DURATION_MINUTES", fallback=30
)
ARCAMITTE_IP_BAN_FAILED_ATTEMPTS_THRESHOLD = _get_int_setting(
    "ARCAMITTE_IP_BAN_FAILED_ATTEMPTS_THRESHOLD", fallback=10
)
ARCAMITTE_IP_BAN_WINDOW_MINUTES = _get_int_setting(
    "ARCAMITTE_IP_BAN_WINDOW_MINUTES", fallback=10
)
ARCAMITTE_IP_BAN_DEFAULT_DURATION_HOURS = _get_int_setting(
    "ARCAMITTE_IP_BAN_DEFAULT_DURATION_HOURS", fallback=24
)
ARCAMITTE_PASSWORD_MIN_LENGTH = _get_int_setting(
    "ARCAMITTE_PASSWORD_MIN_LENGTH", fallback=12
)
ARCAMITTE_PASSWORD_HISTORY_LIMIT = _get_int_setting(
    "ARCAMITTE_PASSWORD_HISTORY_LIMIT", fallback=5
)
ARCAMITTE_PASSWORD_EXPIRATION_DAYS = _get_int_setting(
    "ARCAMITTE_PASSWORD_EXPIRATION_DAYS", fallback=90
)
ARCAMITTE_SECURITY_ALERTS_EMAIL = _get_setting(
    "ARCAMITTE_SECURITY_ALERTS_EMAIL", fallback=""
)
ARCAMITTE_MFA_REQUIRED_FOR_STAFF = _get_bool_setting(
    "ARCAMITTE_MFA_REQUIRED_FOR_STAFF", fallback=True
)
ARCAMITTE_ENFORCE_SESSION_MFA = _get_bool_setting(
    "ARCAMITTE_ENFORCE_SESSION_MFA", fallback=(not _is_test_runtime())
)
ARCAMITTE_SINGLE_SESSION_PER_USER = _get_bool_setting(
    "ARCAMITTE_SINGLE_SESSION_PER_USER", fallback=True
)
ARCAMITTE_SESSION_IP_BINDING = _get_bool_setting(
    "ARCAMITTE_SESSION_IP_BINDING", fallback=True
)
ARCAMITTE_SIEM_WEBHOOK_URL = _get_setting("ARCAMITTE_SIEM_WEBHOOK_URL", fallback="")
ARCAMITTE_SIEM_WEBHOOK_TOKEN = _get_setting("ARCAMITTE_SIEM_WEBHOOK_TOKEN", fallback="")
ARCAMITTE_SIEM_CA_BUNDLE = _get_setting("ARCAMITTE_SIEM_CA_BUNDLE", fallback="")
ARCAMITTE_ALLOW_PRIVATE_OUTBOUND_URLS = _get_bool_setting(
    "ARCAMITTE_ALLOW_PRIVATE_OUTBOUND_URLS", fallback=DEBUG
)
_raw_siem_events = _get_setting(
    "ARCAMITTE_SIEM_WEBHOOK_EVENTS",
    fallback=(
        "ip_ban,user_lockout,log_tamper,audit_export,master_key_rotated,"
        "malware_detected,session_hijack_detected,token_created,token_revoked,"
        "user_suspended,totp_admin_reset,governance_policy_updated,"
        "outbox_dlq,access_denied,session_idle_timeout"
    ),
)
ARCAMITTE_SIEM_WEBHOOK_EVENTS = [
    e.strip().lower() for e in _raw_siem_events.split(",") if e.strip()
]

# Limpieza de metadatos y control de contenido activo (ENS mp.info.5 / op.exp.6)
ARCAMITTE_STRIP_DOCUMENT_METADATA = _get_bool_setting(
    "ARCAMITTE_STRIP_DOCUMENT_METADATA", fallback=True
)
ARCAMITTE_BLOCK_ACTIVE_CONTENT = _get_bool_setting(
    "ARCAMITTE_BLOCK_ACTIVE_CONTENT", fallback=True
)

# Sello / Firma Electrónica de Exportaciones de Auditoría (ENS mp.info.3)
ARCAMITTE_AUDIT_SIGNING_PRIVATE_KEY_PATH = _get_setting(
    "ARCAMITTE_AUDIT_SIGNING_PRIVATE_KEY_PATH", fallback=""
)
ARCAMITTE_AUDIT_SIGNING_PUBLIC_KEY_PATH = _get_setting(
    "ARCAMITTE_AUDIT_SIGNING_PUBLIC_KEY_PATH", fallback=""
)

# Marca de Agua Forense en Metadatos de Descargas PDF (ENS ALTO / NIST SP 800-53 AU-10)
ARCAMITTE_WATERMARK_ENABLED = _get_bool_setting(
    "ARCAMITTE_WATERMARK_ENABLED", fallback=True
)
ARCAMITTE_WATERMARK_FAIL_OPEN = _get_bool_setting(
    "ARCAMITTE_WATERMARK_FAIL_OPEN", fallback=False
)

# Motor Antivirus ClamAV en Memoria (Protocolo zINSTREAM - Zero Disk Footprint)
ARCAMITTE_CLAMAV_ENABLED = _get_bool_setting("ARCAMITTE_CLAMAV_ENABLED", fallback=False)
ARCAMITTE_CLAMAV_HOST = _get_setting("ARCAMITTE_CLAMAV_HOST", fallback="127.0.0.1")
ARCAMITTE_CLAMAV_PORT = _get_int_setting("ARCAMITTE_CLAMAV_PORT", fallback=3310)
ARCAMITTE_CLAMAV_SOCKET_PATH = _get_setting("ARCAMITTE_CLAMAV_SOCKET_PATH", fallback="")
ARCAMITTE_CLAMAV_TIMEOUT = _get_int_setting("ARCAMITTE_CLAMAV_TIMEOUT", fallback=10)
ARCAMITTE_CLAMAV_FAIL_OPEN = _get_bool_setting(
    "ARCAMITTE_CLAMAV_FAIL_OPEN", fallback=False
)

# Sellado Criptográfico Cualificado de Tiempo (RFC 3161 / eIDAS / ENS mp.info.4)
ARCAMITTE_RFC3161_ENABLED = _get_bool_setting(
    "ARCAMITTE_RFC3161_ENABLED", fallback=False
)
ARCAMITTE_RFC3161_TSA_URL = _get_setting(
    "ARCAMITTE_RFC3161_TSA_URL",
    fallback="https://timestamp.digicert.com",
)
ARCAMITTE_RFC3161_TIMEOUT = _get_int_setting("ARCAMITTE_RFC3161_TIMEOUT", fallback=10)
ARCAMITTE_RFC3161_CA_BUNDLE = _get_setting("ARCAMITTE_RFC3161_CA_BUNDLE", fallback="")
ARCAMITTE_RFC3161_FAIL_OPEN = _get_bool_setting(
    "ARCAMITTE_RFC3161_FAIL_OPEN", fallback=False
)

if not DEBUG:
    SECURE_SSL_REDIRECT = _get_bool_setting("ARCAMITTE_SECURE_SSL_REDIRECT", fallback=True)
    SECURE_REDIRECT_EXEMPT = [r"^api/v1/health/$", r"^health/?$"]
    SECURE_HSTS_SECONDS = _get_int_setting("ARCAMITTE_SECURE_HSTS_SECONDS", fallback=31536000)
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Django REST Framework
    "rest_framework",
    # OpenAPI 3 Documentation
    "drf_spectacular",
    # Arcamitte Application
    "arcamitte.apps.ArcamitteConfig",
]

_HAS_WHITENOISE = importlib.util.find_spec("whitenoise") is not None

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    *(["whitenoise.middleware.WhiteNoiseMiddleware"] if _HAS_WHITENOISE else []),
    "arcamitte.middleware.SecurityHeadersMiddleware",
    "arcamitte.middleware.IPBanMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.locale.LocaleMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "arcamitte.middleware.SessionSecurityMiddleware",
    "arcamitte.middleware.MFAEnforcementMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "arcamitte.middleware.RequirePasswordChangeMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.template.context_processors.i18n",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "arcamitte.context_processors.arcamitte_dashboard_context",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"

# ==============================================================================
# CONFIGURACIÓN MULTIBASE DE DATOS (SQLite / PostgreSQL)
# ==============================================================================
db_engine = _get_setting("ARCAMITTE_DB_ENGINE", fallback="sqlite3").lower()
db_name = _get_setting("ARCAMITTE_DB_NAME", fallback="db.sqlite3")

if db_engine in ("postgresql", "postgres"):
    ARCAMITTE_DB_SSLMODE = _get_setting(
        "ARCAMITTE_DB_SSLMODE", fallback="prefer" if DEBUG else "require"
    )
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": db_name,
            "USER": _get_setting("ARCAMITTE_DB_USER", fallback=""),
            "PASSWORD": _get_setting("ARCAMITTE_DB_PASSWORD", fallback=""),
            "HOST": _get_setting("ARCAMITTE_DB_HOST", fallback="localhost"),
            "PORT": _get_setting("ARCAMITTE_DB_PORT", fallback="5432"),
            "CONN_MAX_AGE": _get_int_setting("ARCAMITTE_DB_CONN_MAX_AGE", fallback=60),
            "CONN_HEALTH_CHECKS": True,
            "OPTIONS": {"sslmode": ARCAMITTE_DB_SSLMODE},
        }
    }
else:
    db_path = BASE_DIR / db_name if not Path(db_name).is_absolute() else Path(db_name)
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": db_path,
        }
    }

# Hashers resistentes a fuerza bruta offline (Scrypt memory-hard primero, CCN-STIC-807 / ENS op.acc.6)
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.ScryptPasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
]

AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
        "OPTIONS": {
            "user_attributes": ("username", "first_name", "last_name", "email"),
            "max_similarity": 0.7,
        },
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": ARCAMITTE_PASSWORD_MIN_LENGTH},
    },
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
    {
        "NAME": "arcamitte.validators.CorporatePasswordComplexityValidator",
        "OPTIONS": {"min_length": ARCAMITTE_PASSWORD_MIN_LENGTH},
    },
    {
        "NAME": "arcamitte.validators.PasswordHistoryValidator",
        "OPTIONS": {"history_limit": ARCAMITTE_PASSWORD_HISTORY_LIMIT},
    },
]

LANGUAGE_CODE = "es"
LANGUAGES = [
    ("es", "Español"),
    ("en", "English"),
]
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True
LOCALE_PATHS = [
    BASE_DIR / "arcamitte" / "locale",
]

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS: list[Path] = []

# Almacenamiento multimedia para documentos cifrados (Local / S3-MinIO)
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"
# Permisos restrictivos en disco local para binarios cifrados (ENS mp.si.3)
FILE_UPLOAD_PERMISSIONS = 0o600
FILE_UPLOAD_DIRECTORY_PERMISSIONS = 0o700

_USE_MANIFEST_STATICFILES = _get_bool_setting(
    "ARCAMITTE_COLLECTSTATIC_MANIFEST",
    fallback=(not DEBUG and not _is_test_runtime()),
)
_STATICFILES_BACKEND = (
    "whitenoise.storage.CompressedManifestStaticFilesStorage"
    if (_HAS_WHITENOISE and _USE_MANIFEST_STATICFILES)
    else (
        "whitenoise.storage.CompressedStaticFilesStorage"
        if _HAS_WHITENOISE
        else "django.contrib.staticfiles.storage.StaticFilesStorage"
    )
)

ARCAMITTE_STORAGE_BACKEND = _get_setting(
    "ARCAMITTE_STORAGE_BACKEND", fallback="local"
).lower()
if ARCAMITTE_STORAGE_BACKEND == "s3":
    _s3_bucket = _get_setting("ARCAMITTE_S3_BUCKET_NAME", fallback="")
    if not _s3_bucket:
        raise ImproperlyConfigured(
            "[ARCAMITTE SECURITY CRITICAL] 'ARCAMITTE_S3_BUCKET_NAME' es obligatorio cuando ARCAMITTE_STORAGE_BACKEND=s3."
        )
    _s3_endpoint = _get_setting("ARCAMITTE_S3_ENDPOINT_URL", fallback="") or None
    _s3_verify_raw = _get_setting("ARCAMITTE_S3_CA_BUNDLE", fallback="")
    _s3_options: dict[str, object] = {
        "bucket_name": _s3_bucket,
        "region_name": _get_setting("ARCAMITTE_S3_REGION_NAME", fallback="eu-west-1"),
        "endpoint_url": _s3_endpoint,
        "access_key": _get_setting("ARCAMITTE_S3_ACCESS_KEY_ID", fallback="") or None,
        "secret_key": _get_setting("ARCAMITTE_S3_SECRET_ACCESS_KEY", fallback="") or None,
        "addressing_style": _get_setting("ARCAMITTE_S3_ADDRESSING_STYLE", fallback="path"),
        "signature_version": "s3v4",
        "use_ssl": True if not DEBUG else not str(_s3_endpoint or "").startswith("http://"),
        "verify": _s3_verify_raw if _s3_verify_raw else True,
        "object_parameters": {"ServerSideEncryption": "AES256"},
        "file_overwrite": False,
        "default_acl": None,
        "querystring_auth": True,
    }
    STORAGES = {
        "default": {
            "BACKEND": "storages.backends.s3.S3Storage",
            "OPTIONS": _s3_options,
        },
        "staticfiles": {
            "BACKEND": _STATICFILES_BACKEND,
        },
    }
else:
    STORAGES = {
        "default": {
            "BACKEND": "django.core.files.storage.FileSystemStorage",
        },
        "staticfiles": {
            "BACKEND": _STATICFILES_BACKEND,
        },
    }

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ==============================================================================
# CONFIGURACIÓN DE ARCAMITTE Y CRIPTOGRAFÍA
# ==============================================================================

# Claves maestras KEK de 256 bits (Llavero ArcamitteKeyring AES-256-GCM para rotación sin downtime)
raw_fernet = _get_setting("ARCAMITTE_FERNET_KEY", fallback="")
raw_fernet_keys = _get_setting("ARCAMITTE_FERNET_KEYS", fallback="")
allow_ephemeral_dev_key = _is_test_runtime() or _get_bool_setting(
    "ARCAMITTE_ALLOW_EPHEMERAL_DEV_KEY",
    fallback=False,
)

validated_keys = resolve_fernet_keys(
    raw_single_key=raw_fernet,
    raw_keyring=raw_fernet_keys,
    debug=DEBUG,
    allow_ephemeral=allow_ephemeral_dev_key,
)

ARCAMITTE_FERNET_KEYS = validated_keys
ARCAMITTE_FERNET_KEY = validated_keys[0]

# Tamaño máximo de archivo permitido (50 MB), tope de destinatarios, exportaciones y retardo anti-timing
ARCAMITTE_MAX_FILE_SIZE = _get_int_setting(
    "ARCAMITTE_MAX_FILE_SIZE", fallback=50 * 1024 * 1024
)
ARCAMITTE_MAX_RECIPIENTS = _get_int_setting("ARCAMITTE_MAX_RECIPIENTS", fallback=200)
ARCAMITTE_MAX_AUDIT_EXPORT_ROWS = _get_int_setting(
    "ARCAMITTE_MAX_AUDIT_EXPORT_ROWS", fallback=50000
)
ARCAMITTE_TIMING_PBKDF2_ITERATIONS = _get_int_setting(
    "ARCAMITTE_TIMING_PBKDF2_ITERATIONS", fallback=20000
)
# Outbox transaccional cifrado en PostgreSQL (entrega inmediata en DEBUG/tests, worker en prod)
ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY = _get_bool_setting(
    "ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY",
    fallback=DEBUG or _is_test_runtime(),
)
ARCAMITTE_OUTBOX_MAX_ATTEMPTS = _get_int_setting(
    "ARCAMITTE_OUTBOX_MAX_ATTEMPTS", fallback=5
)

# ==============================================================================
# CONFIGURACIÓN DE CORREO ELECTRÓNICO (SMTP CORPORATIVO SEGURO POR DEFECTO)
# ==============================================================================
EMAIL_BACKEND = _get_setting(
    "ARCAMITTE_EMAIL_BACKEND",
    fallback="django.core.mail.backends.smtp.EmailBackend",
)
EMAIL_HOST = _get_setting("ARCAMITTE_EMAIL_HOST", fallback="localhost")
EMAIL_PORT = _get_int_setting("ARCAMITTE_EMAIL_PORT", fallback=587)
EMAIL_USE_TLS = _get_bool_setting("ARCAMITTE_EMAIL_USE_TLS", fallback=(not DEBUG))
EMAIL_USE_SSL = _get_bool_setting("ARCAMITTE_EMAIL_USE_SSL", fallback=False)
ARCAMITTE_ALLOW_INSECURE_SMTP = _get_bool_setting(
    "ARCAMITTE_ALLOW_INSECURE_SMTP", fallback=False
)
EMAIL_HOST_USER = _get_setting("ARCAMITTE_EMAIL_HOST_USER", fallback="")
EMAIL_HOST_PASSWORD = _get_setting("ARCAMITTE_EMAIL_HOST_PASSWORD", fallback="")
DEFAULT_FROM_EMAIL = _get_setting(
    "ARCAMITTE_DEFAULT_FROM_EMAIL",
    fallback="no-reply@arcamitte.local",
)
EMAIL_TIMEOUT = _get_int_setting("ARCAMITTE_EMAIL_TIMEOUT", fallback=5)
ARCAMITTE_ASYNC_EMAIL = _get_bool_setting("ARCAMITTE_ASYNC_EMAIL", fallback=True)
ARCAMITTE_EMAIL_MAX_WORKERS = _get_int_setting(
    "ARCAMITTE_EMAIL_MAX_WORKERS", fallback=8
)
ARCAMITTE_WEB_REQUEST_LIMIT_PER_MINUTE = _get_int_setting(
    "ARCAMITTE_WEB_REQUEST_LIMIT_PER_MINUTE",
    fallback=15,
)
ARCAMITTE_OTP_EMAIL_LIMIT_PER_MINUTE = _get_int_setting(
    "ARCAMITTE_OTP_EMAIL_LIMIT_PER_MINUTE",
    fallback=5,
)
ARCAMITTE_OTP_EMAIL_HOURLY_LIMIT = _get_int_setting(
    "ARCAMITTE_OTP_EMAIL_HOURLY_LIMIT",
    fallback=10,
)

# Validación fail-secure de todos los invariantes obligatorios en producción (DEBUG=False)
validate_production_settings(
    debug=DEBUG,
    secret_key=SECRET_KEY,
    allowed_hosts=ALLOWED_HOSTS,
    fernet_keys=ARCAMITTE_FERNET_KEYS,
    base_url=ARCAMITTE_BASE_URL,
    rfc3161_enabled=ARCAMITTE_RFC3161_ENABLED,
    rfc3161_ca_bundle=ARCAMITTE_RFC3161_CA_BUNDLE,
    email_backend=EMAIL_BACKEND,
    email_use_tls=EMAIL_USE_TLS,
    email_use_ssl=EMAIL_USE_SSL,
    allow_insecure_smtp=ARCAMITTE_ALLOW_INSECURE_SMTP,
    storage_backend=ARCAMITTE_STORAGE_BACKEND,
    s3_endpoint_url=_get_setting("ARCAMITTE_S3_ENDPOINT_URL", fallback=""),
    clamav_enabled=ARCAMITTE_CLAMAV_ENABLED,
    clamav_fail_open=ARCAMITTE_CLAMAV_FAIL_OPEN,
    siem_webhook_url=ARCAMITTE_SIEM_WEBHOOK_URL,
    enforce_session_mfa=ARCAMITTE_ENFORCE_SESSION_MFA,
    mfa_required_for_staff=ARCAMITTE_MFA_REQUIRED_FOR_STAFF,
)

# Caché compartida multi-worker (Redis recomendado en producción; LocMemCache para dev/tests)
ARCAMITTE_CACHE_BACKEND = _get_setting(
    "ARCAMITTE_CACHE_BACKEND", fallback="locmem"
).lower()
ARCAMITTE_REDIS_URL = _get_setting("ARCAMITTE_REDIS_URL", fallback="")
ARCAMITTE_CACHE_KEY_PREFIX = _get_setting(
    "ARCAMITTE_CACHE_KEY_PREFIX", fallback="arcamitte"
)
CACHES = build_cache_config(
    backend=ARCAMITTE_CACHE_BACKEND,
    redis_url=ARCAMITTE_REDIS_URL,
    key_prefix=ARCAMITTE_CACHE_KEY_PREFIX,
    debug=DEBUG,
)

# Configuración DRF genérica con soporte para tokens de alta seguridad y OpenAPI 3
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "arcamitte.authentication.APITokenAuthentication",
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon": _get_setting("ARCAMITTE_API_ANON_RATE", fallback="100/minute"),
        "access_request": _get_setting(
            "ARCAMITTE_API_ACCESS_REQUEST_RATE", fallback="15/minute"
        ),
        "access_consume": _get_setting(
            "ARCAMITTE_API_ACCESS_CONSUME_RATE", fallback="30/minute"
        ),
    },
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "EXCEPTION_HANDLER": "arcamitte.exceptions.custom_exception_handler",
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 25,
}

SPECTACULAR_SETTINGS = {
    "TITLE": "Arcamitte Cryptographic Microservice API",
    "DESCRIPTION": (
        "Plataforma Autónoma de Custodia Criptográfica y Trámite Confidencial. "
        "Autenticación M2M mediante cabecera 'X-API-Key: arca_live_...' o 'Authorization: Bearer arca_live_...'."
    ),
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "SERVE_PERMISSIONS": ["rest_framework.permissions.IsAuthenticated"],
    "COMPONENT_SPLIT_REQUEST": True,
    "SECURITY": [
        {"ApiKeyAuth": []},
        {"BearerAuth": []},
    ],
    "APPEND_COMPONENTS": {
        "securitySchemes": {
            "ApiKeyAuth": {
                "type": "apiKey",
                "in": "header",
                "name": "X-API-Key",
                "description": "Token de microservicio Arcamitte (arca_live_...)",
            },
            "BearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "arca_live_",
                "description": "Token Bearer Arcamitte (arca_live_...)",
            },
        }
    },
}

# Redirecciones de Autenticación para el Dashboard
LOGIN_URL = "dashboard:login"
LOGIN_REDIRECT_URL = "dashboard:home"
LOGOUT_REDIRECT_URL = "dashboard:login"

# ==============================================================================
# LOGGING ESTRUCTURADO TWELVE-FACTOR (stdout/stderr) PARA SIEM / CONTENEDORES
# ==============================================================================
ARCAMITTE_LOG_LEVEL = _get_setting("ARCAMITTE_LOG_LEVEL", fallback="INFO").upper()
ARCAMITTE_LOG_FORMAT = _get_setting(
    "ARCAMITTE_LOG_FORMAT", fallback="text" if DEBUG else "json"
).lower()

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "arcamitte": {
            "format": "%(asctime)s %(levelname)s [%(name)s] %(message)s",
            "datefmt": "%Y-%m-%dT%H:%M:%S%z",
        },
        "arcamitte_json": {
            "()": "arcamitte.utils.ArcamitteJSONLogFormatter",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "arcamitte_json" if ARCAMITTE_LOG_FORMAT == "json" else "arcamitte",
        },
    },
    "loggers": {
        "arcamitte": {
            "handlers": ["console"],
            "level": ARCAMITTE_LOG_LEVEL,
            "propagate": False,
        },
        "django.security": {
            "handlers": ["console"],
            "level": "WARNING",
            "propagate": False,
        },
        "django.request": {
            "handlers": ["console"],
            "level": "WARNING",
            "propagate": False,
        },
    },
}
