from __future__ import annotations

from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured
from django.test import Client, SimpleTestCase

from arcamitte.services import get_email_executor, shutdown_email_executor
from config.settings import (
    build_cache_config,
    resolve_fernet_keys,
    validate_production_settings,
)


class Phase3ConfigHeadersAndExecutorTestCase(SimpleTestCase):
    """Pruebas de hardening de configuración fail-secure, caché Redis, cabeceras HTTP y executor."""

    # ------------------------------------------------------------------
    # 1. Validación fail-secure de claves Fernet (sin fallback aleatorio)
    # ------------------------------------------------------------------
    def test_resolve_fernet_keys_rejects_missing_and_placeholder_without_ephemeral_flag(self) -> None:
        placeholder = "cambiame-cambiame-cambiame-cambiame-cambiame="
        with self.assertRaises(ImproperlyConfigured):
            resolve_fernet_keys(placeholder, "", debug=False, allow_ephemeral=False)

        with self.assertRaises(ImproperlyConfigured):
            resolve_fernet_keys("", "", debug=False, allow_ephemeral=True)

        with self.assertRaises(ImproperlyConfigured):
            resolve_fernet_keys(placeholder, "", debug=True, allow_ephemeral=False)

        with self.assertRaises(ImproperlyConfigured):
            resolve_fernet_keys("clave-invalida", "", debug=True, allow_ephemeral=True)

        valid_key = Fernet.generate_key().decode("utf-8")
        self.assertEqual(resolve_fernet_keys(valid_key, "", debug=False), [valid_key])

    # ------------------------------------------------------------------
    # 2. Validación fail-secure de parámetros de producción (DEBUG=False)
    # ------------------------------------------------------------------
    def test_validate_production_settings_enforces_all_invariants(self) -> None:
        valid_secret = "S3cur3-Pr0duct10n-S3cr3t-K3y-Arcamitte-2026-Valid!"
        valid_fernet = [Fernet.generate_key().decode("utf-8")]
        valid_hosts = ["vault.corp.example"]
        valid_url = "https://vault.corp.example"

        # Configuración válida no lanza excepción
        validate_production_settings(
            debug=False,
            secret_key=valid_secret,
            allowed_hosts=valid_hosts,
            fernet_keys=valid_fernet,
            base_url=valid_url,
        )

        # SECRET_KEY inseguro o corto
        for bad_secret in ("", "corto", "django-insecure-12345678901234567890123456789012"):
            with self.assertRaises(ImproperlyConfigured):
                validate_production_settings(False, bad_secret, valid_hosts, valid_fernet, valid_url)

        # ALLOWED_HOSTS vacío o con wildcard '*'
        for bad_hosts in ([], ["*"], ["vault.corp.example", "*"]):
            with self.assertRaises(ImproperlyConfigured):
                validate_production_settings(False, valid_secret, bad_hosts, valid_fernet, valid_url)

        # ARCAMITTE_FERNET_KEYS vacía
        with self.assertRaises(ImproperlyConfigured):
            validate_production_settings(False, valid_secret, valid_hosts, [], valid_url)

        # ARCAMITTE_BASE_URL sin https:// o apuntando a localhost
        for bad_url in ("", "http://vault.corp.example", "https://127.0.0.1:8000", "https://localhost"):
            with self.assertRaises(ImproperlyConfigured):
                validate_production_settings(False, valid_secret, valid_hosts, valid_fernet, bad_url)

    # ------------------------------------------------------------------
    # 3. Configuración multi-worker Redis vs LocMemCache
    # ------------------------------------------------------------------
    def test_build_cache_config_redis_and_locmem(self) -> None:
        redis_cfg = build_cache_config(
            backend="redis",
            redis_url="redis://:secret@redis:6379/1",
            key_prefix="arca_prod",
            debug=False,
        )
        self.assertEqual(
            redis_cfg["default"]["BACKEND"],
            "django.core.cache.backends.redis.RedisCache",
        )
        self.assertEqual(redis_cfg["default"]["LOCATION"], "redis://:secret@redis:6379/1")
        self.assertEqual(redis_cfg["default"]["KEY_PREFIX"], "arca_prod")

        with self.assertRaises(ImproperlyConfigured):
            build_cache_config(backend="redis", redis_url="", debug=False)

        with self.assertRaises(ImproperlyConfigured):
            build_cache_config(backend="memcached_unsupported", redis_url="", debug=False)

        locmem_cfg = build_cache_config(backend="locmem", redis_url="", debug=True)
        self.assertEqual(
            locmem_cfg["default"]["BACKEND"],
            "django.core.cache.backends.locmem.LocMemCache",
        )

    # ------------------------------------------------------------------
    # 4. Cabeceras HTTP de seguridad (SecurityHeadersMiddleware)
    # ------------------------------------------------------------------
    def test_security_headers_middleware_injects_csp_and_permissions_policy(self) -> None:
        client = Client()
        resp = client.get("/arcamitte/solicitar/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Content-Security-Policy", resp)
        self.assertIn("frame-ancestors 'none'", resp["Content-Security-Policy"])
        self.assertIn("object-src 'none'", resp["Content-Security-Policy"])
        self.assertIn("Permissions-Policy", resp)
        self.assertIn("camera=()", resp["Permissions-Policy"])
        self.assertEqual(resp["X-Permitted-Cross-Domain-Policies"], "none")
        self.assertEqual(resp["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertEqual(resp["X-Frame-Options"], "DENY")

    # ------------------------------------------------------------------
    # 5. Executor de email thread-safe con apagado graceful
    # ------------------------------------------------------------------
    def test_email_executor_shutdown_and_reinit(self) -> None:
        executor_1 = get_email_executor()
        self.assertIs(executor_1, get_email_executor())

        future = executor_1.submit(lambda x: x * 2, 21)
        self.assertEqual(future.result(timeout=5), 42)

        shutdown_email_executor(wait=True)

        # Tras apagar limpiamente, una nueva llamada crea una instancia operativa nueva
        executor_2 = get_email_executor()
        self.assertIsNot(executor_1, executor_2)
        self.assertEqual(executor_2.submit(lambda: "ok").result(timeout=5), "ok")
        shutdown_email_executor(wait=True)
