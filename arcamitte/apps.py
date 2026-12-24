from __future__ import annotations

import logging

from django.apps import AppConfig
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from arcamitte.crypto import validate_master_key

logger = logging.getLogger(__name__)


class ArcamitteConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "arcamitte"
    verbose_name = "Arcamitte - Microservicio Autónomo de Custodia Criptográfica"

    def ready(self) -> None:
        """
        Validación obligatoria en el arranque de la aplicación.
        Garantiza que settings.ARCAMITTE_FERNET_KEY esté configurada en el entorno y sea
        una clave maestra simétrica válida de 256 bits (32 bytes codificados en base64 url-safe).
        Si no es válida o falta, lanza ImproperlyConfigured para impedir que Django inicie inseguro.
        """
        master_key = getattr(settings, "ARCAMITTE_FERNET_KEY", None)

        if not master_key:
            raise ImproperlyConfigured(
                "[ARCAMITTE SECURITY CRITICAL] Falta la configuración obligatoria 'ARCAMITTE_FERNET_KEY' en settings.py. "
                "Debe ser una clave simétrica de 32 bytes codificada en base64 url-safe generada con arcamitte.crypto.generate_master_key()."
            )

        try:
            validate_master_key(master_key)
        except Exception as exc:
            raise ImproperlyConfigured(
                f"[ARCAMITTE SECURITY CRITICAL] 'ARCAMITTE_FERNET_KEY' no es una clave maestra válida de 32 bytes base64 url-safe: {exc}"
            ) from exc



