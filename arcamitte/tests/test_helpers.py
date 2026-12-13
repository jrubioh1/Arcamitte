from __future__ import annotations

import re

from django.contrib import admin
from django.core import mail
from django.urls import path

from config.urls import urlpatterns as _base_urlpatterns

# URLconf auxiliar usada exclusivamente en tests defensivos de arcamitte/admin.py
# cuando se simula ARCAMITTE_ENABLE_DJANGO_ADMIN=True.
urlpatterns = [path("admin/", admin.site.urls), *_base_urlpatterns]


def extract_latest_otp() -> str:
    """Extrae el código OTP de 6 dígitos del último correo despachado en mail.outbox."""
    assert mail.outbox, "No se encontró ningún correo en mail.outbox"
    body = mail.outbox[-1].body
    match = re.search(r"\b(\d{6})\b", body)
    assert match is not None, (
        f"No se encontró un código OTP de 6 dígitos en el correo: {body[:200]}"
    )
    return match.group(1)
