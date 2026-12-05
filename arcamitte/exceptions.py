"""
Manejador homogéneo de excepciones para la API REST v1 (DRF).
Alineado con la guía oficial de DRF (exceptions.md) y OWASP API Security:
- Preserva los campos estándar de DRF ('detail' y errores por campo).
- Añade de forma uniforme 'status_code' y 'error_code' para clientes M2M.
- Nunca expone trazas internas ni detalles sensibles de infraestructura.
"""

from __future__ import annotations

from typing import Any

from rest_framework.exceptions import APIException
from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_exception_handler


def _resolve_error_code(exc: Exception, status_code: int) -> str:
    if isinstance(exc, APIException):
        codes = exc.get_codes()
        if isinstance(codes, str) and codes:
            return codes
        if isinstance(codes, (dict, list)):
            return "validation_error" if status_code == 400 else "api_error"
    return f"http_{status_code}"


def custom_exception_handler(
    exc: Exception, context: dict[str, Any]
) -> Response | None:
    """Enriquece las respuestas de error DRF con status_code y error_code homogéneos."""
    response = drf_exception_handler(exc, context)
    if response is None:
        return None

    error_code = _resolve_error_code(exc, response.status_code)
    if isinstance(response.data, dict):
        response.data.setdefault("status_code", response.status_code)
        response.data.setdefault("error_code", error_code)
    else:
        response.data = {
            "detail": response.data,
            "status_code": response.status_code,
            "error_code": error_code,
        }
    return response
