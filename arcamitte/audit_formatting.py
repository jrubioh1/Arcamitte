"""
Formateo legible para humanos de los detalles de auditoría (DocumentAccessLog.details).

Convierte cargas estructuradas JSON almacenadas en auditoría en pares clave-valor
traducidos y limpios para las vistas web y de analítica, sin mostrar nunca JSON crudo
al usuario final.
"""

from __future__ import annotations

import json
import re
from typing import Any

from django.utils.translation import gettext as _

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_FIELD_LABELS: dict[str, str] = {
    "filename": "Archivo",
    "original_filename": "Archivo",
    "doc_hash": "Huella SHA-256",
    "file_hash": "Huella SHA-256",
    "classification": "Clasificación",
    "burn_policy": "Política",
    "recipients_count": "Destinatarios",
    "metadata_stripped": "Metadatos limpiados",
    "threat_name": "Amenaza detectada",
    "scanner": "Motor antivirus",
    "tsa_url": "Autoridad TSA",
    "reason": "Motivo",
    "motivo": "Motivo",
    "evento": "Evento",
    "event": "Evento",
    "operador": "Operador",
    "operator": "Operador",
    "actor": "Actor",
    "usuario": "Usuario",
    "username": "Usuario",
    "email": "Correo",
    "scopes": "Permisos",
    "token_prefix": "Token",
    "token_name": "Nombre del token",
    "prefix": "Prefijo",
    "ip": "IP",
    "old_ip": "IP anterior",
    "new_ip": "IP nueva",
    "expected_ip": "IP registrada",
    "actual_ip": "IP detectada",
    "ip_origen": "IP origen",
    "ip_registrada": "IP registrada",
    "ip_actual": "IP detectada",
    "ip_nueva": "IP nueva",
    "idle_seconds": "Tiempo inactivo",
    "max_idle_seconds": "Límite de inactividad",
    "timeout_seconds": "Límite de inactividad",
    "uo": "Unidad Organizativa",
    "uo_alias": "Unidad Organizativa",
    "origin_uo": "UO emisora",
    "target_uo": "UO receptora",
    "role": "Rol",
    "rol": "Rol",
    "status": "Estado",
    "path": "Ruta",
    "method": "Método",
    "http_status": "Código HTTP",
    "status_code": "Código HTTP",
    "remaining_attempts": "Intentos restantes",
    "failed_attempts": "Intentos fallidos",
    "locked_minutes": "Bloqueo (min)",
    "expires_at": "Caducidad",
    "created_count": "Creados",
    "updated_count": "Actualizados",
    "total": "Total",
    "size": "Tamaño",
    "file_size": "Tamaño",
    "receipt_id": "Recibo",
}

_VALUE_LABELS: dict[str, str] = {
    "FIRST_ACCESS": "Primer acceso",
    "ALL_RECIPIENTS": "Todos los destinatarios",
    "PUBLICO": "Público",
    "USO_INTERNO": "Uso interno",
    "CONFIDENCIAL": "Confidencial",
    "RESTRINGIDO": "Restringido",
    "OPERATOR": "Operador",
    "AUDITOR": "Auditor",
    "ADMIN": "Administrador de UO",
    "2fa_reseteado_administrativamente": "Restablecimiento administrativo de 2FA",
    "2fa_activado": "Activación de 2FA",
    "2fa_desactivado": "Desactivación de 2FA",
    "codigos_rescate_regenerados": "Regeneración de códigos de rescate",
    "init_admin_ejecutado": "Inicialización de administrador maestro",
    "token_expired": "Token caducado",
    "token_revoked": "Token revocado",
    "token_invalid": "Token inválido",
    "token_orphan": "Token sin ámbito ni emisor válido",
    "ip_not_allowed": "IP fuera de la lista autorizada",
    "missing_scope": "Permiso (scope) insuficiente",
    "rate_limit_exceeded": "Límite de peticiones excedido",
    "account_expired": "Cuenta caducada",
    "idle_timeout": "Sesión expirada por inactividad",
}


def _humanize_key(key: str) -> str:
    normalized = str(key).strip().lower()
    if normalized in _FIELD_LABELS:
        return _(_FIELD_LABELS[normalized])
    pretty = normalized.replace("_", " ").strip()
    return pretty[:1].upper() + pretty[1:] if pretty else str(key)


def _humanize_value(key: str, value: Any) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return _("Sí") if value else _("No")
    if isinstance(value, (list, tuple)):
        parts = [_humanize_value(key, item) for item in value]
        return ", ".join(p for p in parts if p)
    if isinstance(value, dict):
        nested = [
            f"{_humanize_key(k)}: {_humanize_value(k, v)}"
            for k, v in value.items()
            if v not in (None, "")
        ]
        return "; ".join(nested)

    text = str(value).strip()
    if text in _VALUE_LABELS:
        return _(_VALUE_LABELS[text])

    key_lower = key.strip().lower()
    if key_lower in ("idle_seconds", "max_idle_seconds", "timeout_seconds") and text.isdigit():
        return f"{text} s"
    if _HEX64_RE.match(text):
        return f"{text[:12]}…"
    return text


def parse_audit_details(
    raw_details: Any,
    *,
    hide_doc_hash: bool = False,
) -> dict[str, Any]:
    """
    Analiza DocumentAccessLog.details y retorna:
    - {'is_structured': True, 'items': [{'label': ..., 'value': ...}, ...]} si es JSON dict.
    - {'is_structured': False, 'text': '...'} si es texto libre.
    """
    if raw_details is None:
        return {"is_structured": False, "text": ""}

    parsed: Any = None
    if isinstance(raw_details, dict):
        parsed = raw_details
    elif isinstance(raw_details, str):
        stripped = raw_details.strip()
        if not stripped:
            return {"is_structured": False, "text": ""}
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                candidate = json.loads(stripped)
                if isinstance(candidate, dict):
                    parsed = candidate
            except (ValueError, TypeError):
                parsed = None
        if parsed is None:
            return {"is_structured": False, "text": stripped}
    else:
        return {"is_structured": False, "text": str(raw_details).strip()}

    items: list[dict[str, str]] = []
    for key, val in parsed.items():
        key_lower = str(key).strip().lower()
        if hide_doc_hash and key_lower in ("doc_hash", "file_hash"):
            continue
        formatted_val = _humanize_value(str(key), val)
        if not formatted_val:
            continue
        items.append({"label": _humanize_key(str(key)), "value": formatted_val})

    if not items:
        return {"is_structured": False, "text": ""}
    return {"is_structured": True, "items": items}


def format_audit_details_text(
    raw_details: Any,
    *,
    hide_doc_hash: bool = False,
) -> str:
    """Convierte DocumentAccessLog.details a una cadena legible sin sintaxis JSON."""
    parsed = parse_audit_details(raw_details, hide_doc_hash=hide_doc_hash)
    if parsed["is_structured"]:
        return " · ".join(f"{item['label']}: {item['value']}" for item in parsed["items"])
    return str(parsed["text"])
