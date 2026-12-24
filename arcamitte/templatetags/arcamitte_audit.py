"""Etiquetas y filtros de plantilla para mostrar detalles de auditoría legibles."""

from __future__ import annotations

from typing import Any

from django import template

from arcamitte.audit_formatting import format_audit_details_text, parse_audit_details

register = template.Library()


@register.filter(name="audit_details_text")
def audit_details_text(value: Any) -> str:
    """Formatea detalles de auditoría (texto o JSON) como frase legible en claro."""
    return format_audit_details_text(value)


@register.inclusion_tag("arcamitte/includes/audit_details.html")
def render_audit_details(raw_details: Any, hide_doc_hash: bool = False) -> dict[str, Any]:
    """Renderiza detalles estructurados de auditoría como etiquetas legibles."""
    return parse_audit_details(raw_details, hide_doc_hash=hide_doc_hash)
