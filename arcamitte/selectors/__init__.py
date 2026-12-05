"""
Capa de Selectors de Arcamitte (consultas de lectura optimizadas anti-N+1).
Separa las lecturas y proyecciones de QuerySet de la lógica de mutación en services.
"""

from __future__ import annotations

from arcamitte.selectors.audit import (
    get_recent_audit_logs_for_document,
    get_scoped_audit_logs_for_user,
)
from arcamitte.selectors.documents import (
    get_active_documents_for_user,
    get_document_by_hash_for_user,
    get_scoped_documents_for_request,
)
from arcamitte.selectors.uos import (
    get_active_uos,
    get_uo_recipient_emails,
    get_user_active_uos,
)

__all__ = [
    "get_active_documents_for_user",
    "get_active_uos",
    "get_document_by_hash_for_user",
    "get_recent_audit_logs_for_document",
    "get_scoped_audit_logs_for_user",
    "get_scoped_documents_for_request",
    "get_uo_recipient_emails",
    "get_user_active_uos",
]
