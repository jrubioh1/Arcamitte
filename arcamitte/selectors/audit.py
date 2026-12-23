from __future__ import annotations

from django.contrib.auth.models import AbstractBaseUser, AnonymousUser
from django.db import models

from arcamitte.models import (
    DocumentAccessLog,
    EncryptedDocument,
    OrganizationalUnit,
    UserUOMembership,
)
from arcamitte.permissions import is_global_admin, is_global_auditor

UserLike = AbstractBaseUser | AnonymousUser | None


def get_scoped_audit_logs_for_user(
    user: UserLike,
) -> models.QuerySet[DocumentAccessLog]:
    """
    Retorna los registros de auditoría visibles para el usuario con relaciones precargadas.
    Solo Global Admins y roles ADMIN/AUDITOR de UO acceden a trazas de auditoría de UO.
    """
    if user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return DocumentAccessLog.objects.none()

    base_qs = DocumentAccessLog.objects.select_related(
        "document", "origin_uo", "target_uo"
    )
    if is_global_admin(user) or is_global_auditor(user):
        return base_qs.all()

    audited_uos = OrganizationalUnit.objects.filter(  # type: ignore[misc]
        memberships__user=user,
        memberships__is_active=True,
        memberships__role__in=[
            UserUOMembership.Role.ADMIN,
            UserUOMembership.Role.AUDITOR,
        ],
        is_active=True,
    ).distinct()
    if not audited_uos.exists():
        return DocumentAccessLog.objects.none()

    return base_qs.filter(
        models.Q(origin_uo__in=audited_uos)
        | models.Q(target_uo__in=audited_uos)
        | models.Q(document__origin_uo__in=audited_uos)
        | models.Q(document__target_uo__in=audited_uos)
    ).distinct()


def get_recent_audit_logs_for_document(
    document: EncryptedDocument, limit: int = 50
) -> models.QuerySet[DocumentAccessLog]:
    """Retorna los últimos registros de auditoría de un documento sin queries N+1."""
    safe_limit = max(1, min(limit, 500))
    return (
        DocumentAccessLog.objects.filter(document=document)
        .select_related("origin_uo", "target_uo")
        .order_by("-created_at")[:safe_limit]
    )
