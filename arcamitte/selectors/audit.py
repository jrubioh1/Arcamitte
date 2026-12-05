from __future__ import annotations

from django.contrib.auth.models import AbstractBaseUser, AnonymousUser
from django.db import models

from arcamitte.models import DocumentAccessLog, EncryptedDocument, OrganizationalUnit
from arcamitte.permissions import is_global_admin

UserLike = AbstractBaseUser | AnonymousUser | None


def get_scoped_audit_logs_for_user(
    user: UserLike,
) -> models.QuerySet[DocumentAccessLog]:
    """Retorna los registros de auditoría visibles para el usuario con relaciones precargadas."""
    if user is None or not user.is_authenticated:
        return DocumentAccessLog.objects.none()

    base_qs = DocumentAccessLog.objects.select_related(
        "document", "origin_uo", "target_uo"
    )
    if is_global_admin(user):
        return base_qs.all()

    user_uos = OrganizationalUnit.objects.filter(  # type: ignore[misc]
        memberships__user=user,
        memberships__is_active=True,
        is_active=True,
    ).distinct()
    return base_qs.filter(
        models.Q(origin_uo__in=user_uos)
        | models.Q(target_uo__in=user_uos)
        | models.Q(document__uploaded_by=user)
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
