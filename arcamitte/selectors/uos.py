from __future__ import annotations

from typing import Optional

from django.contrib.auth.models import AbstractBaseUser, AnonymousUser
from django.db import models

from arcamitte.models import OrganizationalUnit
from arcamitte.permissions import is_global_admin

UserLike = AbstractBaseUser | AnonymousUser | None


def get_active_uos() -> models.QuerySet[OrganizationalUnit]:
    """Retorna el catálogo ordenado de Unidades Organizativas activas."""
    return OrganizationalUnit.objects.filter(is_active=True).order_by(
        "numeric_code", "name"
    )


def get_user_active_uos(user: UserLike) -> models.QuerySet[OrganizationalUnit]:
    """Retorna las UOs activas donde el usuario posee membresía activa (o todas si es Global Admin)."""
    if user is None or not user.is_authenticated:
        return OrganizationalUnit.objects.none()
    if is_global_admin(user):
        return get_active_uos()
    return (
        OrganizationalUnit.objects.filter(  # type: ignore[misc]
            memberships__user=user,
            memberships__is_active=True,
            is_active=True,
        )
        .distinct()
        .order_by("numeric_code", "name")
    )


def get_uo_recipient_emails(
    uo: Optional[OrganizationalUnit], include_members: bool = True
) -> list[str]:
    """
    Obtiene la lista deduplicada de correos destinatarios de una UO:
    su buzón general oficial y opcionalmente los correos de sus miembros activos.
    """
    if uo is None:
        return []
    emails: list[str] = []
    if uo.email:
        clean_uo_email = uo.email.strip().lower()
        if clean_uo_email not in emails:
            emails.append(clean_uo_email)

    if include_members:
        member_emails = uo.memberships.filter(
            is_active=True, user__is_active=True
        ).values_list("user__email", flat=True)
        for member_email in member_emails:
            if isinstance(member_email, str) and member_email.strip():
                clean_email = member_email.strip().lower()
                if clean_email not in emails:
                    emails.append(clean_email)
    return emails
