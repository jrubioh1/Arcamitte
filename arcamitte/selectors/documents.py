from __future__ import annotations

from typing import Optional

from django.contrib.auth.models import AbstractBaseUser, AnonymousUser
from django.db import models
from django.http import HttpRequest
from django.utils import timezone

from arcamitte.models import APIToken, EncryptedDocument, OrganizationalUnit
from arcamitte.permissions import is_global_admin, is_global_auditor

UserLike = AbstractBaseUser | AnonymousUser | None


def _base_document_queryset() -> models.QuerySet[EncryptedDocument]:
    return EncryptedDocument.objects.select_related(
        "origin_uo", "target_uo", "uploaded_by"
    )


def get_scoped_documents_for_request(
    request: HttpRequest,
) -> models.QuerySet[EncryptedDocument]:
    """
    Retorna el QuerySet de documentos confidenciales accesible para la petición dada,
    aplicando el principio de Menor Privilegio y evitando consultas N+1.
    """
    token = getattr(request, "auth", None)
    if isinstance(token, APIToken) and token.is_valid():
        if token.uo:
            return (
                _base_document_queryset()
                .filter(models.Q(origin_uo=token.uo) | models.Q(target_uo=token.uo))
                .distinct()
            )
        if token.created_by and token.created_by.is_active and is_global_admin(token.created_by):
            return _base_document_queryset().all()
        if token.created_by and token.created_by.is_active:
            return _base_document_queryset().filter(
                origin_uo__isnull=True, uploaded_by=token.created_by
            )
        return EncryptedDocument.objects.none()

    user: UserLike = getattr(request, "user", None)
    if user is not None and user.is_authenticated and getattr(user, "is_active", False):
        if is_global_admin(user) or is_global_auditor(user):
            return _base_document_queryset().all()

        user_uos = OrganizationalUnit.objects.filter(  # type: ignore[misc]
            memberships__user=user,
            memberships__is_active=True,
            is_active=True,
        ).distinct()
        return (
            _base_document_queryset()
            .filter(
                models.Q(origin_uo__in=user_uos)
                | models.Q(target_uo__in=user_uos)
                | models.Q(origin_uo__isnull=True, uploaded_by=user)
            )
            .distinct()
        )

    return EncryptedDocument.objects.none()


def get_active_documents_for_user(
    user: UserLike,
) -> models.QuerySet[EncryptedDocument]:
    """Retorna documentos no consumidos ni caducados accesibles para un usuario."""
    if user is None or not user.is_authenticated:
        return EncryptedDocument.objects.none()

    now = timezone.now()
    qs = _base_document_queryset().filter(is_consumed=False).filter(
        models.Q(expires_at__gt=now) | models.Q(expires_at__isnull=True)
    )
    if is_global_admin(user) or is_global_auditor(user):
        return qs

    user_uos = OrganizationalUnit.objects.filter(  # type: ignore[misc]
        memberships__user=user,
        memberships__is_active=True,
        is_active=True,
    ).distinct()
    return qs.filter(
        models.Q(origin_uo__in=user_uos)
        | models.Q(target_uo__in=user_uos)
        | models.Q(origin_uo__isnull=True, uploaded_by=user)
    ).distinct()


def get_document_by_hash_for_user(
    user: UserLike, file_hash: str
) -> Optional[EncryptedDocument]:
    """Busca un documento por SHA-256 estrictamente dentro del perímetro del usuario."""
    clean_hash = (file_hash or "").strip().lower()
    if not clean_hash or user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return None

    qs = _base_document_queryset().filter(file_hash=clean_hash)
    if is_global_admin(user) or is_global_auditor(user):
        return qs.first()

    user_uos = OrganizationalUnit.objects.filter(  # type: ignore[misc]
        memberships__user=user,
        memberships__is_active=True,
        is_active=True,
    ).distinct()
    return qs.filter(
        models.Q(origin_uo__in=user_uos)
        | models.Q(target_uo__in=user_uos)
        | models.Q(origin_uo__isnull=True, uploaded_by=user)
    ).first()
