from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from django.contrib.auth.models import AbstractBaseUser, AnonymousUser
from rest_framework import permissions
from rest_framework.request import Request
from rest_framework.views import APIView

from arcamitte.models import APIToken, UserUOMembership

if TYPE_CHECKING:
    from arcamitte.models import EncryptedDocument, OrganizationalUnit

UserLike = AbstractBaseUser | AnonymousUser | None


def is_global_admin(user: UserLike) -> bool:
    """
    Comprueba si el usuario tiene el rol de Administrador Global de Seguridad de Arcamitte.
    Evaluado exclusivamente sobre el perfil institucional (UserProfile.is_global_admin)
    y exigiendo que la cuenta permanezca activa (is_active=True).
    """
    if user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return False
    profile = getattr(user, "arcamitte_profile", None)
    return bool(profile and getattr(profile, "is_global_admin", False))


def is_global_auditor(user: UserLike) -> bool:
    """
    Comprueba si el usuario ostenta el rol segregado de Auditor Global de Seguridad
    (solo lectura/verificación forense global, sin permisos de escritura ni administración, ENS op.acc.3).
    """
    if user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return False
    profile = getattr(user, "arcamitte_profile", None)
    return bool(profile and getattr(profile, "is_global_auditor", False))


def can_upload_to_uo(user: UserLike, uo: Optional[OrganizationalUnit] = None) -> bool:
    """
    Segregación de funciones (ENS op.acc.3):
    - El Auditor Global (sin rol operativo) NO puede emitir/subir documentos.
    - En una UO específica, un usuario cuyo único rol activo es AUDITOR (solo lectura/inspección)
      NO puede subir/cifrar nuevos documentos; se requiere rol OPERATOR, ADMIN o Global Admin.
    """
    if user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return False
    if is_global_admin(user):
        return True
    if is_global_auditor(user) and uo is None:
        return False
    if uo is not None:
        return UserUOMembership.objects.filter(  # type: ignore[misc]
            user=user,
            uo=uo,
            is_active=True,
            uo__is_active=True,
            role__in=[UserUOMembership.Role.OPERATOR, UserUOMembership.Role.ADMIN],
        ).exists()
    # Sin UO explícita: permitir a usuarios operativos o usuarios sin membresías (modo personal),
    # pero denegar a usuarios cuyo rol exclusivo en toda la plataforma es AUDITOR.
    active_memberships = UserUOMembership.objects.filter(  # type: ignore[misc]
        user=user, is_active=True, uo__is_active=True
    )
    if not active_memberships.exists():
        return not is_global_auditor(user)
    return active_memberships.filter(
        role__in=[UserUOMembership.Role.OPERATOR, UserUOMembership.Role.ADMIN]
    ).exists()


def can_view_audit_logs(user: UserLike) -> bool:
    """Determina si el usuario puede consultar registros de auditoría (Admin Global, Auditor Global, Admin UO o Auditor UO)."""
    if user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return False
    if is_global_admin(user) or is_global_auditor(user):
        return True
    return UserUOMembership.objects.filter(  # type: ignore[misc]
        user=user,
        is_active=True,
        uo__is_active=True,
        role__in=[UserUOMembership.Role.ADMIN, UserUOMembership.Role.AUDITOR],
    ).exists()


def can_verify_audit_chain(user: UserLike) -> bool:
    """Permite la verificación forense global de la cadena de auditoría solo a Admin Global o Auditor Global (ENS op.acc.3 / aislamiento multi-tenant)."""
    return is_global_admin(user) or is_global_auditor(user)


def _has_uo_role(
    user: UserLike, role: str, uo: Optional[OrganizationalUnit] = None
) -> bool:
    if user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return False
    if is_global_admin(user):
        return True
    qs = UserUOMembership.objects.filter(  # type: ignore[misc]
        user=user, is_active=True, uo__is_active=True, role=role
    )
    if uo is not None:
        qs = qs.filter(uo=uo)
    return qs.exists()


def is_uo_admin(user: UserLike, uo: Optional[OrganizationalUnit] = None) -> bool:
    """Comprueba si el usuario es Administrador de una UO específica o de alguna UO activa."""
    return _has_uo_role(user, UserUOMembership.Role.ADMIN, uo)


def is_uo_auditor(user: UserLike, uo: Optional[OrganizationalUnit] = None) -> bool:
    """Comprueba si el usuario es Auditor de una UO específica o de alguna UO activa."""
    return _has_uo_role(user, UserUOMembership.Role.AUDITOR, uo)


def is_uo_operator(user: UserLike, uo: Optional[OrganizationalUnit] = None) -> bool:
    """Comprueba si el usuario es Operador de una UO específica o de alguna UO activa."""
    return _has_uo_role(user, UserUOMembership.Role.OPERATOR, uo)


def can_manage_security_perimeter(user: UserLike) -> bool:
    """Determina si el usuario puede administrar el perímetro de seguridad (SOC, IPs, 2FA global)."""
    return is_global_admin(user)


def can_manage_api_tokens(user: UserLike) -> bool:
    """Determina si el usuario puede crear, consultar y revocar API tokens M2M."""
    return is_global_admin(user)


def can_manage_uo_members(
    user: UserLike, uo: Optional[OrganizationalUnit]
) -> bool:
    """Determina si el usuario puede administrar miembros dentro de una UO."""
    return is_global_admin(user) or is_uo_admin(user, uo)


def can_view_document(user: UserLike, document: EncryptedDocument) -> bool:
    """Fuente única de verdad: determina si el usuario puede consultar un asiento documental."""
    if user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return False
    if is_global_admin(user) or is_global_auditor(user):
        return True
    if (
        document.origin_uo_id is None
        and document.uploaded_by_id
        and document.uploaded_by_id == getattr(user, "id", None)
    ):
        return True
    uo_ids = [uid for uid in (document.origin_uo_id, document.target_uo_id) if uid is not None]
    if not uo_ids:
        return False
    return UserUOMembership.objects.filter(  # type: ignore[misc]
        user=user, uo_id__in=uo_ids, is_active=True, uo__is_active=True
    ).exists()


def can_burn_download(user: UserLike, document: EncryptedDocument) -> bool:
    """Determina si el usuario puede descargar y clausurar destructivamente un asiento."""
    if user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return False
    if is_global_admin(user):
        return True
    origin_uo = document.origin_uo
    if origin_uo is not None:
        return is_uo_admin(user, origin_uo)
    if document.target_uo is not None:
        return False
    return bool(
        document.uploaded_by_id and document.uploaded_by_id == getattr(user, "id", None)
    )


def can_terminate_document(user: UserLike, document: EncryptedDocument) -> bool:
    """Determina si el usuario puede revocar/finalizar manualmente un asiento documental."""
    return can_burn_download(user, document)


def can_audit_download(user: UserLike, document: EncryptedDocument) -> bool:
    """Determina si el usuario puede realizar descargas de auditoría administrativa preservada."""
    if user is None or not user.is_authenticated or not getattr(user, "is_active", False):
        return False
    if is_global_admin(user) or is_global_auditor(user):
        return True
    uo_ids = [uid for uid in (document.origin_uo_id, document.target_uo_id) if uid is not None]
    if uo_ids:
        if UserUOMembership.objects.filter(  # type: ignore[misc]
            user=user,
            uo_id__in=uo_ids,
            is_active=True,
            uo__is_active=True,
            role__in=[UserUOMembership.Role.ADMIN, UserUOMembership.Role.AUDITOR],
        ).exists():
            return True
    if document.origin_uo_id is None:
        return bool(
            document.uploaded_by_id
            and document.uploaded_by_id == getattr(user, "id", None)
        )
    return False


class IsAuthenticatedOrToken(permissions.BasePermission):
    """
    Permite el acceso si el usuario está autenticado en sesión o si la petición
    ha sido autenticada con un APIToken válido.
    """

    def has_permission(self, request: Request, view: APIView) -> bool:
        token = request.auth
        if isinstance(token, APIToken) and token.is_valid():
            return True
        return bool(request.user and request.user.is_authenticated)


class HasTokenScope(permissions.BasePermission):
    """
    Permiso granular para verificar que el token de API autenticado dispone
    del scope requerido para la acción.
    """

    required_scope: str = ""

    def __init__(self, required_scope: str = "") -> None:
        if required_scope:
            self.required_scope = required_scope

    def has_permission(self, request: Request, view: APIView) -> bool:
        token = request.auth
        if isinstance(token, APIToken):
            if not token.is_valid():
                return False
            scope = str(getattr(view, "required_scope", self.required_scope) or "")
            if not scope:
                return True
            return token.has_scope(scope)

        # Solo sesiones web interactivas sin APIToken: los administradores globales tienen acceso
        if request.user and request.user.is_authenticated and is_global_admin(request.user):
            return True

        return False


class HasDocumentsCreateScope(HasTokenScope):
    required_scope = "documents:create"


class HasDocumentsReadScope(HasTokenScope):
    required_scope = "documents:read"


class HasUOsReadScope(HasTokenScope):
    required_scope = "uos:read"
