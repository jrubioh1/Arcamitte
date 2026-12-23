from __future__ import annotations

import logging
from typing import Any, Optional, Tuple

from django.contrib.auth.models import AnonymousUser
from django.utils.translation import gettext_lazy as _
from rest_framework import authentication, exceptions

from arcamitte.models import APIToken
from arcamitte.utils import get_client_ip, hash_api_token

logger = logging.getLogger(__name__)


class APITokenAuthentication(authentication.BaseAuthentication):
    """
    Autenticación criptográfica de alta seguridad para la API REST de Arcamitte.
    Cumple con NIST SP 800-53 (SC-28) y OWASP API Security (API2:2023):
    Acepta tokens en:
    1. Cabecera 'X-API-Key: arca_live_...'
    2. Cabecera 'Authorization: Bearer arca_live_...'
    3. Cabecera 'Authorization: Api-Key arca_live_...'
    Verifica el token mediante su hash SHA-256 (Zero-Knowledge Server Storage).
    """

    keyword_bearer = "bearer"
    keyword_apikey = "api-key"

    def authenticate(self, request: Any) -> Optional[Tuple[Any, APIToken]]:
        raw_token = self._extract_token(request)
        if not raw_token:
            return None

        clean_token = raw_token.strip()
        if not clean_token.startswith("arca_live_"):
            raise exceptions.AuthenticationFailed(
                _("Formato de token de API inválido. Debe comenzar con 'arca_live_'."),
                code="invalid_token_format",
            )

        # CodeQL [py/weak-cryptographic-hash] API tokens are 256-bit cryptographically secure random entropy (secrets.token_urlsafe).
        token_hash = hash_api_token(clean_token)

        try:
            token = (
                APIToken.objects.select_related("uo", "created_by")
                .filter(hashed_token=token_hash, is_active=True)
                .first()
            )
        except Exception as exc:
            raise exceptions.AuthenticationFailed(_("Error al verificar credenciales."), code="auth_error") from exc

        if not token or not token.is_valid():
            self._audit_denied(
                request=request,
                reason="invalid_or_expired_token",
                token=token,
            )
            raise exceptions.AuthenticationFailed(
                _("Token de API inválido, revocado o expirado."),
                code="invalid_or_expired_token",
            )

        # Comprobación perimetral de IP allowlist (CIDR) del token M2M
        client_ip = get_client_ip(request)
        if not token.is_ip_allowed(client_ip):
            logger.warning(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
                "[ARCAMITTE SECURITY] Petición M2M rechazada: IP %s fuera de la allowlist del token id=%s ('%s').",
                client_ip,
                token.id,
                token.name,
            )
            self._audit_denied(
                request=request,
                reason="ip_not_allowed",
                token=token,
                client_ip=client_ip,
            )
            raise exceptions.PermissionDenied(
                _("Dirección IP de origen no autorizada para este token de API."),
                code="ip_not_allowed",
            )

        # Rechazar tokens cuyo emisor fue desactivado/suspendido (evita persistencia de privilegios globales)
        if token.created_by and not token.created_by.is_active:
            logger.warning(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
                "[ARCAMITTE SECURITY] Petición M2M rechazada: emisor desactivado para token id=%s ('%s').",
                token.id,
                token.name,
            )
            self._audit_denied(
                request=request,
                reason="token_creator_inactive",
                token=token,
                client_ip=client_ip,
            )
            raise exceptions.AuthenticationFailed(
                _("El usuario emisor de este token de API se encuentra desactivado."),
                code="token_creator_inactive",
            )

        # ENS op.acc.2 / op.acc.4: Rechazar tokens globales huérfanos o cuyo emisor perdió is_global_admin,
        # y rechazar tokens de UO cuya UO fue desactivada.
        if token.uo_id is not None and token.uo and not token.uo.is_active:
            self._audit_denied(
                request=request,
                reason="token_uo_inactive",
                token=token,
                client_ip=client_ip,
            )
            raise exceptions.AuthenticationFailed(
                _("La Unidad Organizativa asociada a este token de API se encuentra inactiva."),
                code="token_uo_inactive",
            )

        if token.uo_id is None:
            from arcamitte.permissions import is_global_admin

            if token.created_by is None:
                self._audit_denied(
                    request=request,
                    reason="orphan_global_token",
                    token=token,
                    client_ip=client_ip,
                )
                raise exceptions.AuthenticationFailed(
                    _("Token global huérfano sin responsable asignado (bloqueado por ENS op.acc.4)."),
                    code="orphan_global_token",
                )
            if not is_global_admin(token.created_by):
                self._audit_denied(
                    request=request,
                    reason="token_creator_revoked_global_admin",
                    token=token,
                    client_ip=client_ip,
                )
                raise exceptions.AuthenticationFailed(
                    _("El emisor de este token global ya no dispone de privilegios de Administrador Global."),
                    code="token_creator_privilege_revoked",
                )

        # Registro de uso (trazabilidad legal y de seguridad)
        try:
            token.record_usage(ip_address=client_ip)
        except Exception as exc:
            logger.warning("Fallo al registrar traza de auditoria de peticion API: %s", exc)

        user = token.created_by if token.created_by else AnonymousUser()
        return user, token

    def _audit_denied(
        self,
        *,
        request: Any,
        reason: str,
        token: Optional[APIToken] = None,
        client_ip: Optional[str] = None,
    ) -> None:
        """Registra intentos M2M denegados en la cadena de auditoría (ENS op.exp.8 / op.acc.5)."""
        try:
            from arcamitte.models import DocumentAccessLog
            from arcamitte.services import record_audit_log

            ip = client_ip or get_client_ip(request)
            actor_label = (
                f"m2m:{token.prefix}({token.name})" if token is not None else "m2m:unknown"
            )
            record_audit_log(
                action=DocumentAccessLog.Action.ACCESO_DENEGADO,
                email=actor_label,
                ip=ip,
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                origin_uo=token.uo if token else None,
                result=DocumentAccessLog.Result.DENIED,
                actor_username=actor_label,
                details={
                    "motivo": reason,
                    "ruta": getattr(request, "path", ""),
                    "metodo": getattr(request, "method", ""),
                    "token_id": token.id if token else None,
                },
            )
        except Exception:
            logger.debug("No se pudo registrar evento de acceso M2M denegado.", exc_info=True)

    def authenticate_header(self, request: Any) -> str:
        return 'Bearer realm="api"'

    def _extract_token(self, request: Any) -> Optional[str]:
        # 1. Cabecera directa X-API-Key
        api_key_header = request.headers.get("X-API-Key") or request.META.get("HTTP_X_API_KEY")
        if api_key_header:
            return api_key_header

        # 2. Cabecera estándar Authorization
        auth_header = request.headers.get("Authorization") or request.META.get("HTTP_AUTHORIZATION")
        if not auth_header:
            return None

        parts = auth_header.split()
        if len(parts) == 2:
            scheme = parts[0].lower()
            if scheme in (self.keyword_bearer, self.keyword_apikey):
                return parts[1]

        return None


try:
    from drf_spectacular.extensions import OpenApiAuthenticationExtension

    class APITokenScheme(OpenApiAuthenticationExtension):
        target_class = "arcamitte.authentication.APITokenAuthentication"
        name = "ApiKeyAuth"

        def get_security_requirement(self, auto_schema: Any) -> list[dict[str, list[str]]]:
            return [{"ApiKeyAuth": []}, {"BearerAuth": []}]

        def get_security_definition(self, auto_schema: Any) -> dict[str, Any]:
            return {
                "type": "apiKey",
                "in": "header",
                "name": "X-API-Key",
                "description": "Token de microservicio Arcamitte (arca_live_...)",
            }
except ImportError:
    pass
