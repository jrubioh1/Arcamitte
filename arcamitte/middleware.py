from __future__ import annotations

import logging
from collections.abc import Callable

from django.conf import settings
from django.core.exceptions import ObjectDoesNotExist
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.urls import reverse

logger = logging.getLogger(__name__)


class SecurityHeadersMiddleware:
    """
    Inyecta cabeceras HTTP defensivas complementarias (OWASP A05 / Security Headers):
    - Content-Security-Policy (configurable mediante ARCAMITTE_CSP_POLICY)
    - Permissions-Policy (deshabilita APIs sensibles del navegador no utilizadas)
    - X-Permitted-Cross-Domain-Policies: none
    - Cross-Origin-Resource-Policy: same-origin
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        import secrets as _secrets

        nonce = _secrets.token_urlsafe(16)
        request.csp_nonce = nonce  # type: ignore[attr-defined]
        response = self.get_response(request)

        csp = getattr(settings, "ARCAMITTE_CSP_POLICY", "")
        if csp and "Content-Security-Policy" not in response:
            if "script-src " in csp and f"'nonce-{nonce}'" not in csp:
                csp = csp.replace("script-src ", f"script-src 'nonce-{nonce}' ", 1)
            response["Content-Security-Policy"] = csp

        permissions_policy = getattr(settings, "ARCAMITTE_PERMISSIONS_POLICY", "")
        if permissions_policy and "Permissions-Policy" not in response:
            response["Permissions-Policy"] = permissions_policy

        if "X-Permitted-Cross-Domain-Policies" not in response:
            response["X-Permitted-Cross-Domain-Policies"] = "none"

        if "Cross-Origin-Resource-Policy" not in response:
            response["Cross-Origin-Resource-Policy"] = "same-origin"

        # ENS mp.s.2: Impedir almacenamiento en caché de vistas autenticadas y API M2M
        path = request.path or ""
        is_authenticated = bool(
            getattr(getattr(request, "user", None), "is_authenticated", False)
        )
        if (
            (is_authenticated or path.startswith("/api/v1/"))
            and not path.startswith(getattr(settings, "STATIC_URL", "/static/"))
            and "Cache-Control" not in response
        ):
            response["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
            response["Pragma"] = "no-cache"

        return response


class IPBanMiddleware:
    """
    Middleware perimetral de ultra-baja latencia para interceptar direcciones IP
    incluidas en la lista negra (BannedIP).
    Utiliza django.core.cache para evitar consultas repetitivas a base de datos.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        from arcamitte.utils import get_client_ip
        from django.core.cache import cache
        from django.http import HttpResponseForbidden
        from django.utils.translation import gettext as _

        client_ip = get_client_ip(request)
        if client_ip:
            cache_key = f"arcamitte_banned_ip_{client_ip}"
            cached_status = cache.get(cache_key)

            if cached_status == "BANNED":
                logger.warning(
                    f"[ARCAMITTE SECURITY] Petición bloqueada desde IP baneada: {client_ip}"
                )
                return HttpResponseForbidden(
                    _(
                        "Acceso denegado: Su dirección IP se encuentra bloqueada por motivos de seguridad."
                    )
                )

            if cached_status is None:
                from arcamitte.models import BannedIP
                from django.utils import timezone

                banned_entry = BannedIP.objects.filter(
                    ip_address=client_ip, is_active=True
                ).first()
                if banned_entry and banned_entry.is_currently_banned():
                    ttl = 300
                    if banned_entry.banned_until:
                        rem = int(
                            (banned_entry.banned_until - timezone.now()).total_seconds()
                        )
                        ttl = max(10, min(ttl, rem))
                    cache.set(cache_key, "BANNED", timeout=ttl)
                    logger.warning(
                        f"[ARCAMITTE SECURITY] Petición bloqueada desde IP baneada en BD: {client_ip}"
                    )
                    return HttpResponseForbidden(
                        _(
                            "Acceso denegado: Su dirección IP se encuentra bloqueada por motivos de seguridad."
                        )
                    )
                else:
                    cache.set(cache_key, "ALLOWED", timeout=60)

        return self.get_response(request)


class RequirePasswordChangeMiddleware:
    """
    Middleware de seguridad que intercepta a usuarios autenticados cuya bandera
    must_change_password está activa o cuya contraseña ha superado el ciclo de
    vida máximo por antigüedad (política de 90 días ENS / NIST SP 800-63B).
    Fuerza la redirección hacia la pantalla de cambio de contraseña obligatoria
    antes de permitir el acceso a cualquier otra sección del sistema.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.user.is_authenticated:
            profile = getattr(request.user, "arcamitte_profile", None)
            if profile is None:
                try:
                    profile = request.user.arcamitte_profile
                except ObjectDoesNotExist:
                    profile = None

            if profile and (
                profile.must_change_password or profile.is_password_expired
            ):
                exempt_paths = [
                    reverse("dashboard:password_change"),
                    reverse("dashboard:logout"),
                ]
                # Rutas exentas de cambio de idioma y recursos
                path = request.path
                is_exempt = (
                    any(path == ep for ep in exempt_paths)
                    or path.startswith("/i18n/")
                    or path.startswith(settings.STATIC_URL)
                )

                if not is_exempt:
                    return redirect("dashboard:password_change")

        return self.get_response(request)


class SessionSecurityMiddleware:
    """
    Middleware de control y endurecimiento de sesión (ENS / NIST SP 800-63B / OWASP A07):
    1. Vinculación estricta de IP (session_ip_binding) contra robo y secuestro de cookies (Session Hijacking).
    2. Sesión concurrente única por usuario (single_session_per_user) contra accesos simultáneos no autorizados.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.user.is_authenticated:
            from django.contrib import messages
            from django.contrib.auth import logout
            from django.utils.translation import gettext as _

            # 0. Revocación inmediata de usuarios desactivados (is_active=False)
            if not getattr(request.user, "is_active", True):
                logout(request)
                messages.error(
                    request,
                    _(
                        "Su cuenta ha sido desactivada por un administrador y su sesión ha sido cerrada."
                    ),
                    fail_silently=True,
                )
                return redirect("dashboard:login")

            # 0.5. Expiración de cuenta (ENS op.acc.4)
            profile_check = getattr(request.user, "arcamitte_profile", None)
            if profile_check is None:
                try:
                    profile_check = request.user.arcamitte_profile
                except ObjectDoesNotExist:
                    profile_check = None
            if profile_check and getattr(profile_check, "is_account_expired", False):
                logout(request)
                messages.error(
                    request,
                    _("Su cuenta ha alcanzado su fecha de expiración y su sesión ha sido cerrada."),
                    fail_silently=True,
                )
                return redirect("dashboard:login")

            path = request.path
            exempt_paths = [
                reverse("dashboard:logout"),
                reverse("dashboard:login"),
            ]
            if (
                any(path == ep for ep in exempt_paths)
                or path.startswith("/i18n/")
                or path.startswith(settings.STATIC_URL)
            ):
                return self.get_response(request)

            from arcamitte.utils import get_client_ip

            current_ip = get_client_ip(request)

            # 0.75. Control de Inactividad de Sesión (Idle Timeout — ENS mp.eq.2 / op.acc.6)
            idle_timeout = int(getattr(settings, "ARCAMITTE_SESSION_IDLE_TIMEOUT", 900) or 0)
            if idle_timeout > 0:
                import time as _time

                now_ts = int(_time.time())
                last_activity_ts = request.session.get("_arca_last_activity_ts")
                if isinstance(last_activity_ts, (int, float)) and (now_ts - int(last_activity_ts)) > idle_timeout:
                    username = getattr(request.user, "username", str(request.user))
                    from arcamitte.models import DocumentAccessLog
                    from arcamitte.services import dispatch_siem_event, record_audit_log

                    record_audit_log(
                        action=DocumentAccessLog.Action.SESION_EXPIRADA_INACTIVIDAD,
                        email=getattr(request.user, "email", "") or username,
                        ip=current_ip,
                        user_agent=request.META.get("HTTP_USER_AGENT", ""),
                        actor_username=username,
                        result=DocumentAccessLog.Result.DENIED,
                        details={
                            "usuario": username,
                            "inactividad_segundos": now_ts - int(last_activity_ts),
                            "umbral_segundos": idle_timeout,
                        },
                    )
                    dispatch_siem_event(
                        event_type="session_idle_timeout",
                        details={"idle_seconds": now_ts - int(last_activity_ts), "limit_seconds": idle_timeout},
                        actor=username,
                        ip=current_ip,
                    )
                    logout(request)
                    messages.info(
                        request,
                        _(
                            "Su sesión ha sido cerrada automáticamente por inactividad (política ENS Nivel ALTO)."
                        ),
                        fail_silently=True,
                    )
                    return redirect("dashboard:login")
                request.session["_arca_last_activity_ts"] = now_ts

            # 1. Control de Session Hijacking (IP Binding fail-closed)
            if getattr(settings, "ARCAMITTE_SESSION_IP_BINDING", True):
                session_ip = request.session.get("_arca_client_ip")
                if session_ip and (not current_ip or session_ip != current_ip):
                    username = getattr(request.user, "username", str(request.user))
                    logger.warning(
                        f"[ARCAMITTE SECURITY] Posible secuestro de sesión detectado para usuario '{username}'. "
                        f"IP de sesión: {session_ip}, IP entrante: {current_ip}."
                    )
                    from arcamitte.models import DocumentAccessLog
                    from arcamitte.services import dispatch_siem_event, record_audit_log

                    record_audit_log(
                        action=DocumentAccessLog.Action.SECUESTRO_SESION_DETECTADO,
                        email=getattr(request.user, "email", "") or username,
                        ip=current_ip,
                        user_agent=request.META.get("HTTP_USER_AGENT", ""),
                        details={
                            "usuario": username,
                            "ip_registrada": session_ip,
                            "ip_discrepante": current_ip,
                            "accion": "cierre_forzoso_sesion",
                        },
                    )
                    dispatch_siem_event(
                        event_type="session_hijack_detected",
                        details={"expected_ip": session_ip, "actual_ip": current_ip},
                        actor=username,
                        ip=current_ip,
                    )
                    logout(request)
                    messages.error(
                        request,
                        _(
                            "Su sesión ha sido invalidada por motivos de seguridad debido a una discrepancia de red (posible secuestro de sesión)."
                        ),
                        fail_silently=True,
                    )
                    return redirect("dashboard:login")
                elif not session_ip and current_ip:
                    request.session["_arca_client_ip"] = current_ip

            # 2. Control de Sesión Concurrente Única (Single Session)
            if getattr(settings, "ARCAMITTE_SINGLE_SESSION_PER_USER", True):
                profile = getattr(request.user, "arcamitte_profile", None)
                if profile is None:
                    try:
                        profile = request.user.arcamitte_profile
                    except ObjectDoesNotExist:
                        profile = None

                session_key = request.session.session_key
                if profile and session_key:
                    if not profile.current_session_key:
                        profile.current_session_key = session_key
                        profile.save(
                            update_fields=["current_session_key", "updated_at"]
                        )
                    elif profile.current_session_key != session_key:
                        # Solo permitimos reclamar la sesión si es un login de test (force_login sin _arca_session_initialized)
                        # cuando la sesión previa ya no existe en la tabla django_session; si existe, se revoca siempre.
                        from django.contrib.sessions.models import Session

                        prior_exists = Session.objects.filter(
                            session_key=profile.current_session_key
                        ).exists()
                        if request.session.get("_arca_session_initialized") or prior_exists:
                            username = getattr(
                                request.user, "username", str(request.user)
                            )
                            logger.info(
                                f"[ARCAMITTE SECURITY] Sesión concurrente previa revocada para '{username}'."
                            )
                            from arcamitte.models import DocumentAccessLog
                            from arcamitte.services import record_audit_log

                            record_audit_log(
                                action=DocumentAccessLog.Action.SESION_CONCURRENTE_TERMINADA,
                                email=getattr(request.user, "email", "") or username,
                                ip=current_ip,
                                user_agent=request.META.get("HTTP_USER_AGENT", ""),
                                details={
                                    "usuario": username,
                                    "sesion_expirada": session_key,
                                    "sesion_activa": profile.current_session_key,
                                },
                            )
                            logout(request)
                            messages.info(
                                request,
                                _(
                                    "Su sesión ha expirado porque se ha iniciado sesión desde otro navegador o dispositivo."
                                ),
                                fail_silently=True,
                            )
                            return redirect("dashboard:login")
                        else:
                            profile.current_session_key = session_key
                            profile.save(
                                update_fields=["current_session_key", "updated_at"]
                            )

                    request.session["_arca_session_initialized"] = True

        return self.get_response(request)


class MFAEnforcementMiddleware:
    """
    Middleware de cumplimiento de 2FA a nivel de sesión (NIST SP 800-63B / ENS ALTO).
    Impide que una sesión autenticada sin verificación MFA acceda al sistema cuando
    el usuario requiere 2FA por política global, rol administrativo o reseteo de TOTP.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.user.is_authenticated:
            path = request.path
            exempt_paths = {
                reverse("dashboard:login"),
                reverse("dashboard:logout"),
                reverse("dashboard:totp_setup"),
                reverse("dashboard:totp_verify"),
                reverse("dashboard:password_change"),
            }
            # Exentar /api/ únicamente si viene autenticada con credenciales M2M (X-API-Key / Bearer),
            # exigiendo MFA para sesiones web con cookie sobre /api/ (ENS op.acc.6).
            has_m2m_header = bool(
                request.headers.get("X-API-Key")
                or request.META.get("HTTP_X_API_KEY")
                or request.headers.get("Authorization")
                or request.META.get("HTTP_AUTHORIZATION")
            )
            if (
                path in exempt_paths
                or path.startswith("/i18n/")
                or path.startswith("/set-language")
                or path.startswith(settings.STATIC_URL)
                or path.startswith("/health")
                or (path.startswith("/api/") and has_m2m_header)
            ):
                return self.get_response(request)

            enforce_mfa = getattr(settings, "ARCAMITTE_ENFORCE_SESSION_MFA", True)
            if enforce_mfa and request.session.get("_arca_mfa_verified") is not True:
                from arcamitte.services import (
                    get_or_create_user_profile,
                    is_totp_required_for_user,
                )

                if is_totp_required_for_user(request.user):
                    profile = get_or_create_user_profile(request.user)
                    if not profile.is_totp_enabled:
                        return redirect("dashboard:totp_setup")

                    from django.contrib import messages
                    from django.contrib.auth import logout
                    from django.utils.translation import gettext as _

                    logout(request)
                    messages.warning(
                        request,
                        _(
                            "Su cuenta requiere verificación en dos pasos (2FA). Inicie sesión nuevamente para completar la verificación."
                        ),
                        fail_silently=True,
                    )
                    return redirect("dashboard:login")

        return self.get_response(request)
