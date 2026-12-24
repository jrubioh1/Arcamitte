from __future__ import annotations

import datetime
import json
import logging
from typing import Any

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, update_session_auth_hash
from django.contrib.auth import views as auth_views
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.core.cache import cache
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import models
from django.http import Http404, HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext_lazy as _
from django.views import View
from django.views.generic import ListView, TemplateView

from arcamitte.audit_formatting import format_audit_details_text
from arcamitte.forms import (
    BatchImportForm,
    OrganizationalUnitForm,
    PasswordChangeCustomForm,
    PasswordResetRequestForm,
    UserManagementForm,
)
from arcamitte.models import (
    APIToken,
    AuditExportReceipt,
    DocumentAccessLog,
    EncryptedDocument,
    OrganizationalUnit,
    PlatformSecurityPolicy,
    UserProfile,
    UserUOMembership,
    default_document_expiry,
    get_or_create_user_profile,
)
from arcamitte.permissions import (
    can_audit_download,
    can_burn_download,
    can_manage_api_tokens,
    can_manage_security_perimeter,
    is_global_admin,
    is_global_auditor,
    is_uo_admin,
)
from arcamitte.security_utils import (
    redirect_to_next_or_default,
)
from arcamitte.services import (
    admin_download_and_burn_document,
    check_and_auto_close_if_file_missing,
    decrypt_document_for_audit,
    dispatch_siem_event,
    get_user_administered_uos,
    is_totp_required_for_user,
    process_batch_import_json,
    record_audit_log,
    reset_user_password_and_notify,
    reset_user_totp,
    terminate_document_manually,
    upload_and_encrypt_document,
)
from arcamitte.utils import (
    apply_no_store_headers,
    get_client_ip,
    sanitize_content_disposition_filename,
)
from arcamitte.validators import (
    normalize_and_validate_email_list,
    validate_document_file,
)

logger = logging.getLogger(__name__)

User = get_user_model()


def get_user_accessible_uos(user: Any) -> models.QuerySet[OrganizationalUnit]:
    """
    Retorna el conjunto de Unidades Organizativas sobre las que el usuario tiene potestad:
    - Superusuarios: Todas las UOs activas.
    - Usuarios regulares: UOs en las que ostenta membresía activa.
    """
    if is_global_admin(user):
        return OrganizationalUnit.objects.filter(is_active=True)
    return OrganizationalUnit.objects.filter(
        memberships__user=user,
        memberships__is_active=True,
        is_active=True,
    ).distinct()


def get_scoped_documents_queryset(user: Any) -> models.QuerySet[EncryptedDocument]:
    """
    Filtra los documentos según el perímetro departamental del usuario.
    - Superusuarios: ven todos los asientos de la red.
    - Usuarios departamentales: ven los asientos de sus UOs (como origen o destino)
      o cualquier asiento que hayan subido personalmente.
    """
    from arcamitte.permissions import is_global_auditor

    if is_global_admin(user) or is_global_auditor(user):
        return EncryptedDocument.objects.all().select_related(
            "origin_uo", "target_uo", "uploaded_by"
        )
    user_uos = get_user_accessible_uos(user)
    return (
        EncryptedDocument.objects.filter(
            models.Q(origin_uo__in=user_uos)
            | models.Q(target_uo__in=user_uos)
            | models.Q(origin_uo__isnull=True, uploaded_by=user)
        )
        .select_related("origin_uo", "target_uo", "uploaded_by")
        .distinct()
    )


class DashboardLoginView(auth_views.LoginView):
    """
    Vista de autenticación administrativa para Arcamitte.
    Protegida con cabeceras estrictas, sesión HttpOnly, CSRF token y bloqueo
    temporal anti-fuerza bruta por IP/usuario (NIST SP 800-53 AC-7 / ENS op.acc.6).
    """

    template_name = "arcamitte/login.html"
    redirect_authenticated_user = True
    max_failed_attempts = 5
    lockout_seconds = 300

    def _get_bf_cache_key(self, request: HttpRequest) -> str:
        import hashlib

        client_ip = get_client_ip(request) or "unknown"
        username = (request.POST.get("username") or "").strip().lower()
        user_digest = hashlib.sha256(username.encode("utf-8")).hexdigest()[:24]
        return f"arcamitte_login_bf_{client_ip}_{user_digest}"

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        username = (request.POST.get("username") or "").strip()

        # 1. Comprobación preventiva de cuenta bloqueada
        if username:
            candidate_user = User.objects.filter(
                models.Q(username__iexact=username) | models.Q(email__iexact=username)
            ).first()
            if candidate_user:
                profile = getattr(candidate_user, "arcamitte_profile", None)
                if profile and profile.is_locked:
                    form = self.get_form()
                    unlock_time_str = (
                        profile.locked_until.strftime("%H:%M:%S UTC")
                        if profile.locked_until
                        else ""
                    )
                    form.add_error(
                        None,
                        _(
                            "Esta cuenta de usuario se encuentra temporalmente bloqueada por reiterados "
                            "intentos fallidos de acceso. Podrá reintentarlo automáticamente a las %(time)s "
                            "o contactar a un administrador para su desbloqueo inmediato."
                        )
                        % {"time": unlock_time_str},
                    )
                    return self.render_to_response(
                        self.get_context_data(form=form), status=429
                    )

        # 2. Control anti-fuerza bruta rápido en memoria
        bf_key = self._get_bf_cache_key(request)
        attempts = cache.get(bf_key, 0)
        if attempts >= self.max_failed_attempts:
            form = self.get_form()
            form.add_error(
                None,
                _(
                    "Se ha superado el número máximo de intentos de inicio de sesión permitidos. "
                    "Por seguridad, espere 5 minutos antes de volver a intentarlo."
                ),
            )
            return self.render_to_response(self.get_context_data(form=form), status=429)
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form: Any) -> HttpResponse:
        bf_key = self._get_bf_cache_key(self.request)
        if cache.add(bf_key, 1, timeout=self.lockout_seconds):
            pass
        else:
            try:
                cache.incr(bf_key)
            except ValueError:
                cache.set(bf_key, 1, timeout=self.lockout_seconds)

        client_ip = get_client_ip(self.request)
        username = (self.request.POST.get("username") or "").strip()
        from arcamitte.services import record_failed_login

        res = record_failed_login(username=username, client_ip=client_ip)
        if res.get("user_locked"):
            form.add_error(
                None,
                _(
                    "Se ha superado el límite de intentos permitidos para esta cuenta. "
                    "La cuenta ha sido bloqueada temporalmente por seguridad y se ha remitido un aviso a su buzón de correo."
                ),
            )

        return super().form_invalid(form)

    def form_valid(self, form: Any) -> HttpResponse:
        import time as _time
        from django.contrib.sessions.models import Session

        bf_key = self._get_bf_cache_key(self.request)
        cache.delete(bf_key)

        client_ip = get_client_ip(self.request)
        user = form.get_user()

        if is_totp_required_for_user(user):
            self.request.session.cycle_key()
            self.request.session["_totp_preauth_user_id"] = user.pk
            self.request.session["_totp_preauth_client_ip"] = client_ip
            self.request.session["_totp_preauth_ts"] = int(_time.time())
            self.request.session["_totp_preauth_attempts"] = 0
            return redirect("dashboard:totp_verify")

        from arcamitte.services import record_successful_login

        record_successful_login(
            user=user,
            client_ip=client_ip,
            user_agent=self.request.META.get("HTTP_USER_AGENT", "")[:500],
        )
        response = super().form_valid(form)

        self.request.session["_arca_client_ip"] = client_ip
        self.request.session["_arca_mfa_verified"] = False
        self.request.session["_arca_session_initialized"] = True
        profile = getattr(user, "arcamitte_profile", None)
        if profile and self.request.session.session_key:
            old_session_key = profile.current_session_key
            if old_session_key and old_session_key != self.request.session.session_key:
                Session.objects.filter(session_key=old_session_key).delete()
            profile.current_session_key = self.request.session.session_key
            profile.save(update_fields=["current_session_key", "updated_at"])

        return response

    def get_success_url(self) -> str:
        if is_global_admin(self.request.user):
            self.request.session.setdefault("dashboard_mode", "governance")
        return reverse_lazy("dashboard:home")


class DashboardModeSelectionView(LoginRequiredMixin, UserPassesTestMixin, View):
    """
    Selector de modo de trabajo exclusivo para superusuarios (Mode Gateway).
    Permite alternar entre el Modo Gobernanza Global y el Modo Operativa Documental,
    reseteando siempre la vista hacia el Dashboard principal limpio.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/mode_selection.html"

    def test_func(self) -> bool:
        return is_global_admin(self.request.user)

    def get(self, request: HttpRequest) -> HttpResponse:
        set_mode = request.GET.get("set")
        if set_mode in ["governance", "operational"]:
            request.session["dashboard_mode"] = set_mode
            return redirect(reverse("dashboard:home"))

        current_mode = request.session.get("dashboard_mode", "governance")
        return render(
            request,
            self.template_name,
            {
                "current_mode": current_mode,
                "active_nav": "mode_selection",
            },
        )

    def post(self, request: HttpRequest) -> HttpResponse:
        mode = request.POST.get("mode", "governance")
        if mode not in ["governance", "operational"]:
            mode = "governance"
        request.session["dashboard_mode"] = mode
        return redirect("dashboard:home")


class DashboardLogoutView(auth_views.LogoutView):
    """
    Cierre de sesión seguro con registro obligatorio en auditoría (ENS op.exp.8) y redirección al login.
    """

    next_page = reverse_lazy("dashboard:login")

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        if request.method == "POST" and getattr(request, "user", None) and request.user.is_authenticated:
            username = request.user.username
            user_email = request.user.email or username
            record_audit_log(
                action=DocumentAccessLog.Action.LOGOUT,
                email=user_email,
                ip=get_client_ip(request),
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                actor_username=username,
                details=f"Cierre de sesión voluntario del usuario '{username}'.",
            )
        return super().dispatch(request, *args, **kwargs)


class DashboardHomeView(LoginRequiredMixin, TemplateView):
    """
    Panel central de control y métricas criptográficas.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/dashboard.html"

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        user = self.request.user
        now = timezone.now()

        docs_qs = get_scoped_documents_queryset(user)
        total_docs = docs_qs.count()
        consumed_docs = docs_qs.filter(is_consumed=True).count()
        active_docs = (
            docs_qs.filter(is_consumed=False)
            .filter(models.Q(expires_at__gt=now) | models.Q(expires_at__isnull=True))
            .count()
        )
        expired_docs = docs_qs.filter(is_consumed=False, expires_at__lte=now).count()

        recent_docs = docs_qs.order_by("-created_at")[:6]

        from arcamitte.permissions import can_view_audit_logs, is_global_auditor

        if is_global_admin(user) or is_global_auditor(user):
            logs_qs = DocumentAccessLog.objects.all().select_related(
                "document", "origin_uo", "target_uo"
            )
        elif can_view_audit_logs(user):
            logs_qs = (
                DocumentAccessLog.objects.filter(models.Q(document__in=docs_qs))
                .select_related("document", "origin_uo", "target_uo")
                .distinct()
            )
        else:
            logs_qs = DocumentAccessLog.objects.none()

        recent_logs = logs_qs.order_by("-created_at")[:6]
        profile = getattr(user, "arcamitte_profile", None)

        context.update(
            {
                "active_nav": "dashboard",
                "total_documents": total_docs,
                "active_documents": active_docs,
                "consumed_documents": consumed_docs,
                "expired_documents": expired_docs,
                "recent_documents": recent_docs,
                "recent_logs": recent_logs,
                "can_view_audit_logs": can_view_audit_logs(user),
                "previous_login_at": getattr(profile, "previous_login_at", None),
                "failed_attempts_since_last_login": getattr(
                    profile, "failed_attempts_since_last_login", 0
                ),
            }
        )
        return context


class DashboardDocumentListView(LoginRequiredMixin, ListView):
    """
    Listado y filtrado avanzado de asientos confidenciales en custodia.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/document_list.html"
    context_object_name = "documents"
    paginate_by = 15

    def get_queryset(self) -> models.QuerySet[EncryptedDocument]:
        user = self.request.user
        qs = get_scoped_documents_queryset(user).order_by("-created_at")

        query = self.request.GET.get("q", "").strip()
        if query:
            qs = qs.filter(
                models.Q(original_filename__icontains=query)
                | models.Q(file_hash__icontains=query)
                | models.Q(description__icontains=query)
            )

        status_filter = self.request.GET.get("status", "").strip().lower()
        now = timezone.now()
        if status_filter == "active":
            qs = qs.filter(is_consumed=False).filter(
                models.Q(expires_at__gt=now) | models.Q(expires_at__isnull=True)
            )
        elif status_filter == "consumed":
            qs = qs.filter(is_consumed=True)
        elif status_filter == "expired":
            qs = qs.filter(is_consumed=False, expires_at__lte=now)

        return qs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        context["active_nav"] = "documents"
        context["query"] = self.request.GET.get("q", "")
        context["status_filter"] = self.request.GET.get("status", "")

        user = self.request.user
        docs_list = context.get("documents") or []
        if is_global_admin(user):
            context["terminable_doc_ids"] = {d.id for d in docs_list}
        else:
            admin_uos = set(
                UserUOMembership.objects.filter(
                    user=user,
                    role=UserUOMembership.Role.ADMIN,
                    is_active=True,
                ).values_list("uo_id", flat=True)
            )
            context["terminable_doc_ids"] = {
                d.id
                for d in docs_list
                if (d.origin_uo_id and d.origin_uo_id in admin_uos)
                or (
                    d.origin_uo_id is None
                    and d.uploaded_by_id == getattr(user, "id", None)
                )
            }
        return context


class DashboardDocumentUploadView(LoginRequiredMixin, View):
    """
    Formulario interactivo para registrar y cifrar un documento confidencial.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/document_upload.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        from arcamitte.permissions import can_upload_to_uo

        user = request.user
        if not can_upload_to_uo(user, None):
            raise PermissionDenied(
                _(
                    "Segregación de funciones (ENS op.acc.3): su rol de Auditor es de solo inspección y no permite emitir documentos."
                )
            )
        available_uos = get_user_accessible_uos(user)
        all_uos = OrganizationalUnit.objects.filter(is_active=True).order_by("name")

        primary_membership = UserUOMembership.objects.filter(
            user=user, is_active=True, uo__is_active=True
        ).first()
        default_origin_uo = str(primary_membership.uo_id) if primary_membership else ""

        context = {
            "active_nav": "upload",
            "available_origin_uos": available_uos,
            "all_target_uos": all_uos,
            "default_expires_at": default_document_expiry().strftime("%Y-%m-%dT%H:%M"),
            "classification_choices": EncryptedDocument.Classification.choices,
            "selected_classification": EncryptedDocument.Classification.CONFIDENCIAL,
            "selected_burn_policy": EncryptedDocument.BurnPolicy.FIRST_ACCESS,
            "form_errors": [],
            "allowed_emails_list": [""],
            "allowed_emails_json": json.dumps([""]),
            "description_val": "",
            "selected_origin_uo": default_origin_uo,
            "selected_target_uo": "",
        }
        return render(request, self.template_name, context)

    def post(self, request: HttpRequest) -> HttpResponse:
        from arcamitte.permissions import can_upload_to_uo

        user = request.user
        if not can_upload_to_uo(user, None):
            raise PermissionDenied(
                _(
                    "Segregación de funciones (ENS op.acc.3): su rol de Auditor es de solo inspección y no permite emitir documentos."
                )
            )
        available_uos = get_user_accessible_uos(user)
        all_uos = OrganizationalUnit.objects.filter(is_active=True).order_by("name")
        errors: list[str] = []

        file_obj = request.FILES.get("original_file")
        if not file_obj:
            errors.append(_("Debe seleccionar un archivo confidencial para cifrar."))
        else:
            try:
                validate_document_file(file_obj)
            except ValidationError as ve:
                errors.extend(ve.messages)

        origin_uo_id = request.POST.get("origin_uo", "").strip()
        origin_uo: OrganizationalUnit | None = None
        if origin_uo_id:
            if is_global_admin(user):
                origin_uo = all_uos.filter(id=origin_uo_id).first()
                if not origin_uo:
                    errors.append(_("La UO emisora seleccionada no existe."))
            else:
                origin_uo = available_uos.filter(id=origin_uo_id).first()
                if not origin_uo:
                    errors.append(
                        _(
                            "No tiene autorización operativa sobre la UO emisora seleccionada."
                        )
                    )

        target_uo_id = request.POST.get("target_uo", "").strip()
        target_uo: OrganizationalUnit | None = None
        if target_uo_id:
            target_uo = all_uos.filter(id=target_uo_id).first()

        raw_emails_list = request.POST.getlist("allowed_emails")
        split_emails: list[str] = []
        for item in raw_emails_list:
            for e in item.replace("\n", ",").replace(";", ",").split(","):
                cleaned = e.strip()
                if cleaned:
                    split_emails.append(cleaned)

        validated_emails: list[str] = []
        if not split_emails:
            errors.append(
                _("Debe especificar al menos una dirección de correo para el canje.")
            )
        else:
            try:
                validated_emails = normalize_and_validate_email_list(split_emails)
            except ValidationError as ve:
                errors.extend(ve.messages)

        burn_policy = request.POST.get(
            "burn_policy", EncryptedDocument.BurnPolicy.FIRST_ACCESS
        )
        if burn_policy not in (
            EncryptedDocument.BurnPolicy.FIRST_ACCESS,
            EncryptedDocument.BurnPolicy.ALL_RECIPIENTS,
        ):
            burn_policy = EncryptedDocument.BurnPolicy.FIRST_ACCESS

        raw_expires = request.POST.get("expires_at", "").strip()
        expires_at: datetime.datetime | None = None
        if raw_expires:
            parsed = parse_datetime(raw_expires)
            if not parsed:
                # Intentar formato local sin zona horaria
                try:
                    parsed = datetime.datetime.strptime(raw_expires, "%Y-%m-%dT%H:%M")
                    if timezone.is_naive(parsed):
                        parsed = timezone.make_aware(parsed)
                except Exception:
                    errors.append(_("El formato de fecha de caducidad es inválido."))
            else:
                if timezone.is_naive(parsed):
                    parsed = timezone.make_aware(parsed)
            if parsed and parsed <= timezone.now():
                errors.append(
                    _(
                        "La fecha de caducidad debe ser posterior a la fecha y hora actual."
                    )
                )
            expires_at = parsed
        else:
            expires_at = default_document_expiry()

        description = request.POST.get("description", "").strip()[:2000]
        classification = request.POST.get(
            "classification", EncryptedDocument.Classification.CONFIDENCIAL
        ).strip()
        if classification not in EncryptedDocument.Classification.values:
            classification = EncryptedDocument.Classification.CONFIDENCIAL

        if errors:
            context = {
                "active_nav": "upload",
                "available_origin_uos": available_uos,
                "all_target_uos": all_uos,
                "default_expires_at": raw_expires
                or default_document_expiry().strftime("%Y-%m-%dT%H:%M"),
                "classification_choices": EncryptedDocument.Classification.choices,
                "selected_classification": classification,
                "selected_burn_policy": (
                    EncryptedDocument.BurnPolicy.FIRST_ACCESS
                    if classification == EncryptedDocument.Classification.RESTRINGIDO
                    else burn_policy
                ),
                "form_errors": errors,
                "allowed_emails_list": split_emails or [""],
                "allowed_emails_json": json.dumps(split_emails or [""]),
                "description_val": description,
                "selected_origin_uo": origin_uo_id,
                "selected_target_uo": target_uo_id,
            }
            return render(request, self.template_name, context, status=400)

        # Proceder al cifrado seguro o reactivación automática de asiento existente
        client_ip = get_client_ip(request)
        user_agent = request.META.get("HTTP_USER_AGENT", "")[:255]

        try:
            doc = upload_and_encrypt_document(
                original_file=file_obj,
                allowed_emails=validated_emails,
                burn_policy=burn_policy,
                description=description,
                reopen_existing=True,
                origin_uo=origin_uo,
                target_uo=target_uo,
                uploaded_by=user,
                admin_user=user,
                client_ip=client_ip,
                user_agent=user_agent,
                expires_at=expires_at,
                classification=classification,
            )
        except ValidationError as ve:
            errors.extend(ve.messages if hasattr(ve, "messages") else [str(ve)])
            context = {
                "active_nav": "upload",
                "available_origin_uos": available_uos,
                "all_target_uos": all_uos,
                "default_expires_at": raw_expires
                or default_document_expiry().strftime("%Y-%m-%dT%H:%M"),
                "form_errors": errors,
                "allowed_emails_list": split_emails or [""],
                "allowed_emails_json": json.dumps(split_emails or [""]),
                "description_val": description,
                "selected_origin_uo": origin_uo_id,
                "selected_target_uo": target_uo_id,
                "classification_choices": EncryptedDocument.Classification.choices,
                "selected_classification": classification,
                "selected_burn_policy": (
                    EncryptedDocument.BurnPolicy.FIRST_ACCESS
                    if classification == EncryptedDocument.Classification.RESTRINGIDO
                    else burn_policy
                ),
            }
            return render(request, self.template_name, context, status=400)

        if getattr(doc, "_is_reactivated", False):
            messages.success(
                request,
                _(
                    "Asiento existente reactivado con éxito. El archivo ha sido re-cifrado, se han actualizado los destinatarios y se ha preservado el registro histórico de auditoría. Hash SHA-256: %(hash)s"
                )
                % {"hash": doc.file_hash},
            )
        else:
            messages.success(
                request,
                _("Asiento cifrado con éxito. Hash SHA-256: %(hash)s")
                % {"hash": doc.file_hash},
            )
        return redirect("dashboard:document_detail", file_hash=doc.file_hash)


class DashboardDocumentDetailView(LoginRequiredMixin, View):
    """
    Vista detallada de trazabilidad, metadatos y estado de canjes de un asiento.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/document_detail.html"

    def get(self, request: HttpRequest, file_hash: str) -> HttpResponse:
        user = request.user
        doc = get_object_or_404(
            EncryptedDocument.objects.select_related(
                "origin_uo", "target_uo", "uploaded_by"
            ),
            file_hash=file_hash,
        )

        # Verificar autorización de acceso departamental o personal mediante fuente única de verdad (ENS op.acc.2)
        from arcamitte.permissions import can_view_audit_logs, can_view_document

        if not can_view_document(user, doc):
            raise PermissionDenied(
                _("No tiene autorización para inspeccionar este documento.")
            )

        client_ip = get_client_ip(request)
        user_agent = request.META.get("HTTP_USER_AGENT", "")[:255]
        user_id_str = getattr(user, "email", None) or getattr(
            user, "username", "sistema@arcamitte.local"
        )
        file_exists = check_and_auto_close_if_file_missing(
            document=doc,
            user_identifier=user_id_str,
            client_ip=client_ip,
            user_agent=user_agent,
        )

        if can_view_audit_logs(user) or (doc.origin_uo_id is None and doc.uploaded_by_id == user.id):
            logs = (
                DocumentAccessLog.objects.filter(document=doc)
                .select_related("origin_uo", "target_uo")
                .order_by("-created_at")
            )
        else:
            logs = DocumentAccessLog.objects.none()

        # Mapear estado de consumo por destinatario de forma totalmente defensiva
        consumed_raw = doc.consumed_recipients or []
        consumed_dict: dict[str, dict[str, Any]] = {}
        consumed_emails: set[str] = set()

        if isinstance(consumed_raw, dict):
            for k, v in consumed_raw.items():
                k_clean = str(k).strip().lower()
                consumed_emails.add(k_clean)
                if isinstance(v, dict):
                    consumed_dict[k_clean] = v
                else:
                    consumed_dict[k_clean] = {}
        elif isinstance(consumed_raw, (list, tuple, set)):
            for item in consumed_raw:
                if isinstance(item, str):
                    consumed_emails.add(item.strip().lower())
                elif isinstance(item, dict) and "email" in item:
                    k_clean = str(item["email"]).strip().lower()
                    consumed_emails.add(k_clean)
                    consumed_dict[k_clean] = item

        download_actions = {
            DocumentAccessLog.Action.DESCIFRADO_EXITOSO_BURN,
            DocumentAccessLog.Action.DESCIFRADO_PARCIAL_PRESERVADO,
        }
        download_logs_by_email: dict[str, DocumentAccessLog] = {}
        for log in logs:
            log_email = (log.email or "").strip().lower()
            if (
                log.action in download_actions
                and log_email
                and log_email not in download_logs_by_email
            ):
                download_logs_by_email[log_email] = log

        recipient_status_list = []
        for raw_email in doc.allowed_emails or []:
            if not isinstance(raw_email, str):
                continue
            email_clean = raw_email.strip().lower()
            is_consumed = (
                email_clean in consumed_emails
                or doc.is_email_consumed(email_clean)
                or email_clean in download_logs_by_email
            )

            info = consumed_dict.get(email_clean, {})
            log_match = download_logs_by_email.get(email_clean)

            consumed_at = None
            if info.get("consumed_at"):
                try:
                    consumed_at = parse_datetime(str(info["consumed_at"]))
                except Exception:
                    consumed_at = None
            elif log_match:
                consumed_at = log_match.created_at
            elif (
                doc.is_consumed
                and doc.consumed_at
                and (doc.consumed_by or "").strip().lower() == email_clean
            ):
                consumed_at = doc.consumed_at

            consumed_ip = (
                info.get("ip_address")
                or (log_match.ip_address if log_match else "")
                or ""
            )

            recipient_status_list.append(
                {
                    "email": raw_email,
                    "consumed": is_consumed,
                    "consumed_at": consumed_at,
                    "consumed_ip": consumed_ip,
                }
            )

        from arcamitte.permissions import can_audit_download as _can_audit_download

        can_audit_download = bool(
            file_exists and not doc.is_consumed and _can_audit_download(user, doc)
        )

        can_terminate = False
        if (
            file_exists
            and doc.is_active
            and not doc.is_consumed
            and not doc.is_expired()
        ):
            if is_global_admin(user):
                can_terminate = True
            elif doc.origin_uo_id:
                can_terminate = UserUOMembership.objects.filter(
                    user=user,
                    uo_id=doc.origin_uo_id,
                    role=UserUOMembership.Role.ADMIN,
                    is_active=True,
                ).exists()
            elif doc.uploaded_by_id == user.id:
                can_terminate = True

        public_url = request.build_absolute_uri(reverse("arcamitte:request-access"))

        context = {
            "active_nav": "documents",
            "doc": doc,
            "file_exists_on_disk": file_exists,
            "can_audit_download": can_audit_download,
            "can_terminate": can_terminate,
            "recipient_status_list": recipient_status_list,
            "access_logs": logs,
            "public_request_url": public_url,
        }
        return render(request, self.template_name, context)


class DashboardDocumentAuditDownloadView(LoginRequiredMixin, View):
    """
    Descarga administrativa y forense de auditoría de un documento activo en disco.
    Exclusivo para Superusuarios y usuarios con rol Auditor o Administrador de la UO asociada.
    No destruye el archivo en disco ni altera el ciclo de vida para los destinatarios.
    """

    login_url = "dashboard:login"

    def get(self, request: HttpRequest, file_hash: str) -> HttpResponse:
        doc = get_object_or_404(
            EncryptedDocument.objects.select_related(
                "origin_uo", "target_uo", "uploaded_by"
            ),
            file_hash=file_hash,
        )
        if not can_audit_download(request.user, doc):
            raise PermissionDenied(
                _("No tiene permisos de auditoría sobre este documento.")
            )

        client_ip = get_client_ip(request)
        user_agent = request.META.get("HTTP_USER_AGENT", "")[:255]

        success, decrypted_bytes, original_filename, msg = decrypt_document_for_audit(
            document=doc,
            admin_user=request.user,
            client_ip=client_ip,
            user_agent=user_agent,
        )

        if not success:
            messages.error(request, msg)
            return redirect("dashboard:document_detail", file_hash=doc.file_hash)

        import mimetypes

        raw_filename = original_filename or getattr(
            doc, "original_filename", "documento_auditado"
        )
        safe_filename = sanitize_content_disposition_filename(
            raw_filename, default="documento_auditado"
        )
        mtype = (
            getattr(doc, "mime_type", None)
            or mimetypes.guess_type(safe_filename)[0]
            or "application/octet-stream"
        )
        response = HttpResponse(
            decrypted_bytes,
            content_type=mtype,
        )
        response["Content-Disposition"] = f'attachment; filename="{safe_filename}"'
        response["Content-Length"] = len(decrypted_bytes)
        return apply_no_store_headers(response)


class DashboardDocumentDownloadAndBurnView(LoginRequiredMixin, View):
    """
    Descarga de entrega y clausura definitiva del asiento documental (Consumo Destructivo).
    Descifra el documento con marca forense, lo entrega como descarga y destruye físicamente
    el binario en disco (NIST SP 800-88 / ENS ALTO), registrando la vicisitud legal.
    """

    login_url = "dashboard:login"

    def post(self, request: HttpRequest, file_hash: str) -> HttpResponse:
        doc = get_object_or_404(
            EncryptedDocument.objects.select_related(
                "origin_uo", "target_uo", "uploaded_by"
            ),
            file_hash=file_hash,
        )
        if not can_burn_download(request.user, doc):
            raise PermissionDenied(
                _("No tiene autorización para clausurar este asiento documental.")
            )
        reason = request.POST.get("reason", "").strip() or _(
            "Descarga y clausura definitiva de trámite"
        )
        client_ip = get_client_ip(request)
        user_agent = request.META.get("HTTP_USER_AGENT", "")[:255]

        (
            success,
            decrypted_bytes,
            original_filename,
            msg,
        ) = admin_download_and_burn_document(
            document=doc,
            admin_user=request.user,
            reason=reason,
            client_ip=client_ip,
            user_agent=user_agent,
        )

        if not success:
            messages.error(request, msg)
            return redirect("dashboard:document_detail", file_hash=doc.file_hash)

        import mimetypes

        raw_filename = original_filename or getattr(
            doc, "original_filename", "documento_clausurado"
        )
        safe_filename = sanitize_content_disposition_filename(
            raw_filename, default="documento_clausurado"
        )
        mtype = (
            getattr(doc, "mime_type", None)
            or mimetypes.guess_type(safe_filename)[0]
            or "application/octet-stream"
        )
        response = HttpResponse(
            decrypted_bytes,
            content_type=mtype,
        )
        response["Content-Disposition"] = f'attachment; filename="{safe_filename}"'
        response["Content-Length"] = len(decrypted_bytes)
        return apply_no_store_headers(response)


class DashboardDocumentTerminateView(LoginRequiredMixin, View):
    """
    Clausura anticipada y destrucción física del archivo cifrado con motivo justificado.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/document_terminate.html"

    def get(self, request: HttpRequest, file_hash: str) -> HttpResponse:
        user = request.user
        doc = get_object_or_404(
            EncryptedDocument.objects.select_related(
                "origin_uo", "target_uo", "uploaded_by"
            ),
            file_hash=file_hash,
        )

        from arcamitte.permissions import can_terminate_document

        if not can_terminate_document(user, doc):
            raise PermissionDenied(
                _(
                    "Solo un Administrador de la UO emisora, el autor del asiento personal o un Administrador Global puede clausurar el documento."
                )
            )

        if not doc.is_active:
            messages.warning(request, _("Este documento ya no se encuentra activo."))
            return redirect("dashboard:document_detail", file_hash=doc.file_hash)

        context = {
            "active_nav": "documents",
            "doc": doc,
        }
        return render(request, self.template_name, context)

    def post(self, request: HttpRequest, file_hash: str) -> HttpResponse:
        user = request.user
        doc = get_object_or_404(
            EncryptedDocument.objects.select_related(
                "origin_uo", "target_uo", "uploaded_by"
            ),
            file_hash=file_hash,
        )

        from arcamitte.permissions import can_terminate_document

        if not can_terminate_document(user, doc):
            raise PermissionDenied(
                _(
                    "Solo un Administrador de la UO emisora, el autor del asiento personal o un Administrador Global puede clausurar el documento."
                )
            )

        justification = request.POST.get("justification", "").strip()[:2000]
        if not justification:
            messages.error(
                request,
                _(
                    "Debe proporcionar un motivo justificado para la destrucción anticipada."
                ),
            )
            return render(
                request,
                self.template_name,
                {"active_nav": "documents", "doc": doc},
                status=400,
            )

        client_ip = get_client_ip(request)
        user_agent = request.META.get("HTTP_USER_AGENT", "")[:255]

        success, msg = terminate_document_manually(
            document=doc,
            admin_user=user,
            client_ip=client_ip,
            user_agent=user_agent,
            reason=justification,
        )

        if success:
            messages.success(
                request, _("Asiento terminado con éxito: %(msg)s") % {"msg": msg}
            )
        else:
            messages.error(
                request, _("Error al terminar el asiento: %(msg)s") % {"msg": msg}
            )

        return redirect("dashboard:document_detail", file_hash=doc.file_hash)


class DashboardAuditLogView(LoginRequiredMixin, ListView):
    """
    Visualización forense inmutable de logs de seguridad.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/audit_logs.html"
    context_object_name = "logs"
    paginate_by = 25

    def get_queryset(self) -> models.QuerySet[DocumentAccessLog]:
        from arcamitte.selectors.audit import get_scoped_audit_logs_for_user

        from arcamitte.permissions import can_view_audit_logs

        user = self.request.user
        if not can_view_audit_logs(user):
            raise PermissionDenied(
                _(
                    "Se requieren privilegios de Administrador o Auditor para consultar los registros de auditoría."
                )
            )
        qs = get_scoped_audit_logs_for_user(user).order_by("-created_at")

        query = self.request.GET.get("q", "").strip()
        if query:
            qs = qs.filter(
                models.Q(ip_address__icontains=query)
                | models.Q(details__icontains=query)
                | models.Q(email__icontains=query)
                | models.Q(document__file_hash__icontains=query)
                | models.Q(document__original_filename__icontains=query)
            )

        action = self.request.GET.get("action", "").strip()
        if action:
            qs = qs.filter(action=action)

        return qs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        context["active_nav"] = "audit"
        context["query"] = self.request.GET.get("q", "")
        context["action_filter"] = self.request.GET.get("action", "")
        context["action_choices"] = DocumentAccessLog.Action.choices
        return context


class DashboardUOListView(LoginRequiredMixin, ListView):
    """
    Directorio de Unidades Organizativas que integran la malla de custodia.
    Restringido a Administradores Globales, Auditores Globales y Administradores de UO (ENS op.acc.2).
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/uo_list.html"
    context_object_name = "uos"

    def get_queryset(self) -> models.QuerySet[OrganizationalUnit]:
        from arcamitte.permissions import is_global_auditor

        user = self.request.user
        if is_global_admin(user) or is_global_auditor(user):
            base_qs = OrganizationalUnit.objects.all()
        elif is_uo_admin(user):
            base_qs = get_user_administered_uos(user)
        else:
            raise PermissionDenied(
                _("No dispone de privilegios administrativos para consultar el directorio de Unidades Organizativas.")
            )
        return (
            base_qs.annotate(
                active_members_count=models.Count(
                    "memberships",
                    filter=models.Q(memberships__is_active=True),
                )
            )
            .order_by("numeric_code")
        )

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        context["active_nav"] = "uos"
        context["administered_uo_ids"] = set(
            get_user_administered_uos(self.request.user).values_list("id", flat=True)
        )
        context["is_global_admin"] = is_global_admin(self.request.user)
        return context


class DashboardApiTokenView(LoginRequiredMixin, View):
    """
    Gestión de Tokens API para microservicios y clientes máquina a máquina (M2M).
    Permite generar tokens Zero-Knowledge con clave mostrada solo una vez.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/api_tokens.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        if not can_manage_api_tokens(request.user):
            raise PermissionDenied(
                _("Se requieren privilegios administrativos para gestionar API Tokens.")
            )

        tokens = (
            APIToken.objects.all()
            .select_related("created_by", "uo")
            .order_by("-created_at")
        )
        new_token = request.session.pop("new_raw_token", None)

        context = {
            "active_nav": "tokens",
            "tokens": tokens,
            "new_raw_token": new_token,
            "active_uos": OrganizationalUnit.objects.filter(is_active=True).order_by("numeric_code"),
        }
        response = render(request, self.template_name, context)
        return apply_no_store_headers(response) if new_token else response

    def post(self, request: HttpRequest) -> HttpResponse:
        if not can_manage_api_tokens(request.user):
            raise PermissionDenied(
                _("Se requieren privilegios administrativos para gestionar API Tokens.")
            )

        name = request.POST.get("name", "").strip()
        if not name:
            messages.error(
                request,
                _("Debe proporcionar un nombre o identificador para el servicio."),
            )
            return redirect("dashboard:api_tokens")

        allowed_scopes = set(APIToken.Scope.values)
        raw_scopes = request.POST.getlist("scopes")
        scopes = [s for s in raw_scopes if s in allowed_scopes]
        if raw_scopes and len(scopes) != len(raw_scopes):
            messages.error(request, _("Se especificaron scopes de API no válidos."))
            return redirect("dashboard:api_tokens")
        if not scopes:
            scopes = [APIToken.Scope.DOCUMENTS_CREATE, APIToken.Scope.DOCUMENTS_READ]

        try:
            rate_limit = max(1, min(10000, int(request.POST.get("rate_limit", 60))))
        except ValueError:
            rate_limit = 60

        # ENS op.acc.4: Limitar vigencia máxima de tokens M2M a 365 días
        try:
            validity_days = max(1, min(365, int(request.POST.get("validity_days", 180))))
        except ValueError:
            validity_days = 180

        raw_uo_id = (request.POST.get("uo_id") or "").strip()
        target_uo = None
        if raw_uo_id:
            target_uo = OrganizationalUnit.objects.filter(pk=raw_uo_id, is_active=True).first()
            if target_uo is None:
                messages.error(request, _("La Unidad Organizativa seleccionada no existe o está inactiva."))
                return redirect("dashboard:api_tokens")

        raw_allowed_ips = request.POST.get("allowed_ips", "").strip()
        try:
            allowed_ips = APIToken.normalize_allowed_ips(raw_allowed_ips)
        except ValidationError as exc:
            messages.error(request, "; ".join(exc.messages))
            return redirect("dashboard:api_tokens")

        expires_at = timezone.now() + datetime.timedelta(days=validity_days)

        token_obj, raw_secret = APIToken.generate_token(
            name=name,
            uo=target_uo,
            scopes=scopes,
            rate_limit=rate_limit,
            expires_at=expires_at,
            created_by=request.user,
            allowed_ips=allowed_ips,
        )

        # Registrar en logs de auditoría criptográfica del sistema
        client_ip = get_client_ip(request)
        record_audit_log(
            document=None,
            action=DocumentAccessLog.Action.TOKEN_API_CREADO,
            email=request.user.email or request.user.username,
            ip=client_ip,
            details={
                "token_id": token_obj.id,
                "token_name": token_obj.name,
                "prefix": token_obj.prefix,
                "scopes": scopes,
                "rate_limit": rate_limit,
                "allowed_ips": allowed_ips,
                "expires_at": expires_at.isoformat(),
                "created_by": request.user.username,
            },
        )
        dispatch_siem_event(
            event_type="token_created",
            details={"token_name": token_obj.name, "prefix": token_obj.prefix},
            actor=request.user.username,
            ip=client_ip,
        )
        logger.info(
            "[ARCAMITTE AUDIT] API Token generado satisfactoriamente por operador autenticado."
        )

        request.session["new_raw_token"] = raw_secret
        messages.success(
            request,
            _("API Token '%(name)s' generado correctamente.")
            % {"name": token_obj.name},
        )
        return redirect("dashboard:api_tokens")


class DashboardApiTokenRevokeView(LoginRequiredMixin, View):
    """
    Revocación inmediata e irreversible de un API Token.
    """

    login_url = "dashboard:login"

    def post(self, request: HttpRequest, token_id: int) -> HttpResponse:
        if not can_manage_api_tokens(request.user):
            raise PermissionDenied(
                _("Se requieren privilegios administrativos para revocar API Tokens.")
            )

        reason = request.POST.get("reason", "").strip() or str(
            _("Revocación manual por el operador")
        )
        token = get_object_or_404(APIToken, id=token_id)
        token.is_active = False
        token.revoked_at = timezone.now()
        token.revoked_by = request.user
        token.revocation_reason = reason
        token.save(
            update_fields=["is_active", "revoked_at", "revoked_by", "revocation_reason"]
        )

        # Registrar en logs de auditoría criptográfica del sistema
        client_ip = get_client_ip(request)
        record_audit_log(
            document=None,
            action=DocumentAccessLog.Action.TOKEN_API_REVOCADO,
            email=request.user.email or request.user.username,
            ip=client_ip,
            details={
                "token_id": token.id,
                "token_name": token.name,
                "prefix": token.prefix,
                "revoked_by": request.user.username,
                "reason": reason,
            },
        )
        dispatch_siem_event(
            event_type="token_revoked",
            details={
                "token_name": token.name,
                "prefix": token.prefix,
                "reason": reason,
            },
            actor=request.user.username,
            ip=client_ip,
        )
        logger.info(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
            "[ARCAMITTE AUDIT] API Token revocado: id=%s ('%s') por %s (IP: %s)",
            token.id,
            token.name,
            request.user.username,
            client_ip,
        )

        messages.warning(
            request,
            _("El API Token '%(name)s' ha sido revocado inmediatamente.")
            % {"name": token.name},
        )
        return redirect("dashboard:api_tokens")


class DashboardApiTokenDetailView(LoginRequiredMixin, View):
    """
    Vista de detalle e inspección forense de un API Token.
    Muestra metadatos completos, scopes, creador, métricas de consumo
    y trazabilidad completa de eventos en DocumentAccessLog.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/api_token_detail.html"

    def get(self, request: HttpRequest, token_id: int) -> HttpResponse:
        if not can_manage_api_tokens(request.user):
            raise PermissionDenied(
                _("Se requieren privilegios administrativos para auditar API Tokens.")
            )

        token = get_object_or_404(
            APIToken.objects.select_related("created_by", "uo", "revoked_by"),
            id=token_id,
        )

        raw_events = DocumentAccessLog.objects.filter(
            action__in=[
                DocumentAccessLog.Action.TOKEN_API_CREADO,
                DocumentAccessLog.Action.TOKEN_API_REVOCADO,
            ],
            details__icontains=f'"token_id": {token.id}',
        ).order_by("-created_at")
        token_events = []
        for e in raw_events:
            det = e.details
            if isinstance(det, str):
                try:
                    det = json.loads(det)
                except (json.JSONDecodeError, ValueError):
                    det = {}
            if isinstance(det, dict) and det.get("token_id") == token.id:
                e.details = det
                token_events.append(e)

        context = {
            "active_nav": "tokens",
            "token": token,
            "token_events": token_events,
        }
        return render(request, self.template_name, context)


class DashboardUOMembersAjaxView(LoginRequiredMixin, View):
    """
    Endpoint JSON para obtener buzón y personal activo de una UO
    para selección interactiva de destinatarios en el panel de control.
    """

    login_url = "dashboard:login"

    def get(self, request: HttpRequest, uo_id: int) -> JsonResponse:
        # Exigir pertenencia activa a alguna UO (o Global Admin) para evitar scraping anónimo multi-tenant
        if not is_global_admin(request.user) and not UserUOMembership.objects.filter(
            user=request.user, is_active=True, uo__is_active=True
        ).exists():
            return JsonResponse(
                {"error": _("No tiene autorización para consultar el directorio de Unidades Organizativas.")},
                status=403,
            )

        try:
            uo = OrganizationalUnit.objects.get(pk=uo_id, is_active=True)
        except OrganizationalUnit.DoesNotExist:
            return JsonResponse(
                {"error": _("Unidad Organizativa no encontrada.")}, status=404
            )

        memberships = (
            UserUOMembership.objects.filter(uo=uo, is_active=True, user__is_active=True)
            .exclude(user__email="")
            .select_related("user")
            .order_by("user__first_name", "user__last_name", "user__username")
        )

        is_same_uo_or_global = is_global_admin(request.user) or UserUOMembership.objects.filter(
            user=request.user, uo=uo, is_active=True
        ).exists()

        members_list = []
        member_emails = []
        for m in memberships:
            em = m.user.email.strip().lower()
            if em and em not in member_emails:
                member_emails.append(em)
                full_name = f"{m.user.first_name} {m.user.last_name}".strip()
                display_name = full_name or m.user.username
                item: dict[str, Any] = {
                    "name": display_name,
                    "email": em,
                }
                if is_same_uo_or_global:
                    item["id"] = m.user.id
                    item["username"] = m.user.username
                    item["role"] = m.role
                    item["role_display"] = str(m.get_role_display())
                members_list.append(item)

        return JsonResponse(
            {
                "uo_id": uo.id,
                "uo_alias": uo.alias,
                "uo_name": uo.name,
                "uo_email": uo.email or "",
                "member_emails": member_emails,
                "members": members_list,
            }
        )


class DashboardUOCreateView(LoginRequiredMixin, UserPassesTestMixin, View):
    """
    Creación de una nueva Unidad Organizativa (restringido a superusuarios).
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/uo_form.html"

    def test_func(self) -> bool:
        return is_global_admin(self.request.user)

    def get(self, request: HttpRequest) -> HttpResponse:
        form = OrganizationalUnitForm(is_global_admin=True)
        return render(
            request,
            self.template_name,
            {"form": form, "is_new": True, "active_nav": "uos"},
        )

    def post(self, request: HttpRequest) -> HttpResponse:
        form = OrganizationalUnitForm(request.POST, is_global_admin=True)
        if form.is_valid():
            uo = form.save()
            record_audit_log(
                document=None,
                action=DocumentAccessLog.Action.UO_CREADA,
                email=request.user.email or request.user.username,
                ip=get_client_ip(request),
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                origin_uo=uo,
                actor_username=request.user.username,
                details={"uo_alias": uo.alias, "numeric_code": uo.numeric_code},
            )
            messages.success(
                request,
                _("Unidad Organizativa %(alias)s creada exitosamente.")
                % {"alias": uo.alias},
            )
            return redirect("dashboard:uo_list")
        return render(
            request,
            self.template_name,
            {"form": form, "is_new": True, "active_nav": "uos"},
        )


class DashboardBatchImportView(LoginRequiredMixin, UserPassesTestMixin, View):
    """
    Carga masiva e idempotente de Unidades Organizativas y Usuarios vía archivo JSON.
    Restringido al Rol Maestro (Superusuario o Administrador Global).
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/batch_import.html"

    def test_func(self) -> bool:
        user = self.request.user
        return bool(user.is_authenticated and (is_global_admin(user)))

    def get(self, request: HttpRequest) -> HttpResponse:
        form = BatchImportForm()
        return render(
            request,
            self.template_name,
            {"form": form, "active_nav": "uos"},
        )

    def post(self, request: HttpRequest) -> HttpResponse:
        form = BatchImportForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data["json_file"]
            try:
                content = uploaded_file.read().decode("utf-8")
                data = json.loads(content)
                uos_count, users_count, notes = process_batch_import_json(data)
                record_audit_log(
                    document=None,
                    action=DocumentAccessLog.Action.CARGA_MASIVA_EJECUTADA,
                    email=request.user.email or request.user.username,
                    ip=get_client_ip(request),
                    user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                    actor_username=request.user.username,
                    details={
                        "uos_procesadas": uos_count,
                        "usuarios_procesados": users_count,
                    },
                )
                notes_preview = " | ".join(notes[:5])
                if len(notes) > 5:
                    notes_preview += f" ... (+{len(notes) - 5} operaciones más)"
                messages.success(
                    request,
                    _("Carga masiva completada exitosamente: %(uos)d UOs y %(users)d usuarios procesados. %(notes)s")
                    % {"uos": uos_count, "users": users_count, "notes": notes_preview},
                )
                return redirect("dashboard:uo_list")
            except UnicodeDecodeError:
                form.add_error("json_file", _("El archivo no tiene una codificación UTF-8 válida."))
            except json.JSONDecodeError:
                form.add_error("json_file", _("Error de sintaxis en el archivo JSON proporcionado."))
            except ValidationError as exc:
                msg = exc.message if hasattr(exc, "message") else str(exc)
                form.add_error(None, _("Error de validación del esquema: %(error)s") % {"error": msg})
            except Exception as exc:
                logger.error("[BATCH IMPORT ERROR] Fallo durante importación masiva: %s", exc, exc_info=True)
                form.add_error(
                    None,
                    _("Ocurrió un error interno al procesar el archivo. Consulte los registros de auditoría."),
                )

        return render(
            request,
            self.template_name,
            {"form": form, "active_nav": "uos"},
        )


class DashboardUOEditView(LoginRequiredMixin, View):
    """
    Edición de una Unidad Organizativa existente.
    Permitido para superusuarios (todos los campos) y Administradores de la propia UO (campos descriptivos).
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/uo_form.html"

    def get_uo(self, request: HttpRequest, uo_id: int) -> OrganizationalUnit:
        uo = get_object_or_404(OrganizationalUnit, pk=uo_id)
        if not is_uo_admin(request.user, uo):
            raise PermissionDenied(
                _("No tiene privilegios para administrar esta Unidad Organizativa.")
            )
        return uo

    def get(self, request: HttpRequest, uo_id: int) -> HttpResponse:
        uo = self.get_uo(request, uo_id)
        form = OrganizationalUnitForm(
            instance=uo, is_global_admin=is_global_admin(request.user)
        )
        return render(
            request,
            self.template_name,
            {"form": form, "uo": uo, "is_new": False, "active_nav": "uos"},
        )

    def post(self, request: HttpRequest, uo_id: int) -> HttpResponse:
        uo = self.get_uo(request, uo_id)
        form = OrganizationalUnitForm(
            request.POST,
            instance=uo,
            is_global_admin=is_global_admin(request.user),
        )
        if form.is_valid():
            form.save()
            record_audit_log(
                document=None,
                action=DocumentAccessLog.Action.UO_MODIFICADA,
                email=request.user.email or request.user.username,
                ip=get_client_ip(request),
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                actor_username=request.user.username,
                origin_uo=uo,
                details={"evento": "uo_editada", "uo_alias": uo.alias, "is_active": uo.is_active},
            )
            messages.success(
                request,
                _("Unidad Organizativa %(alias)s actualizada exitosamente.")
                % {"alias": uo.alias},
            )
            return redirect("dashboard:uo_list")
        return render(
            request,
            self.template_name,
            {"form": form, "uo": uo, "is_new": False, "active_nav": "uos"},
        )


class DashboardUOMembersView(LoginRequiredMixin, View):
    """
    Administración de personal y roles de una Unidad Organizativa.
    Permite incorporar miembros, cambiar roles, activar/desactivar y desvincular.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/uo_members.html"

    def get_uo(self, request: HttpRequest, uo_id: int) -> OrganizationalUnit:
        uo = get_object_or_404(OrganizationalUnit, pk=uo_id)
        if not is_uo_admin(request.user, uo):
            raise PermissionDenied(
                _(
                    "No tiene privilegios para administrar miembros en esta Unidad Organizativa."
                )
            )
        return uo

    def get(self, request: HttpRequest, uo_id: int) -> HttpResponse:
        uo = self.get_uo(request, uo_id)
        memberships = (
            UserUOMembership.objects.filter(uo=uo)
            .select_related("user")
            .order_by("user__username")
        )
        current_user_ids = memberships.values_list("user_id", flat=True)
        caller_is_global = is_global_admin(request.user)
        if caller_is_global:
            available_users = (
                User.objects.exclude(id__in=current_user_ids)
                .filter(is_active=True)
                .order_by("username")
            )
            other_active_memberships = {
                m.user_id: m.uo
                for m in UserUOMembership.objects.filter(is_active=True)
                .exclude(uo=uo)
                .select_related("uo")
            }
        else:
            # Aislamiento multi-tenant: un UO Admin solo ve usuarios sin membresías ni privilegios globales
            occupied_user_ids = UserUOMembership.objects.values_list("user_id", flat=True)
            available_users = (
                User.objects.exclude(id__in=current_user_ids)
                .exclude(id__in=occupied_user_ids)
                .exclude(arcamitte_profile__is_global_admin=True)
                .filter(is_active=True, is_superuser=False)
                .order_by("username")
            )
            other_active_memberships = {}

        available_users_data = [
            {
                "id": u.id,
                "username": u.username,
                "first_name": u.first_name or "",
                "last_name": u.last_name or "",
                "full_name": u.get_full_name() or "",
                "email": u.email or "",
                "is_occupied": u.id in other_active_memberships,
                "assigned_uo_alias": (
                    other_active_memberships[u.id].alias
                    if u.id in other_active_memberships
                    else ""
                ),
                "assigned_uo_name": (
                    other_active_memberships[u.id].name
                    if u.id in other_active_memberships
                    else ""
                ),
            }
            for u in available_users
        ]

        return render(
            request,
            self.template_name,
            {
                "uo": uo,
                "memberships": memberships,
                "available_users": available_users,
                "available_users_data": available_users_data,
                "available_users_json": json.dumps(available_users_data),
                "roles": UserUOMembership.Role.choices,
                "active_nav": "uos",
            },
        )

    def post(self, request: HttpRequest, uo_id: int) -> HttpResponse:
        uo = self.get_uo(request, uo_id)
        action = request.POST.get("action")
        caller_is_global = is_global_admin(request.user)

        if action == "add_member":
            user_id = request.POST.get("user_id")
            role = request.POST.get("role", UserUOMembership.Role.OPERATOR)
            if role not in dict(UserUOMembership.Role.choices):
                messages.error(request, _("Rol de Unidad Organizativa inválido."))
                return redirect("dashboard:uo_members", uo_id=uo.id)

            target_user = get_object_or_404(User, pk=user_id, is_active=True)

            # Salvaguarda jerárquica: un UO Admin no puede añadir Global Admins ni usuarios con vínculos en otras UOs
            if not caller_is_global:
                if is_global_admin(target_user) or target_user.is_superuser:
                    raise PermissionDenied(
                        _("No tiene privilegios para incorporar un Administrador Global a una UO.")
                    )
                if UserUOMembership.objects.filter(user=target_user).exclude(uo=uo).exists():
                    raise PermissionDenied(
                        _("El usuario pertenece o perteneció a otra Unidad Organizativa. Solicite la transferencia a un Administrador Global.")
                    )

            # Salvaguarda de Exclusividad: Un usuario no puede asignarse si ya tiene otra UO activa asignada
            existing_other = (
                UserUOMembership.objects.filter(user=target_user, is_active=True)
                .exclude(uo=uo)
                .select_related("uo")
                .first()
            )
            if existing_other:
                messages.error(
                    request,
                    _(
                        "El usuario %(username)s ya se encuentra asignado a otra Unidad Organizativa activa. "
                        "Debe ser desvinculado previamente antes de reasignarlo."
                    )
                    % {"username": target_user.username},
                )
                return redirect("dashboard:uo_members", uo_id=uo.id)

            membership, created = UserUOMembership.objects.get_or_create(
                user=target_user,
                uo=uo,
                defaults={"role": role, "is_active": True},
            )
            if not created:
                membership.role = role
                membership.is_active = True
                membership.save(update_fields=["role", "is_active"])
            record_audit_log(
                document=None,
                action=DocumentAccessLog.Action.UO_MODIFICADA,
                email=request.user.email or request.user.username,
                ip=get_client_ip(request),
                origin_uo=uo,
                details={
                    "evento": "miembro_anadido",
                    "target_username": target_user.username,
                    "role": role,
                    "uo_alias": uo.alias,
                },
            )
            messages.success(
                request,
                _("Usuario %(username)s asignado a %(alias)s.")
                % {"username": target_user.username, "alias": uo.alias},
            )

        elif action == "update_role":
            membership_id = request.POST.get("membership_id")
            new_role = request.POST.get("role")
            membership = get_object_or_404(UserUOMembership, pk=membership_id, uo=uo)

            # Salvaguarda jerárquica: un no-superusuario no puede modificar el rol de un superusuario
            if is_global_admin(membership.user) and not caller_is_global:
                messages.error(
                    request,
                    _(
                        "No tiene privilegios suficientes para modificar el rol de un superusuario del sistema."
                    ),
                )
                return redirect("dashboard:uo_members", uo_id=uo.id)

            # Salvaguarda: Un administrador no puede degradar su propio rol si es el único admin o sin ser superusuario
            if (
                membership.user == request.user
                and membership.role == UserUOMembership.Role.ADMIN
                and new_role != UserUOMembership.Role.ADMIN
                and not caller_is_global
            ):
                messages.error(
                    request,
                    _(
                        "Por motivos de seguridad operativa, no puede revocar sus propios privilegios de administrador en esta Unidad Organizativa. Esta acción debe ser ejecutada por otro administrador o un superusuario."
                    ),
                )
                return redirect("dashboard:uo_members", uo_id=uo.id)

            if new_role in dict(UserUOMembership.Role.choices):
                old_role = membership.role
                membership.role = new_role
                membership.save(update_fields=["role"])
                from arcamitte.services import revoke_user_sessions, sync_user_role_permissions

                sync_user_role_permissions(membership.user)
                if old_role != new_role and membership.user != request.user:
                    revoke_user_sessions(membership.user)
                record_audit_log(
                    document=None,
                    action=DocumentAccessLog.Action.MIEMBRO_UO_MODIFICADO,
                    email=request.user.email or request.user.username,
                    ip=get_client_ip(request),
                    user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                    actor_username=request.user.username,
                    origin_uo=uo,
                    details={
                        "evento": "rol_actualizado",
                        "target_username": membership.user.username,
                        "old_role": old_role,
                        "new_role": new_role,
                        "uo_alias": uo.alias,
                    },
                )
                messages.success(
                    request,
                    _("Rol de %(username)s actualizado a %(role)s.")
                    % {
                        "username": membership.user.username,
                        "role": membership.get_role_display(),
                    },
                )

        elif action == "toggle_active":
            membership_id = request.POST.get("membership_id")
            membership = get_object_or_404(UserUOMembership, pk=membership_id, uo=uo)

            # Salvaguarda jerárquica: un no-superusuario no puede desactivar la membresía de un superusuario
            if is_global_admin(membership.user) and not caller_is_global:
                messages.error(
                    request,
                    _(
                        "No tiene privilegios suficientes para modificar el estado de un superusuario del sistema."
                    ),
                )
                return redirect("dashboard:uo_members", uo_id=uo.id)

            # Salvaguarda: No es posible desactivar la propia membresía
            if membership.user == request.user and not caller_is_global:
                messages.error(
                    request,
                    _(
                        "Por motivos de seguridad operativa, no puede desactivar su propia membresía en esta Unidad Organizativa."
                    ),
                )
                return redirect("dashboard:uo_members", uo_id=uo.id)

            # Exclusividad al reactivar: impedir re-vincular a un usuario ya asignado a otra UO activa
            if not membership.is_active:
                other_active = (
                    UserUOMembership.objects.filter(
                        user=membership.user, is_active=True
                    )
                    .exclude(uo=uo)
                    .exists()
                )
                if other_active:
                    messages.error(
                        request,
                        _(
                            "No se puede reactivar la membresía: el usuario pertenece actualmente a otra Unidad Organizativa activa."
                        ),
                    )
                    return redirect("dashboard:uo_members", uo_id=uo.id)

            membership.is_active = not membership.is_active
            membership.save(update_fields=["is_active"])
            from arcamitte.services import revoke_user_sessions, sync_user_role_permissions

            sync_user_role_permissions(membership.user)
            if not membership.is_active and membership.user != request.user:
                revoke_user_sessions(membership.user)
            record_audit_log(
                document=None,
                action=DocumentAccessLog.Action.MIEMBRO_UO_MODIFICADO,
                email=request.user.email or request.user.username,
                ip=get_client_ip(request),
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                actor_username=request.user.username,
                origin_uo=uo,
                details={
                    "evento": "membresia_toggle_active",
                    "target_username": membership.user.username,
                    "is_active": membership.is_active,
                    "uo_alias": uo.alias,
                },
            )
            state_str = _("activada") if membership.is_active else _("desactivada")
            messages.info(
                request,
                _("Membresía de %(username)s %(state)s.")
                % {
                    "username": membership.user.username,
                    "state": state_str,
                },
            )

        elif action == "remove_member":
            membership_id = request.POST.get("membership_id")
            membership = get_object_or_404(UserUOMembership, pk=membership_id, uo=uo)

            # Salvaguarda jerárquica: un no-superusuario no puede desvincular a un superusuario
            if is_global_admin(membership.user) and not is_global_admin(request.user):
                messages.error(
                    request,
                    _(
                        "No tiene privilegios suficientes para desvincular a un superusuario del sistema."
                    ),
                )
                return redirect("dashboard:uo_members", uo_id=uo.id)

            # Salvaguarda: No es posible auto-expulsarse de la UO
            if membership.user == request.user and not is_global_admin(request.user):
                messages.error(
                    request,
                    _(
                        "Por motivos de seguridad operativa, no puede auto-expulsarse de esta Unidad Organizativa. Solicite la retirada a otro administrador o a un superusuario."
                    ),
                )
                return redirect("dashboard:uo_members", uo_id=uo.id)

            target_removed_user = membership.user
            username = target_removed_user.username
            membership.delete()
            from arcamitte.services import revoke_user_sessions, sync_user_role_permissions

            sync_user_role_permissions(target_removed_user)
            if target_removed_user != request.user:
                revoke_user_sessions(target_removed_user)
            record_audit_log(
                document=None,
                action=DocumentAccessLog.Action.MIEMBRO_UO_ELIMINADO,
                email=request.user.email or request.user.username,
                ip=get_client_ip(request),
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                actor_username=request.user.username,
                origin_uo=uo,
                details={
                    "evento": "miembro_retirado",
                    "target_username": username,
                    "uo_alias": uo.alias,
                },
            )
            messages.warning(
                request,
                _("Usuario %(username)s retirado de %(alias)s.")
                % {"username": username, "alias": uo.alias},
            )

        return redirect("dashboard:uo_members", uo_id=uo.id)


class DashboardUserListView(LoginRequiredMixin, View):
    """
    Listado y gestión de usuarios.
    Superusuarios: visión y gestión global de todos los usuarios.
    Administradores de UO: gestión de los usuarios que forman parte de sus UOs.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/user_list.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        if is_global_admin(request.user):
            users = (
                User.objects.all()
                .select_related("arcamitte_profile")
                .prefetch_related("uo_memberships__uo")
                .order_by("username")
            )
            can_create_user = True
        else:
            admin_uos = get_user_administered_uos(request.user)
            if not admin_uos.exists():
                raise PermissionDenied(
                    _(
                        "No tiene permisos para administrar usuarios ni Unidades Organizativas."
                    )
                )
            users = (
                User.objects.filter(
                    uo_memberships__uo__in=admin_uos,
                    uo_memberships__is_active=True,
                )
                .distinct()
                .select_related("arcamitte_profile")
                .prefetch_related("uo_memberships__uo")
                .order_by("username")
            )
            can_create_user = True

        return render(
            request,
            self.template_name,
            {
                "users": users,
                "can_create_user": can_create_user,
                "active_nav": "users",
            },
        )


class DashboardUserCreateView(LoginRequiredMixin, View):
    """
    Alta de un nuevo usuario en la plataforma.
    Genera automáticamente una contraseña temporal robusta y la remite por email.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/user_form.html"

    def get_admin_uos(self, request: HttpRequest) -> Any:
        if is_global_admin(request.user):
            return OrganizationalUnit.objects.all().order_by("numeric_code")
        return get_user_administered_uos(request.user)

    def get(self, request: HttpRequest) -> HttpResponse:
        admin_uos = self.get_admin_uos(request)
        if not is_global_admin(request.user) and not admin_uos.exists():
            raise PermissionDenied(_("No tiene permisos para crear usuarios."))

        form = UserManagementForm(
            is_global_admin=is_global_admin(request.user), current_user=request.user
        )
        return render(
            request,
            self.template_name,
            {
                "form": form,
                "is_new": True,
                "admin_uos": admin_uos,
                "roles": UserUOMembership.Role.choices,
                "active_nav": "users",
            },
        )

    def post(self, request: HttpRequest) -> HttpResponse:
        admin_uos = self.get_admin_uos(request)
        if not is_global_admin(request.user) and not admin_uos.exists():
            raise PermissionDenied(_("No tiene permisos para crear usuarios."))

        form = UserManagementForm(
            request.POST,
            is_global_admin=is_global_admin(request.user),
            current_user=request.user,
        )
        if form.is_valid():
            uo_id = request.POST.get("initial_uo")
            initial_role = request.POST.get(
                "initial_role", UserUOMembership.Role.OPERATOR
            )
            if initial_role not in dict(UserUOMembership.Role.choices):
                form.add_error(None, _("El rol inicial seleccionado no es válido."))
                return render(
                    request,
                    self.template_name,
                    {
                        "form": form,
                        "is_new": True,
                        "admin_uos": admin_uos,
                        "roles": UserUOMembership.Role.choices,
                        "active_nav": "users",
                    },
                    status=400,
                )

            selected_uo = None
            if uo_id:
                selected_uo = admin_uos.filter(pk=uo_id).first()
                if selected_uo is None:
                    form.add_error(
                        None,
                        _("No tiene permisos para asignar usuarios a la Unidad Organizativa indicada."),
                    )
                    return render(
                        request,
                        self.template_name,
                        {
                            "form": form,
                            "is_new": True,
                            "admin_uos": admin_uos,
                            "roles": UserUOMembership.Role.choices,
                            "active_nav": "users",
                        },
                        status=400,
                    )
            elif not is_global_admin(request.user):
                selected_uo = admin_uos.first()

            from django.db import transaction

            with transaction.atomic():
                user = form.save()
                user.set_unusable_password()
                user.save(update_fields=["password"])
                if selected_uo is not None:
                    UserUOMembership.objects.create(
                        user=user,
                        uo=selected_uo,
                        role=initial_role,
                        is_active=True,
                    )
                record_audit_log(
                    document=None,
                    action=DocumentAccessLog.Action.USUARIO_MODIFICADO,
                    email=request.user.email or request.user.username,
                    ip=get_client_ip(request),
                    origin_uo=selected_uo,
                    details={
                        "evento": "usuario_creado",
                        "target_username": user.username,
                        "initial_role": initial_role if selected_uo else "NONE",
                    },
                )

            if user.email:
                reset_user_password_and_notify(user, requested_by=request.user)
                messages.success(
                    request,
                    _(
                        "Usuario %(username)s creado exitosamente. Se ha remitido un enlace seguro de restablecimiento de un solo uso a su correo."
                    )
                    % {"username": user.username},
                )
            else:
                messages.warning(
                    request,
                    _(
                        "Usuario %(username)s creado sin correo electrónico. Deberá asignarle uno para remitirle la contraseña."
                    )
                    % {"username": user.username},
                )

            return redirect("dashboard:user_list")

        return render(
            request,
            self.template_name,
            {
                "form": form,
                "is_new": True,
                "admin_uos": admin_uos,
                "roles": UserUOMembership.Role.choices,
                "active_nav": "users",
            },
        )


class DashboardUserEditView(LoginRequiredMixin, View):
    """
    Edición de los datos de un usuario existente.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/user_form.html"

    def get_target_user(self, request: HttpRequest, user_id: int) -> User:
        target = get_object_or_404(User, pk=user_id)
        if is_global_admin(request.user):
            return target
        # Restricción jerárquica estricta: un usuario que no es superusuario jamás puede editar a un superusuario
        if is_global_admin(target):
            raise PermissionDenied(
                _(
                    "No tiene privilegios suficientes para administrar a un superusuario del sistema."
                )
            )
        admin_uos = get_user_administered_uos(request.user)
        if not UserUOMembership.objects.filter(
            user=target, uo__in=admin_uos, is_active=True, uo__is_active=True
        ).exists():
            raise PermissionDenied(
                _("No tiene permisos para administrar a este usuario.")
            )
        if UserUOMembership.objects.filter(
            user=target, is_active=True
        ).exclude(uo__in=admin_uos).exists():
            raise PermissionDenied(
                _("No puede administrar usuarios con membresía activa en otra Unidad Organizativa.")
            )
        return target

    def get(self, request: HttpRequest, user_id: int) -> HttpResponse:
        target = self.get_target_user(request, user_id)
        form = UserManagementForm(
            instance=target,
            is_global_admin=is_global_admin(request.user),
            current_user=request.user,
        )
        return render(
            request,
            self.template_name,
            {
                "form": form,
                "target_user": target,
                "is_new": False,
                "active_nav": "users",
            },
        )

    def post(self, request: HttpRequest, user_id: int) -> HttpResponse:
        target = self.get_target_user(request, user_id)
        was_active = target.is_active
        was_global_admin = is_global_admin(target)
        form = UserManagementForm(
            request.POST,
            instance=target,
            is_global_admin=is_global_admin(request.user),
            current_user=request.user,
        )
        if form.is_valid():
            updated_user = form.save()
            now_global_admin = is_global_admin(updated_user)
            if (was_active and not updated_user.is_active) or (was_global_admin and not now_global_admin):
                from arcamitte.services import revoke_user_sessions

                revoke_user_sessions(updated_user)
            record_audit_log(
                document=None,
                action=DocumentAccessLog.Action.USUARIO_MODIFICADO,
                email=request.user.email or request.user.username,
                ip=get_client_ip(request),
                details={
                    "evento": "usuario_actualizado",
                    "target_username": updated_user.username,
                    "is_active": updated_user.is_active,
                },
            )
            messages.success(
                request,
                _("Usuario %(username)s actualizado exitosamente.")
                % {"username": target.username},
            )
            return redirect("dashboard:user_list")
        return render(
            request,
            self.template_name,
            {
                "form": form,
                "target_user": target,
                "is_new": False,
                "active_nav": "users",
            },
        )


class DashboardUserResetPasswordView(LoginRequiredMixin, View):
    """
    Acción administrativa para resetear la contraseña de un usuario, generando una clave
    temporal aleatoria y forzando el cambio en el próximo acceso.
    """

    login_url = "dashboard:login"

    def post(self, request: HttpRequest, user_id: int) -> HttpResponse:
        target = get_object_or_404(User, pk=user_id)
        if not is_global_admin(request.user):
            # Restricción jerárquica estricta: un usuario que no es superusuario no puede resetear a un superusuario
            if is_global_admin(target):
                raise PermissionDenied(
                    _(
                        "No tiene privilegios suficientes para resetear la contraseña de un superusuario del sistema."
                    )
                )
            admin_uos = get_user_administered_uos(request.user)
            if not UserUOMembership.objects.filter(
                user=target, uo__in=admin_uos, is_active=True, uo__is_active=True
            ).exists() or UserUOMembership.objects.filter(
                user=target, is_active=True
            ).exclude(uo__in=admin_uos).exists():
                raise PermissionDenied(
                    _("No tiene permisos para resetear la contraseña de este usuario.")
                )

        ok, msg = reset_user_password_and_notify(
            target,
            requested_by=request.user,
            client_ip=get_client_ip(request),
            user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
        )
        if ok:
            messages.success(request, msg)
        else:
            messages.error(request, msg)

        return redirect_to_next_or_default(
            request, default_url=reverse("dashboard:user_list")
        )


class DashboardPasswordResetRequestView(View):
    """
    Autoservicio público «¿Olvidó su contraseña?».
    Envía un enlace firmado de un solo uso y vigencia limitada (sin sobrescribir la
    contraseña actual ni invalidar sesiones activas antes de verificar el correo).
    """

    template_name = "arcamitte/password_reset_request.html"
    max_requests_per_window = 5
    window_seconds = 300

    def get(self, request: HttpRequest) -> HttpResponse:
        form = PasswordResetRequestForm()
        return render(request, self.template_name, {"form": form})

    def post(self, request: HttpRequest) -> HttpResponse:
        client_ip = get_client_ip(request) or "unknown"
        flood_key = f"arcamitte_pwd_reset_flood_{client_ip}"
        if cache.add(flood_key, 1, timeout=self.window_seconds):
            req_count = 1
        else:
            try:
                req_count = int(cache.incr(flood_key))
            except ValueError:
                cache.set(flood_key, 1, timeout=self.window_seconds)
                req_count = 1

        if req_count > self.max_requests_per_window:
            messages.error(
                request,
                _(
                    "Ha superado el límite de solicitudes de recuperación. Por favor, espere unos minutos antes de reintentar."
                ),
            )
            form = PasswordResetRequestForm(request.POST)
            return render(request, self.template_name, {"form": form}, status=429)

        form = PasswordResetRequestForm(request.POST)
        if form.is_valid():
            identity = form.cleaned_data["identity"]
            user = User.objects.filter(
                models.Q(username__iexact=identity) | models.Q(email__iexact=identity)
            ).first()
            if user and user.email and user.is_active:
                from django.contrib.auth.tokens import default_token_generator
                from django.utils.encoding import force_bytes
                from django.utils.http import urlsafe_base64_encode

                from arcamitte.models import OutboundJob
                from arcamitte.outbox import enqueue_email_job

                uidb64 = urlsafe_base64_encode(force_bytes(user.pk))
                reset_token = default_token_generator.make_token(user)
                confirm_path = reverse(
                    "dashboard:password_reset_confirm",
                    kwargs={"uidb64": uidb64, "token": reset_token},
                )
                base_url = getattr(settings, "ARCAMITTE_BASE_URL", "").rstrip("/")
                reset_url = (
                    f"{base_url}{confirm_path}"
                    if base_url
                    else request.build_absolute_uri(confirm_path)
                )
                enqueue_email_job(
                    subject=str(_("Restablecimiento de contraseña - Arcamitte")),
                    message=(
                        f"Hola {user.get_full_name() or user.username},\n\n"
                        f"Se ha solicitado el restablecimiento de contraseña para su cuenta en Arcamitte.\n"
                        f"Su contraseña actual NO ha sido modificada.\n\n"
                        f"Para establecer una nueva contraseña, utilice el siguiente enlace firmado de un solo uso:\n"
                        f"{reset_url}\n\n"
                        f"Si usted no solicitó este cambio, puede ignorar este mensaje con total seguridad.\n"
                    ),
                    from_email=getattr(
                        settings, "DEFAULT_FROM_EMAIL", "no-reply@arcamitte.local"
                    ),
                    recipient_list=[user.email],
                    priority=OutboundJob.Priority.HIGH,
                    fail_silently=True,
                )

            messages.success(
                request,
                _(
                    "Si la cuenta indicada existe y dispone de un correo configurado, se ha enviado un enlace firmado de recuperación."
                ),
            )
            return redirect("dashboard:login")

        return render(request, self.template_name, {"form": form})


class DashboardPasswordResetConfirmView(View):
    """
    Confirma un enlace firmado de restablecimiento de contraseña (single-use token)
    y actualiza la credencial validando políticas corporativas e historial.
    """

    template_name = "arcamitte/password_reset_confirm.html"

    def _resolve_user_and_token(
        self, uidb64: str, token: str
    ) -> Any:
        from django.contrib.auth.tokens import default_token_generator
        from django.utils.encoding import force_str
        from django.utils.http import urlsafe_base64_decode

        try:
            uid = force_str(urlsafe_base64_decode(uidb64))
            user = User.objects.filter(pk=uid, is_active=True).first()
        except (TypeError, ValueError, OverflowError):
            return None
        if user and default_token_generator.check_token(user, token):
            return user
        return None

    def get(self, request: HttpRequest, uidb64: str, token: str) -> HttpResponse:
        user = self._resolve_user_and_token(uidb64, token)
        if not user:
            messages.error(
                request,
                _("El enlace de recuperación no es válido o ha caducado."),
            )
            return redirect("dashboard:password_reset_request")
        response = render(
            request,
            self.template_name,
            {"valid_link": True, "username": user.username},
        )
        return apply_no_store_headers(response)

    def post(self, request: HttpRequest, uidb64: str, token: str) -> HttpResponse:
        user = self._resolve_user_and_token(uidb64, token)
        if not user:
            messages.error(
                request,
                _("El enlace de recuperación no es válido o ha caducado."),
            )
            return redirect("dashboard:password_reset_request")

        new_password = request.POST.get("new_password", None)
        confirm_password = request.POST.get("confirm_password", None)
        errors: list[str] = []
        if not new_password or new_password != confirm_password:
            errors.append(str(_("Las contraseñas no coinciden.")))
        else:
            from django.contrib.auth.password_validation import validate_password

            try:
                validate_password(new_password, user=user)
            except ValidationError as exc:
                errors.extend(exc.messages)

        if errors:
            response = render(
                request,
                self.template_name,
                {"valid_link": True, "username": user.username, "errors": errors},
                status=400,
            )
            return apply_no_store_headers(response)

        from arcamitte.models import PasswordHistory
        from arcamitte.services import revoke_user_sessions

        user.set_password(new_password)
        user.save(update_fields=["password"])
        revoke_user_sessions(user)
        PasswordHistory.objects.create(user=user, hashed_password=user.password)
        profile = get_or_create_user_profile(user)
        profile.must_change_password = False
        profile.password_changed_at = timezone.now()
        profile.reset_failed_logins()
        profile.save(update_fields=["must_change_password", "password_changed_at", "updated_at"])

        record_audit_log(
            document=None,
            action=DocumentAccessLog.Action.PASSWORD_RESETEADO,
            email=user.email or user.username,
            ip=get_client_ip(request),
            user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
            actor_username=user.username,
            details={"evento": "password_restablecida_con_token"},
        )
        messages.success(
            request,
            _("Su contraseña ha sido restablecida con éxito. Ya puede iniciar sesión."),
        )
        return redirect("dashboard:login")


class DashboardPasswordChangeView(LoginRequiredMixin, View):
    """
    Formulario de actualización de contraseña.
    Obligatorio para cuentas con must_change_password=True y accesible voluntariamente.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/password_change.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        form = PasswordChangeCustomForm(user=request.user)
        profile = getattr(request.user, "arcamitte_profile", None)
        is_mandatory = profile.must_change_password if profile else False
        return render(
            request,
            self.template_name,
            {
                "form": form,
                "is_mandatory": is_mandatory,
            },
        )

    def post(self, request: HttpRequest) -> HttpResponse:
        form = PasswordChangeCustomForm(request.user, request.POST)
        if form.is_valid():
            new_password = form.cleaned_data["new_password"]
            request.user.set_password(new_password)
            request.user.save(update_fields=["password"])

            from arcamitte.services import record_password_change

            record_password_change(
                request.user,
                new_password,
                client_ip=get_client_ip(request),
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
            )

            update_session_auth_hash(request, request.user)
            profile = getattr(request.user, "arcamitte_profile", None)
            if profile and request.session.session_key:
                profile.current_session_key = request.session.session_key
                profile.save(update_fields=["current_session_key", "updated_at"])
            messages.success(request, _("Su contraseña ha sido actualizada con éxito."))
            return redirect("dashboard:home")

        profile = getattr(request.user, "arcamitte_profile", None)
        is_mandatory = profile.must_change_password if profile else False
        return render(
            request,
            self.template_name,
            {
                "form": form,
                "is_mandatory": is_mandatory,
            },
        )


def get_user_analytics_uos(user: Any) -> models.QuerySet[OrganizationalUnit]:
    """
    Retorna el conjunto de Unidades Organizativas sobre las que el usuario puede ver métricas analíticas.
    Administradores Globales y Auditores Globales: todas las UOs activas.
    Admins o Auditores de UO: sus UOs asignadas.
    """
    from arcamitte.permissions import is_global_auditor

    if not user or not user.is_authenticated:
        return OrganizationalUnit.objects.none()
    if is_global_admin(user) or is_global_auditor(user):
        return OrganizationalUnit.objects.filter(is_active=True).order_by(
            "numeric_code"
        )
    return (
        OrganizationalUnit.objects.filter(
            memberships__user=user,
            memberships__role__in=[
                UserUOMembership.Role.ADMIN,
                UserUOMembership.Role.AUDITOR,
            ],
            memberships__is_active=True,
            is_active=True,
        )
        .order_by("numeric_code")
        .distinct()
    )


class DashboardAnalyticsView(LoginRequiredMixin, TemplateView):
    """
    Panel de visualización analítica avanzada con Apache ECharts.
    Accesible para Superusuarios y Administradores / Auditores de UO.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/analytics.html"

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        if not request.user.is_authenticated:
            return redirect(self.login_url)
        from arcamitte.permissions import is_global_auditor

        analytics_uos = get_user_analytics_uos(request.user)
        if not (is_global_admin(request.user) or is_global_auditor(request.user)) and not analytics_uos.exists():
            raise PermissionDenied(
                _(
                    "No dispone de privilegios de analítica en ninguna Unidad Organizativa."
                )
            )
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        from arcamitte.permissions import is_global_auditor

        context = super().get_context_data(**kwargs)
        analytics_uos = get_user_analytics_uos(self.request.user)
        if is_global_admin(self.request.user) or is_global_auditor(self.request.user):
            analytics_users = User.objects.filter(is_active=True).order_by("username")
        else:
            analytics_users = (
                User.objects.filter(
                    models.Q(
                        uo_memberships__uo__in=analytics_uos,
                        uo_memberships__is_active=True,
                    )
                    | models.Q(pk=self.request.user.pk),
                    is_active=True,
                )
                .distinct()
                .order_by("username")
            )
        context["active_nav"] = "analytics"
        context["analytics_uos"] = analytics_uos
        context["analytics_users"] = analytics_users
        context["is_global_admin"] = is_global_admin(self.request.user)

        # Validación estricta por lista blanca de parámetros GET para prevenir XSS reflejado/DOM
        valid_ranges = {"7d", "14d", "30d", "90d", "180d", "365d", "1y", "all", "custom"}
        valid_uo_roles = {"all", "origin", "target"}
        valid_statuses = {"", "active", "consumed", "expired"}
        valid_policies = {
            "",
            EncryptedDocument.BurnPolicy.FIRST_ACCESS,
            EncryptedDocument.BurnPolicy.ALL_RECIPIENTS,
        }

        raw_range = self.request.GET.get("range", "14d").strip().lower()
        selected_range = raw_range if raw_range in valid_ranges else "14d"
        raw_uo_role = self.request.GET.get("uo_role", "all").strip().lower()
        selected_uo_role = raw_uo_role if raw_uo_role in valid_uo_roles else "all"
        raw_status = self.request.GET.get("status", "").strip().lower()
        selected_status = raw_status if raw_status in valid_statuses else ""
        raw_policy = self.request.GET.get("burn_policy", "").strip().upper()
        selected_burn_policy = raw_policy if raw_policy in valid_policies else ""

        def _clean_iso_date(val: str) -> str:
            try:
                return datetime.date.fromisoformat(val.strip()).isoformat()
            except ValueError:
                return ""

        selected_date_from = _clean_iso_date(self.request.GET.get("date_from", ""))
        selected_date_to = _clean_iso_date(self.request.GET.get("date_to", ""))
        selected_uo = self.request.GET.get("uo", "").strip()[:64]
        selected_user = self.request.GET.get("user", "").strip()[:150]

        context["selected_uo"] = selected_uo
        context["selected_uo_role"] = selected_uo_role
        context["selected_user"] = selected_user
        context["selected_range"] = selected_range
        context["selected_burn_policy"] = selected_burn_policy
        context["selected_status"] = selected_status
        context["selected_date_from"] = selected_date_from
        context["selected_date_to"] = selected_date_to
        context["initial_filters"] = {
            "range": selected_range,
            "uo": selected_uo,
            "uo_role": selected_uo_role,
            "user": selected_user,
            "burn_policy": selected_burn_policy,
            "status": selected_status,
            "date_from": selected_date_from,
            "date_to": selected_date_to,
        }
        context["burn_policy_choices"] = EncryptedDocument.BurnPolicy.choices
        return context


def filter_analytics_querysets(
    request: HttpRequest,
    analytics_uos: models.QuerySet[OrganizationalUnit],
) -> tuple[
    models.QuerySet[EncryptedDocument] | None,
    models.QuerySet[DocumentAccessLog] | None,
    OrganizationalUnit | None,
    dict[str, Any],
    JsonResponse | None,
]:
    """
    Delimita los QuerySets de Documentos y Logs según la matriz de autorización,
    filtros departamentales (incluyendo asientos sin UO de origen 'NONE'), usuario,
    política de destrucción BAR, estado y ventanas temporales.
    Retorna (docs_qs, logs_qs, target_uo_obj, meta, error_response).
    """
    requested_uo = request.GET.get("uo", "").strip().upper()
    target_uo_obj: OrganizationalUnit | None = None
    filter_no_origin_uo = requested_uo == "NONE"

    if requested_uo and not filter_no_origin_uo:
        # Búsqueda estrictamente acotada al perímetro autorizado del usuario (anti-oráculo cross-tenant)
        has_global_scope = is_global_admin(request.user) or is_global_auditor(request.user)
        uo_search_pool = (
            OrganizationalUnit.objects.filter(is_active=True)
            if has_global_scope
            else analytics_uos
        )
        target_uo_obj = uo_search_pool.filter(alias=requested_uo.upper()).first()
        if not target_uo_obj and requested_uo.isdigit():
            target_uo_obj = uo_search_pool.filter(
                numeric_code=int(requested_uo)
            ).first()
        if not target_uo_obj:
            target_uo_obj = uo_search_pool.filter(
                models.Q(alias__icontains=requested_uo)
                | models.Q(name__icontains=requested_uo)
            ).first()
        if not target_uo_obj:
            if not has_global_scope:
                return (
                    None,
                    None,
                    None,
                    {},
                    JsonResponse(
                        {
                            "error": _(
                                "No tiene permisos para consultar métricas de esta Unidad Organizativa."
                            )
                        },
                        status=403,
                    ),
                )
            return (
                None,
                None,
                None,
                {},
                JsonResponse(
                    {"error": _("Unidad Organizativa no encontrada.")}, status=404
                ),
            )

    docs_qs = EncryptedDocument.objects.select_related(
        "origin_uo", "target_uo", "uploaded_by"
    ).all()
    logs_qs = DocumentAccessLog.objects.select_related(
        "document", "origin_uo", "target_uo"
    ).all()

    # 1. Filtro Perimetral UO, Sin UO de Origen ("NONE") y Rol
    uo_role = request.GET.get("uo_role", "all").strip().lower()
    if filter_no_origin_uo:
        docs_qs = docs_qs.filter(origin_uo__isnull=True)
        logs_qs = logs_qs.filter(
            models.Q(origin_uo__isnull=True)
            & (
                models.Q(document__isnull=True)
                | models.Q(document__origin_uo__isnull=True)
            )
        )
        if not (is_global_admin(request.user) or is_global_auditor(request.user)):
            docs_qs = docs_qs.filter(
                models.Q(target_uo__in=analytics_uos)
                | models.Q(uploaded_by=request.user)
            )
            logs_qs = logs_qs.filter(
                models.Q(target_uo__in=analytics_uos)
                | models.Q(document__target_uo__in=analytics_uos)
                | models.Q(document__uploaded_by=request.user)
            )
    elif target_uo_obj:
        if uo_role == "origin":
            docs_qs = docs_qs.filter(origin_uo=target_uo_obj)
            logs_qs = logs_qs.filter(
                models.Q(origin_uo=target_uo_obj)
                | models.Q(document__origin_uo=target_uo_obj)
            )
        elif uo_role == "target":
            docs_qs = docs_qs.filter(target_uo=target_uo_obj)
            logs_qs = logs_qs.filter(
                models.Q(target_uo=target_uo_obj)
                | models.Q(document__target_uo=target_uo_obj)
            )
        else:
            docs_qs = docs_qs.filter(
                models.Q(origin_uo=target_uo_obj) | models.Q(target_uo=target_uo_obj)
            )
            logs_qs = logs_qs.filter(
                models.Q(origin_uo=target_uo_obj)
                | models.Q(target_uo=target_uo_obj)
                | models.Q(document__origin_uo=target_uo_obj)
                | models.Q(document__target_uo=target_uo_obj)
            )
    elif not (is_global_admin(request.user) or is_global_auditor(request.user)):
        docs_qs = docs_qs.filter(
            models.Q(origin_uo__in=analytics_uos)
            | models.Q(target_uo__in=analytics_uos)
        )
        logs_qs = logs_qs.filter(
            models.Q(origin_uo__in=analytics_uos)
            | models.Q(target_uo__in=analytics_uos)
            | models.Q(document__origin_uo__in=analytics_uos)
            | models.Q(document__target_uo__in=analytics_uos)
        )

    # 1.b Filtro por Usuario acotado al perímetro de UOs del solicitante
    requested_user = request.GET.get("user", "").strip()
    if requested_user:
        user_pool = (
            User.objects.all()
            if (is_global_admin(request.user) or is_global_auditor(request.user))
            else User.objects.filter(
                uo_memberships__uo__in=analytics_uos, uo_memberships__is_active=True
            ).distinct()
        )
        target_user = user_pool.filter(username__iexact=requested_user).first()
        if not target_user and requested_user.isdigit():
            target_user = user_pool.filter(pk=int(requested_user)).first()
        if target_user:
            docs_qs = docs_qs.filter(uploaded_by=target_user)
            user_log_q = models.Q(document__uploaded_by=target_user) | models.Q(
                email__iexact=target_user.username
            )
            if target_user.email:
                user_log_q |= models.Q(email__iexact=target_user.email)
            logs_qs = logs_qs.filter(user_log_q)
        else:
            matching_users = user_pool.filter(
                models.Q(username__icontains=requested_user)
                | models.Q(first_name__icontains=requested_user)
                | models.Q(last_name__icontains=requested_user)
                | models.Q(email__icontains=requested_user)
            )
            if matching_users.exists():
                docs_qs = docs_qs.filter(uploaded_by__in=matching_users)
                logs_qs = logs_qs.filter(
                    models.Q(document__uploaded_by__in=matching_users)
                    | models.Q(email__icontains=requested_user)
                )
            else:
                docs_qs = docs_qs.none()
                logs_qs = logs_qs.none()

    # 2. Filtro Política BAR
    burn_policy = request.GET.get("burn_policy", "").strip().upper()
    if burn_policy in [
        EncryptedDocument.BurnPolicy.FIRST_ACCESS,
        EncryptedDocument.BurnPolicy.ALL_RECIPIENTS,
    ]:
        docs_qs = docs_qs.filter(burn_policy=burn_policy)
        logs_qs = logs_qs.filter(document__burn_policy=burn_policy)

    # 3. Filtro Estado Documental
    now = timezone.now()
    status_val = request.GET.get("status", "").strip().lower()
    if status_val == "active":
        docs_qs = docs_qs.filter(is_consumed=False, expires_at__gt=now)
    elif status_val == "consumed":
        docs_qs = docs_qs.filter(is_consumed=True)
    elif status_val == "expired":
        docs_qs = docs_qs.filter(is_consumed=False, expires_at__lte=now)

    # 4. Filtro Temporal
    range_val = request.GET.get("range", "14d").strip().lower()
    date_from_str = request.GET.get("date_from", "").strip()
    date_to_str = request.GET.get("date_to", "").strip()

    start_date: datetime.date | None = None
    end_date: datetime.date | None = now.date()

    if date_from_str and date_to_str:
        try:
            start_date = datetime.date.fromisoformat(date_from_str)
            end_date = datetime.date.fromisoformat(date_to_str)
            if start_date > end_date:
                start_date, end_date = end_date, start_date
            # Acotar rango personalizado (anti-DoS / anti-Overflow de año 9999)
            min_allowed = datetime.date(2020, 1, 1)
            max_allowed = now.date() + datetime.timedelta(days=1)
            start_date = max(min_allowed, min(start_date, max_allowed))
            end_date = max(start_date, min(end_date, max_allowed))
            if (end_date - start_date).days > 1826:
                start_date = end_date - datetime.timedelta(days=1826)
            range_val = "custom"
        except ValueError:
            start_date = None
            end_date = now.date()

    if not start_date and range_val != "all":
        days_map = {
            "7d": 7,
            "14d": 14,
            "30d": 30,
            "90d": 90,
            "180d": 180,
            "365d": 365,
            "1y": 365,
        }
        days = days_map.get(range_val, 14)
        start_date = (now - datetime.timedelta(days=days - 1)).date()
        end_date = now.date()

    start_dt = (
        timezone.make_aware(datetime.datetime.combine(start_date, datetime.time.min))
        if start_date
        else None
    )
    end_dt = (
        timezone.make_aware(datetime.datetime.combine(end_date, datetime.time.max))
        if end_date
        else None
    )

    if start_dt:
        docs_qs = docs_qs.filter(created_at__gte=start_dt)
        logs_qs = logs_qs.filter(created_at__gte=start_dt)
    if end_dt:
        docs_qs = docs_qs.filter(created_at__lte=end_dt)
        logs_qs = logs_qs.filter(created_at__lte=end_dt)

    meta = {
        "range": range_val,
        "start_date": start_date.isoformat() if start_date else None,
        "end_date": end_date.isoformat() if end_date else None,
        "date_label": (
            f"{start_date.strftime('%d/%m/%Y')} - {end_date.strftime('%d/%m/%Y')}"
            if start_date and end_date
            else str(_("Histórico Completo"))
        ),
        "uo": requested_uo,
        "uo_role": uo_role,
        "user": requested_user,
        "burn_policy": burn_policy,
        "status": status_val,
    }

    return docs_qs, logs_qs, target_uo_obj, meta, None


class DashboardAnalyticsDataView(LoginRequiredMixin, View):
    """
    Endpoint JSON para proveer los datos agregados y series temporales a Apache ECharts.
    Aplica filtros multicriterio y aislamiento estricto por UO.
    """

    login_url = "dashboard:login"

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> JsonResponse:
        from arcamitte.permissions import is_global_auditor

        analytics_uos = get_user_analytics_uos(request.user)
        if not (is_global_admin(request.user) or is_global_auditor(request.user)) and not analytics_uos.exists():
            return JsonResponse(
                {"error": _("Acceso no autorizado a métricas analíticas.")}, status=403
            )

        docs_qs, logs_qs, target_uo_obj, meta, err_resp = filter_analytics_querysets(
            request, analytics_uos
        )
        if err_resp:
            return err_resp

        if docs_qs is None or logs_qs is None:
            return JsonResponse(
                {"error": _("Error al delimitar registros.")}, status=500
            )

        now = timezone.now()
        total_docs = docs_qs.count()
        consumed_docs = docs_qs.filter(is_consumed=True).count()
        active_docs = docs_qs.filter(is_consumed=False, expires_at__gt=now).count()
        expired_docs = docs_qs.filter(is_consumed=False, expires_at__lte=now).count()

        burn_rate = (
            round((consumed_docs / total_docs * 100), 1) if total_docs > 0 else 0.0
        )

        # Timeline adaptativo según rango de fechas
        from django.db.models.functions import TruncDate

        start_date = (
            datetime.date.fromisoformat(meta["start_date"])
            if meta["start_date"]
            else None
        )
        end_date = (
            datetime.date.fromisoformat(meta["end_date"])
            if meta["end_date"]
            else now.date()
        )

        if start_date and end_date:
            num_days = (end_date - start_date).days + 1
            if num_days <= 90:
                date_range = [
                    start_date + datetime.timedelta(days=i) for i in range(num_days)
                ]
                date_labels = [d.strftime("%d/%m") for d in date_range]

                created_counts = dict(
                    docs_qs.filter(
                        created_at__date__gte=start_date, created_at__date__lte=end_date
                    )
                    .annotate(day=TruncDate("created_at"))
                    .values("day")
                    .annotate(count=models.Count("id"))
                    .values_list("day", "count")
                )
                consumed_counts = dict(
                    docs_qs.filter(
                        is_consumed=True,
                        consumed_at__date__gte=start_date,
                        consumed_at__date__lte=end_date,
                    )
                    .annotate(day=TruncDate("consumed_at"))
                    .values("day")
                    .annotate(count=models.Count("id"))
                    .values_list("day", "count")
                )
                timeline_created = [created_counts.get(d, 0) for d in date_range]
                timeline_consumed = [consumed_counts.get(d, 0) for d in date_range]
            else:
                from django.db.models.functions import TruncMonth

                created_items = list(
                    docs_qs.filter(
                        created_at__date__gte=start_date, created_at__date__lte=end_date
                    )
                    .annotate(month=TruncMonth("created_at"))
                    .values("month")
                    .annotate(count=models.Count("id"))
                    .order_by("month")
                )
                consumed_items = list(
                    docs_qs.filter(
                        is_consumed=True,
                        consumed_at__date__gte=start_date,
                        consumed_at__date__lte=end_date,
                    )
                    .annotate(month=TruncMonth("consumed_at"))
                    .values("month")
                    .annotate(count=models.Count("id"))
                    .order_by("month")
                )
                cur = datetime.date(start_date.year, start_date.month, 1)
                months: list[datetime.date] = []
                while cur <= end_date:
                    months.append(cur)
                    if cur.month == 12:
                        cur = datetime.date(cur.year + 1, 1, 1)
                    else:
                        cur = datetime.date(cur.year, cur.month + 1, 1)
                date_labels = [m.strftime("%b %y") for m in months]
                c_map = {
                    item["month"].date().replace(day=1): item["count"]
                    for item in created_items
                    if item["month"]
                }
                d_map = {
                    item["month"].date().replace(day=1): item["count"]
                    for item in consumed_items
                    if item["month"]
                }
                timeline_created = [c_map.get(m, 0) for m in months]
                timeline_consumed = [d_map.get(m, 0) for m in months]
        else:
            from django.db.models.functions import TruncMonth

            created_items = list(
                docs_qs.annotate(month=TruncMonth("created_at"))
                .values("month")
                .annotate(count=models.Count("id"))
                .order_by("month")
            )
            consumed_items = list(
                docs_qs.filter(is_consumed=True)
                .annotate(month=TruncMonth("consumed_at"))
                .values("month")
                .annotate(count=models.Count("id"))
                .order_by("month")
            )
            all_months = sorted(
                list(
                    {
                        item["month"].date().replace(day=1)
                        for item in (created_items + consumed_items)
                        if item.get("month")
                    }
                )
            )
            if not all_months:
                date_labels = [now.strftime("%b %y")]
                timeline_created = [0]
                timeline_consumed = [0]
            else:
                date_labels = [m.strftime("%b %y") for m in all_months]
                c_map = {
                    item["month"].date().replace(day=1): item["count"]
                    for item in created_items
                    if item["month"]
                }
                d_map = {
                    item["month"].date().replace(day=1): item["count"]
                    for item in consumed_items
                    if item["month"]
                }
                timeline_created = [c_map.get(m, 0) for m in all_months]
                timeline_consumed = [d_map.get(m, 0) for m in all_months]

        # 3. Flujo entre UOs (Inter-UO Mesh)
        all_uos_map = {
            uo.id: uo.alias for uo in OrganizationalUnit.objects.filter(is_active=True)
        }
        flow_raw = (
            docs_qs.values("origin_uo_id", "target_uo_id")
            .annotate(count=models.Count("id"))
            .order_by("-count")[:15]
        )
        flows: list[dict[str, Any]] = []
        for item in flow_raw:
            orig = all_uos_map.get(
                item["origin_uo_id"], str(_("Desconocida / Personal"))
            )
            targ = all_uos_map.get(
                item["target_uo_id"], str(_("Destinatarios Externos"))
            )
            flows.append(
                {
                    "source": orig,
                    "target": targ,
                    "value": item["count"],
                }
            )

        # Top UOs por volumen entrante y saliente
        uo_aliases = list(analytics_uos.values_list("alias", flat=True)[:8])
        outbound_series: list[int] = []
        inbound_series: list[int] = []
        for alias in uo_aliases:
            outbound_series.append(docs_qs.filter(origin_uo__alias=alias).count())
            inbound_series.append(docs_qs.filter(target_uo__alias=alias).count())

        # 4. Estado de Custodia y Políticas BAR (Donut)
        custody_breakdown = [
            {"key": "active", "name": str(_("En Custodia Activa")), "value": active_docs},
            {"key": "consumed", "name": str(_("Destruido por Canje (BAR)")), "value": consumed_docs},
            {"key": "expired", "name": str(_("Caducado sin Acceso")), "value": expired_docs},
        ]

        policy_first_access = docs_qs.filter(
            burn_policy=EncryptedDocument.BurnPolicy.FIRST_ACCESS
        ).count()
        policy_all_recipients = docs_qs.filter(
            burn_policy=EncryptedDocument.BurnPolicy.ALL_RECIPIENTS
        ).count()
        policy_breakdown = [
            {
                "name": str(_("Primer Acceso (FIRST_ACCESS)")),
                "value": policy_first_access,
            },
            {
                "name": str(_("Múltiples Destinatarios (ALL_RECIPIENTS)")),
                "value": policy_all_recipients,
            },
        ]

        # 5. Incidentes y Bloqueos de Seguridad
        log_counts = dict(
            logs_qs.values("action")
            .annotate(count=models.Count("id"))
            .values_list("action", "count")
        )
        security_metrics = {
            "otp_solicitados": log_counts.get(
                DocumentAccessLog.Action.SOLICITUD_OTP, 0
            ),
            "otp_enviados": log_counts.get(DocumentAccessLog.Action.OTP_ENVIADO, 0),
            "descargas_exitosas": (
                log_counts.get(DocumentAccessLog.Action.DESCIFRADO_EXITOSO_BURN, 0)
                + log_counts.get(
                    DocumentAccessLog.Action.DESCIFRADO_PARCIAL_PRESERVADO, 0
                )
            ),
            "intentos_post_consumo": log_counts.get(
                DocumentAccessLog.Action.INTENTO_POST_CONSUMO, 0
            ),
            "otp_bloqueados": log_counts.get(
                DocumentAccessLog.Action.OTP_INVALIDO_BLOQUEADO, 0
            ),
            "finalizaciones_manuales": log_counts.get(
                DocumentAccessLog.Action.FINALIZACION_MANUAL, 0
            ),
            "auditorias_periciales": log_counts.get(
                DocumentAccessLog.Action.ADMIN_DESCARGA_PRESERVADA, 0
            ),
        }
        total_security_alerts = (
            security_metrics["intentos_post_consumo"]
            + security_metrics["otp_bloqueados"]
        )

        return JsonResponse(
            {
                "kpis": {
                    "total_documents": total_docs,
                    "active_documents": active_docs,
                    "consumed_documents": consumed_docs,
                    "expired_documents": expired_docs,
                    "burn_rate": burn_rate,
                    "total_events": logs_qs.count(),
                    "security_alerts": total_security_alerts,
                },
                "timeline": {
                    "labels": date_labels,
                    "created": timeline_created,
                    "consumed": timeline_consumed,
                },
                "uo_mesh": {
                    "categories": uo_aliases,
                    "outbound": outbound_series,
                    "inbound": inbound_series,
                    "flows": flows,
                },
                "custody": custody_breakdown,
                "policies": policy_breakdown,
                "security": security_metrics,
                "meta": meta,
                "scope_info": {
                    "is_global": (
                        is_global_admin(request.user)
                        or is_global_auditor(request.user)
                    )
                    and not target_uo_obj
                    and meta.get("uo") != "NONE",
                    "uo_alias": (
                        str(_("Sin UO de origen (Asientos Personales)"))
                        if meta.get("uo") == "NONE"
                        else (
                            target_uo_obj.alias
                            if target_uo_obj
                            else (
                                str(_("Global (Toda la Organización)"))
                                if (
                                    is_global_admin(request.user)
                                    or is_global_auditor(request.user)
                                )
                                else (
                                    analytics_uos.first().alias
                                    if analytics_uos.count() == 1
                                    else str(_("Mis UOs"))
                                )
                            )
                        )
                    ),
                },
            }
        )


class DashboardAnalyticsDrilldownView(LoginRequiredMixin, View):
    """
    Endpoint JSON para obtener el listado nominal de registros al hacer clic en gráficos o tarjetas KPI.
    Soporta filtros de rango temporal, UO, política BAR, estado y búsqueda de texto en vivo.
    """

    login_url = "dashboard:login"

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> JsonResponse:
        from arcamitte.permissions import is_global_auditor

        analytics_uos = get_user_analytics_uos(request.user)
        if not (is_global_admin(request.user) or is_global_auditor(request.user)) and not analytics_uos.exists():
            return JsonResponse({"error": _("Acceso no autorizado.")}, status=403)

        docs_qs, logs_qs, target_uo_obj, meta, err_resp = filter_analytics_querysets(
            request, analytics_uos
        )
        if err_resp:
            return err_resp

        if docs_qs is None or logs_qs is None:
            return JsonResponse(
                {"error": _("Error al delimitar registros.")}, status=500
            )

        # Filtro de búsqueda de texto en vivo
        q = request.GET.get("q", "").strip()
        if q:
            docs_qs = docs_qs.filter(
                models.Q(original_filename__icontains=q)
                | models.Q(file_hash__icontains=q)
                | models.Q(description__icontains=q)
                | models.Q(origin_uo__alias__icontains=q)
                | models.Q(target_uo__alias__icontains=q)
            )
            logs_qs = logs_qs.filter(
                models.Q(ip_address__icontains=q)
                | models.Q(email__icontains=q)
                | models.Q(details__icontains=q)
                | models.Q(document__original_filename__icontains=q)
                | models.Q(document__file_hash__icontains=q)
            )

        drill_type = request.GET.get("type", "").strip().lower()
        filter_val = request.GET.get("filter", "").strip()
        now = timezone.now()

        # 1. Asientos en Custodia Activa
        if drill_type in ["active", "en custodia activa", "active custody"]:
            docs = docs_qs.filter(is_consumed=False, expires_at__gt=now).order_by(
                "-created_at"
            )[:100]
            items = [self._format_doc(d) for d in docs]
            return JsonResponse(
                {
                    "mode": "documents",
                    "title": str(_("Documentos en Custodia Activa")),
                    "subtitle": str(
                        _("Archivos cifrados disponibles actualmente para canje seguro")
                    ),
                    "count": len(items),
                    "items": items,
                    "meta": meta,
                }
            )

        # 2. Asientos Consumidos / Incinerados
        elif drill_type in [
            "consumed",
            "destruido por canje (bar)",
            "destruido",
            "destroyed on redemption (bar)",
            "destroyed",
        ]:
            docs = docs_qs.filter(is_consumed=True).order_by("-consumed_at")[:100]
            items = [self._format_doc(d) for d in docs]
            return JsonResponse(
                {
                    "mode": "documents",
                    "title": str(_("Documentos Incinerados / Canjeados (BAR)")),
                    "subtitle": str(
                        _(
                            "Archivos destruidos físicamente de disco tras su descarga conforme a política"
                        )
                    ),
                    "count": len(items),
                    "items": items,
                    "meta": meta,
                }
            )

        # 3. Asientos Caducados sin Acceso
        elif drill_type in [
            "expired",
            "caducado sin acceso",
            "caducado",
            "expired without access",
        ]:
            docs = docs_qs.filter(is_consumed=False, expires_at__lte=now).order_by(
                "-expires_at"
            )[:100]
            items = [self._format_doc(d) for d in docs]
            return JsonResponse(
                {
                    "mode": "documents",
                    "title": str(_("Documentos Caducados sin Acceso")),
                    "subtitle": str(
                        _("Plazo de vigencia vencido sin haberse completado el canje")
                    ),
                    "count": len(items),
                    "items": items,
                    "meta": meta,
                }
            )

        # 4. Total de Asientos
        elif drill_type in ["total", "total_docs", "trámites totales"]:
            docs = docs_qs.order_by("-created_at")[:100]
            items = [self._format_doc(d) for d in docs]
            return JsonResponse(
                {
                    "mode": "documents",
                    "title": str(_("Total de Trámites en Custodia")),
                    "subtitle": str(
                        _(
                            "Todos los asientos bajo el perímetro y filtros seleccionados"
                        )
                    ),
                    "count": len(items),
                    "items": items,
                    "meta": meta,
                }
            )

        # 5. Incidentes y Bloqueos de Seguridad
        elif drill_type in [
            "security_alerts",
            "bloqueos",
            "sondas",
            "incidentes",
            "alertas",
        ]:
            alert_actions = [
                DocumentAccessLog.Action.INTENTO_POST_CONSUMO,
                DocumentAccessLog.Action.OTP_INVALIDO_BLOQUEADO,
            ]
            logs = logs_qs.filter(action__in=alert_actions).order_by("-created_at")[
                :100
            ]
            items = [self._format_log(log_entry) for log_entry in logs]
            return JsonResponse(
                {
                    "mode": "logs",
                    "title": str(_("Incidencias y Bloqueos de Seguridad")),
                    "subtitle": str(
                        _(
                            "Intentos sobre archivos ya quemados (BAR) y bloqueos por claves erróneas"
                        )
                    ),
                    "count": len(items),
                    "items": items,
                    "meta": meta,
                }
            )

        # 6. Métrica de Seguridad específica
        elif drill_type == "security_metric":
            val_lower = filter_val.lower()
            if (
                "post-consumo" in val_lower
                or "intento" in val_lower
                or "post" in val_lower
            ):
                action_filter = DocumentAccessLog.Action.INTENTO_POST_CONSUMO
                title = str(_("Intentos de Acceso Post-Consumo"))
                subtitle = str(
                    _(
                        "Accesos a documentos que ya fueron incinerados conforme a la política BAR"
                    )
                )
            elif "enviado" in val_lower or "sent" in val_lower:
                action_filter = DocumentAccessLog.Action.OTP_ENVIADO
                title = str(_("Códigos OTP Enviados"))
                subtitle = str(_("Verificaciones remitidas a buzones autorizados"))
            elif (
                "bloqueado" in val_lower
                or "fallido" in val_lower
                or "blocked" in val_lower
                or "locked" in val_lower
                or "otp" in val_lower
            ):
                action_filter = DocumentAccessLog.Action.OTP_INVALIDO_BLOQUEADO
                title = str(_("Bloqueos por Intentos OTP Fallidos"))
                subtitle = str(
                    _(
                        "Peticiones bloqueadas por reiteración de claves erróneas (protección anti-fuerza bruta)"
                    )
                )
            elif (
                "auditoría" in val_lower
                or "pericial" in val_lower
                or "audit" in val_lower
                or "forensic" in val_lower
            ):
                action_filter = DocumentAccessLog.Action.ADMIN_DESCARGA_PRESERVADA
                title = str(_("Descargas Periciales de Auditoría Legal"))
                subtitle = str(
                    _(
                        "Acceso administrativo especial registrado por inspectores o auditores"
                    )
                )
            elif "descarga" in val_lower or "ok" in val_lower or "download" in val_lower:
                action_filter = DocumentAccessLog.Action.DESCIFRADO_EXITOSO_BURN
                title = str(_("Descargas Exitosas y Canjes"))
                subtitle = str(_("Entregas confidenciales completadas legítimamente"))
            else:
                action_filter = None
                title = str(_("Registros Forenses de Seguridad"))
                subtitle = str(_("Trazabilidad perimetral del sistema"))

            if action_filter:
                logs = logs_qs.filter(action=action_filter).order_by("-created_at")[
                    :100
                ]
            else:
                logs = logs_qs.order_by("-created_at")[:100]
            items = [self._format_log(log_entry) for log_entry in logs]
            return JsonResponse(
                {
                    "mode": "logs",
                    "title": title,
                    "subtitle": subtitle,
                    "count": len(items),
                    "items": items,
                    "meta": meta,
                }
            )

        # 7. Flujos entre UOs
        elif drill_type in ["uo_outbound", "uo_inbound"]:
            uo_alias = filter_val.upper()
            if drill_type == "uo_outbound":
                docs = docs_qs.filter(origin_uo__alias=uo_alias).order_by(
                    "-created_at"
                )[:100]
                title = f"{_('Trámites Emitidos por UO')}: {uo_alias}"
                subtitle = str(
                    _(
                        "Documentos originados en este departamento hacia otras áreas o terceros"
                    )
                )
            else:
                docs = docs_qs.filter(target_uo__alias=uo_alias).order_by(
                    "-created_at"
                )[:100]
                title = f"{_('Trámites Recibidos por UO')}: {uo_alias}"
                subtitle = str(
                    _("Documentos dirigidos hacia esta dependencia organizativa")
                )

            items = [self._format_doc(d) for d in docs]
            return JsonResponse(
                {
                    "mode": "documents",
                    "title": title,
                    "subtitle": subtitle,
                    "count": len(items),
                    "items": items,
                    "meta": meta,
                }
            )

        # 8. Actividad en fecha específica (Timeline)
        elif drill_type == "timeline_date":
            date_str = filter_val
            target_date: datetime.date | None = None
            if "/" in date_str:
                parts = date_str.split("/")
                current_year = now.year
                try:
                    target_date = datetime.date(
                        current_year, int(parts[1]), int(parts[0])
                    )
                except (ValueError, IndexError):
                    target_date = None
            elif "-" in date_str:
                try:
                    target_date = datetime.date.fromisoformat(date_str)
                except ValueError:
                    target_date = None

            if target_date:
                docs = docs_qs.filter(
                    models.Q(created_at__date=target_date)
                    | models.Q(consumed_at__date=target_date)
                ).order_by("-created_at")[:100]
            else:
                docs = docs_qs.order_by("-created_at")[:100]

            items = [self._format_doc(d) for d in docs]
            return JsonResponse(
                {
                    "mode": "documents",
                    "title": f"{_('Actividad Documental del')} {filter_val}",
                    "subtitle": str(_("Asientos creados o consumidos en esta fecha")),
                    "count": len(items),
                    "items": items,
                    "meta": meta,
                }
            )

        # Por defecto
        docs = docs_qs.order_by("-created_at")[:100]
        items = [self._format_doc(d) for d in docs]
        return JsonResponse(
            {
                "mode": "documents",
                "title": str(_("Listado Nominal de Documentos")),
                "subtitle": str(
                    _("Asientos registrados bajo el perímetro y filtros seleccionados")
                ),
                "count": len(items),
                "items": items,
                "meta": meta,
            }
        )

    def _format_doc(self, doc: EncryptedDocument) -> dict[str, Any]:
        now = timezone.now()
        if doc.is_consumed:
            status_text = str(_("Destruido por Canje"))
            status_badge = "secondary"
        elif doc.expires_at <= now:
            status_text = str(_("Caducado"))
            status_badge = "danger"
        else:
            status_text = str(_("En Custodia Activa"))
            status_badge = "success"

        return {
            "id": doc.pk,
            "filename": doc.original_filename,
            "file_hash": doc.file_hash,
            "file_hash_short": f"{doc.file_hash[:10]}...{doc.file_hash[-6:]}",
            "origin_uo": doc.origin_uo.alias if doc.origin_uo else str(_("Sin UO")),
            "target_uo": (
                doc.target_uo.alias if doc.target_uo else str(_("Destinatario Externo"))
            ),
            "status_text": status_text,
            "status_badge": status_badge,
            "burn_policy": doc.get_burn_policy_display(),
            "created_at": timezone.localtime(doc.created_at).strftime("%d/%m/%Y %H:%M"),
            "expires_at": timezone.localtime(doc.expires_at).strftime("%d/%m/%Y %H:%M"),
            "consumed_at": (
                timezone.localtime(doc.consumed_at).strftime("%d/%m/%Y %H:%M")
                if doc.consumed_at
                else "-"
            ),
            "detail_url": reverse("dashboard:document_detail", args=[doc.file_hash]),
        }

    def _format_log(self, log: DocumentAccessLog) -> dict[str, Any]:
        is_alert = log.action in [
            DocumentAccessLog.Action.INTENTO_POST_CONSUMO,
            DocumentAccessLog.Action.OTP_INVALIDO_BLOQUEADO,
        ]
        return {
            "id": log.pk,
            "action_display": str(log.get_action_display() or log.action),
            "action_badge": (
                "danger"
                if is_alert
                else ("warning" if "admin" in log.action else "info")
            ),
            "is_alert": is_alert,
            "ip_address": log.ip_address or "-",
            "email": log.email or "-",
            "document_filename": (
                log.document.original_filename
                if log.document
                else str(_("Sin documento"))
            ),
            "document_hash_short": (
                f"{log.document.file_hash[:10]}..." if log.document else "-"
            ),
            "document_url": (
                reverse("dashboard:document_detail", args=[log.document.file_hash])
                if log.document
                else None
            ),
            "created_at": timezone.localtime(log.created_at).strftime(
                "%d/%m/%Y %H:%M:%S"
            ),
            "details": format_audit_details_text(log.details) or "-",
            "origin_uo": log.origin_uo.alias if log.origin_uo else "-",
        }


# ==============================================================================
# VISTAS DE SEGURIDAD PERIMETRAL, DESBLOQUEOS Y NO REPUDIO DE AUDITORÍA
# ==============================================================================


class DashboardUserUnlockView(LoginRequiredMixin, View):
    """
    Acción administrativa para desbloquear manualmente a un usuario cuya cuenta
    haya sido bloqueada temporalmente por fuerza bruta.
    """

    login_url = "dashboard:login"

    def post(self, request: HttpRequest, user_id: int) -> HttpResponse:
        target = get_object_or_404(User, pk=user_id)
        if not is_global_admin(request.user):
            if is_global_admin(target):
                raise PermissionDenied(
                    _(
                        "No tiene privilegios suficientes para desbloquear a un Administrador Global."
                    )
                )
            admin_uos = get_user_administered_uos(request.user)
            if not UserUOMembership.objects.filter(
                user=target, uo__in=admin_uos, is_active=True, uo__is_active=True
            ).exists() or UserUOMembership.objects.filter(
                user=target, is_active=True
            ).exclude(uo__in=admin_uos).exists():
                raise PermissionDenied(
                    _("No tiene permisos para desbloquear a este usuario.")
                )

        from arcamitte.services import unlock_user_account

        unlock_user_account(target, operator=request.user)
        messages.success(
            request,
            _(
                "La cuenta del usuario '%(username)s' ha sido desbloqueada con éxito."
            )
            % {"username": target.username},
        )

        return redirect_to_next_or_default(
            request, default_url=reverse("dashboard:user_list")
        )


class DashboardLockedUsersView(LoginRequiredMixin, View):
    """
    Panel centralizado para Superusuarios de cuentas de usuario bloqueadas,
    suspendidas o con alertas de intentos fallidos de autenticación (fuerza bruta).
    Permite desbloqueo reactivo inmediato (1-clic) y suspensión manual justificada.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/locked_users_list.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        if not is_global_admin(request.user):
            raise PermissionDenied(
                _(
                    "Se requieren privilegios de Superusuario para gestionar usuarios bloqueados."
                )
            )

        q = request.GET.get("q", "").strip()
        qs = User.objects.filter(
            models.Q(arcamitte_profile__locked_until__gt=timezone.now())
            | models.Q(arcamitte_profile__failed_login_attempts__gt=0)
            | models.Q(is_active=False)
        ).distinct()

        if q:
            qs = qs.filter(
                models.Q(username__icontains=q)
                | models.Q(email__icontains=q)
                | models.Q(first_name__icontains=q)
                | models.Q(last_name__icontains=q)
            )

        users = qs.order_by("-arcamitte_profile__locked_until", "-date_joined")

        context = {
            "active_nav": "locked_users",
            "users": users,
            "search_query": q,
            "total_locked": users.count(),
        }
        return render(request, self.template_name, context)


class DashboardUserManualLockView(LoginRequiredMixin, View):
    """
    Suspensión o bloqueo administrativo inmediato de una cuenta de usuario con
    constancia de justificación legal (ENS ALTO). Revoca de forma forzosa las
    sesiones activas en base de datos.
    """

    login_url = "dashboard:login"

    def post(self, request: HttpRequest, user_id: int) -> HttpResponse:
        if not is_global_admin(request.user):
            raise PermissionDenied(
                _("Se requieren privilegios de Superusuario para suspender cuentas.")
            )

        target = get_object_or_404(User, pk=user_id)
        if target == request.user:
            messages.error(
                request,
                _(
                    "Por salvaguarda operativa, no puede suspender su propia cuenta de superusuario."
                ),
            )
            return redirect("dashboard:locked_users")

        reason = request.POST.get("reason", "").strip()
        if not reason:
            messages.error(
                request,
                _(
                    "Debe proporcionar una justificación obligatoria para la suspensión administrativa."
                ),
            )
            return redirect("dashboard:locked_users")

        target.is_active = False
        target.save(update_fields=["is_active"])

        profile = get_or_create_user_profile(target)
        profile.locked_until = timezone.now() + datetime.timedelta(days=3650)

        # Revocar sesiones concurrentes activas
        if profile.current_session_key:
            from django.contrib.sessions.models import Session

            Session.objects.filter(session_key=profile.current_session_key).delete()
            profile.current_session_key = ""

        profile.save(
            update_fields=[
                "locked_until",
                "current_session_key",
                "updated_at",
            ]
        )

        client_ip = get_client_ip(request)
        record_audit_log(
            document=None,
            action=DocumentAccessLog.Action.BLOQUEO_USUARIO,
            email=target.email or target.username,
            ip=client_ip,
            details={
                "target_username": target.username,
                "operator": request.user.username,
                "reason": reason,
                "action": "suspension_manual",
            },
        )
        dispatch_siem_event(
            event_type="user_suspended",
            details={"target_username": target.username, "reason": reason},
            actor=request.user.username,
            ip=client_ip,
        )

        messages.warning(
            request,
            _(
                "La cuenta del usuario '%(username)s' ha sido suspendida administrativamente y sus sesiones activas revocadas."
            )
            % {"username": target.username},
        )
        return redirect("dashboard:locked_users")


class Dashboard2FAGovernanceView(LoginRequiredMixin, View):
    """
    Panel de Gobernanza de Segundo Factor (2FA / TOTP RFC 6238).
    Muestra métricas globales de adopción, auditoría de usuarios y permite forzar
    individualmente el segundo factor ('is_mfa_enforced') o resetear credenciales extraviadas.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/2fa_governance.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        if not can_manage_security_perimeter(request.user):
            raise PermissionDenied(
                _(
                    "Se requieren privilegios de Administrador Global de Seguridad para gestionar la gobernanza de 2FA."
                )
            )

        q = request.GET.get("q", "").strip()
        status_filter = request.GET.get("status", "").strip()
        policy = PlatformSecurityPolicy.get_solo()

        users_qs = (
            User.objects.all()
            .select_related("arcamitte_profile")
            .prefetch_related("uo_memberships__uo")
        )
        if q:
            users_qs = users_qs.filter(
                models.Q(username__icontains=q)
                | models.Q(email__icontains=q)
                | models.Q(first_name__icontains=q)
                | models.Q(last_name__icontains=q)
            )

        total_users = User.objects.count()
        totp_enabled_count = UserProfile.objects.filter(is_totp_enabled=True).count()
        totp_enforced_count = UserProfile.objects.filter(is_mfa_enforced=True).count()
        adoption_pct = (
            round((totp_enabled_count / total_users * 100), 1) if total_users > 0 else 0
        )

        mfa_staff_required = bool(
            getattr(settings, "ARCAMITTE_MFA_REQUIRED_FOR_STAFF", False)
        )
        user_list = []
        for u in users_qs.order_by("username"):
            profile = getattr(u, "arcamitte_profile", None)
            is_enabled = bool(profile and profile.is_totp_enabled)
            is_enforced = bool(profile and getattr(profile, "is_mfa_enforced", False))
            user_is_global = bool(
                u.is_active and profile and getattr(profile, "is_global_admin", False)
            )
            active_roles = {
                m.role
                for m in u.uo_memberships.all()
                if m.is_active and m.uo.is_active
            }
            user_is_global_auditor = bool(
                profile and getattr(profile, "is_global_auditor", False)
            )
            has_auditor_role = UserUOMembership.Role.AUDITOR in active_roles
            has_operator_role = UserUOMembership.Role.OPERATOR in active_roles
            is_required = (
                is_enabled
                or user_is_global
                or user_is_global_auditor
                or is_enforced
                or (UserUOMembership.Role.ADMIN in active_roles)
                or (mfa_staff_required and (u.is_staff or u.is_superuser))
                or (policy.mfa_enforced_for_auditors and has_auditor_role)
                or (policy.mfa_enforced_for_operators and has_operator_role)
                or (
                    getattr(policy, "mfa_enforced_for_all_users", True)
                    and not has_auditor_role
                    and not has_operator_role
                )
            )

            if status_filter == "active" and not is_enabled:
                continue
            if status_filter == "pending" and (not is_required or is_enabled):
                continue
            if status_filter == "optional" and is_required:
                continue

            user_list.append(
                {
                    "user": u,
                    "profile": profile,
                    "is_enabled": is_enabled,
                    "is_required": is_required,
                    "is_enforced": is_enforced,
                }
            )

        context = {
            "active_nav": "2fa_governance",
            "policy": policy,
            "users_data": user_list,
            "search_query": q,
            "status_filter": status_filter,
            "total_users": total_users,
            "totp_enabled_count": totp_enabled_count,
            "totp_enforced_count": totp_enforced_count,
            "adoption_pct": adoption_pct,
        }
        return render(request, self.template_name, context)

    def post(self, request: HttpRequest) -> HttpResponse:
        if not can_manage_security_perimeter(request.user):
            raise PermissionDenied(
                _(
                    "Se requieren privilegios de Administrador Global de Seguridad para gestionar la gobernanza de 2FA."
                )
            )

        action = request.POST.get("action")
        if action == "update_role_policies":
            policy = PlatformSecurityPolicy.get_solo()
            policy.mfa_enforced_for_auditors = (
                request.POST.get("mfa_enforced_for_auditors") == "on"
            )
            policy.mfa_enforced_for_operators = (
                request.POST.get("mfa_enforced_for_operators") == "on"
            )
            if "mfa_enforced_for_all_users" in request.POST or request.POST.get(
                "has_all_users_toggle"
            ):
                policy.mfa_enforced_for_all_users = (
                    request.POST.get("mfa_enforced_for_all_users") == "on"
                )
            policy.updated_by = request.user
            policy.save(
                update_fields=[
                    "mfa_enforced_for_auditors",
                    "mfa_enforced_for_operators",
                    "mfa_enforced_for_all_users",
                    "updated_by",
                    "updated_at",
                ]
            )
            client_ip = get_client_ip(request)
            record_audit_log(
                document=None,
                action=DocumentAccessLog.Action.GOBERNANZA_MODIFICADA,
                email=request.user.email or request.user.username,
                ip=client_ip,
                details={
                    "evento": "politica_2fa_global_actualizada",
                    "mfa_enforced_for_auditors": policy.mfa_enforced_for_auditors,
                    "mfa_enforced_for_operators": policy.mfa_enforced_for_operators,
                },
            )
            dispatch_siem_event(
                event_type="governance_policy_updated",
                details={
                    "mfa_enforced_for_auditors": policy.mfa_enforced_for_auditors,
                    "mfa_enforced_for_operators": policy.mfa_enforced_for_operators,
                },
                actor=request.user.username,
                ip=client_ip,
            )
            messages.success(
                request,
                _(
                    "Directivas de obligatoriedad de 2FA por rol actualizadas con éxito."
                ),
            )
            return redirect("dashboard:2fa_governance")

        user_id = request.POST.get("user_id")
        target_user = get_object_or_404(User, pk=user_id)
        profile = get_or_create_user_profile(target_user)

        new_enforced_state = not profile.is_mfa_enforced
        profile.is_mfa_enforced = new_enforced_state
        profile.save(update_fields=["is_mfa_enforced"])
        record_audit_log(
            document=None,
            action=DocumentAccessLog.Action.GOBERNANZA_MODIFICADA,
            email=request.user.email or request.user.username,
            ip=get_client_ip(request),
            details={
                "evento": "politica_2fa_individual_actualizada",
                "target_username": target_user.username,
                "is_mfa_enforced": new_enforced_state,
            },
        )

        action_name = (
            _("exigido")
            if new_enforced_state
            else _("liberado de exigencia individual")
        )
        messages.success(
            request,
            _("Segundo factor (2FA) %(action)s para el usuario '%(username)s'.")
            % {"action": action_name, "username": target_user.username},
        )
        return redirect("dashboard:2fa_governance")


class DashboardUserReset2FAView(LoginRequiredMixin, View):
    """
    Reseteo administrativo del segundo factor (2FA) para usuarios que hayan
    extraviado su dispositivo móvil o códigos de recuperación.
    """

    login_url = "dashboard:login"

    def post(self, request: HttpRequest, user_id: int) -> HttpResponse:
        if not can_manage_security_perimeter(request.user):
            raise PermissionDenied(
                _(
                    "Se requieren privilegios de Administrador Global de Seguridad para resetear credenciales 2FA."
                )
            )

        target = get_object_or_404(User, pk=user_id)
        reason = request.POST.get("reason", "").strip() or _(
            "Reseteo administrativo por extravío de autenticador"
        )

        reset_user_totp(target, operator=request.user, reason=reason)

        client_ip = get_client_ip(request)
        dispatch_siem_event(
            event_type="totp_admin_reset",
            details={"target_username": target.username, "reason": reason},
            actor=request.user.username,
            ip=client_ip,
        )

        messages.warning(
            request,
            _(
                "El segundo factor (2FA) de '%(username)s' ha sido reseteado. Deberá enrolar un nuevo autenticador en su próximo acceso."
            )
            % {"username": target.username},
        )
        return redirect_to_next_or_default(
            request, default_url=reverse("dashboard:2fa_governance")
        )


class DashboardIPBanListView(LoginRequiredMixin, UserPassesTestMixin, ListView):
    """
    Panel de gobernanza de la lista negra perimetral de direcciones IP bloqueadas.
    Exclusivo para superusuarios y administradores del sistema.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/ip_ban_list.html"
    context_object_name = "banned_ips"
    paginate_by = 25

    def test_func(self) -> bool:
        return is_global_admin(self.request.user)

    def get_queryset(self) -> Any:
        from arcamitte.models import BannedIP

        qs = BannedIP.objects.all().select_related("created_by").order_by("-created_at")
        query = self.request.GET.get("q", "").strip()
        if query:
            qs = qs.filter(
                models.Q(ip_address__icontains=query)
                | models.Q(reason__icontains=query)
            )
        status_filter = self.request.GET.get("status", "").strip()
        if status_filter == "active":
            qs = qs.filter(is_active=True)
        elif status_filter == "inactive":
            qs = qs.filter(is_active=False)
        return qs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        context["active_nav"] = "security_ips"
        context["query"] = self.request.GET.get("q", "")
        context["status_filter"] = self.request.GET.get("status", "")
        return context


class DashboardIPBanCreateView(LoginRequiredMixin, UserPassesTestMixin, View):
    """
    Incorporación manual de una IP a la lista negra con motivo y vigencia.
    """

    login_url = "dashboard:login"

    def test_func(self) -> bool:
        return is_global_admin(self.request.user)

    def post(self, request: HttpRequest) -> HttpResponse:
        ip_address = request.POST.get("ip_address", "").strip()
        reason = (
            request.POST.get("reason", "").strip() or "Bloqueo manual por administrador"
        )
        duration_hours_str = request.POST.get("duration_hours", "24").strip()

        try:
            duration_hours = int(duration_hours_str)
        except ValueError:
            duration_hours = 24

        import ipaddress

        try:
            ipaddress.ip_address(ip_address)
        except ValueError:
            messages.error(
                request,
                _(
                    "La dirección IP especificada no es una dirección IPv4 o IPv6 válida."
                ),
            )
            return redirect("dashboard:ip_ban_list")

        from arcamitte.services import ban_ip

        ban_ip(
            ip_address=ip_address,
            reason=reason,
            duration_hours=duration_hours if duration_hours > 0 else None,
            created_by=request.user,
        )
        messages.success(
            request,
            _("La dirección IP %(ip)s ha sido bloqueada correctamente.")
            % {"ip": ip_address},
        )
        return redirect("dashboard:ip_ban_list")


class DashboardIPBanUnbanView(LoginRequiredMixin, UserPassesTestMixin, View):
    """
    Revocación inmediata del baneo de una dirección IP (desbaneo).
    """

    login_url = "dashboard:login"

    def test_func(self) -> bool:
        return is_global_admin(self.request.user)

    def post(self, request: HttpRequest, pk: int) -> HttpResponse:
        from arcamitte.models import BannedIP

        banned_obj = get_object_or_404(BannedIP, pk=pk)
        from arcamitte.services import unban_ip

        unban_ip(banned_obj.ip_address, operator=request.user)
        messages.success(
            request,
            _(
                "El baneo sobre la dirección IP %(ip)s ha sido revocado."
            )
            % {"ip": banned_obj.ip_address},
        )
        return redirect("dashboard:ip_ban_list")


class DashboardAuditExportView(LoginRequiredMixin, View):
    """
    Genera y entrega una exportación forense certificada en CSV con recibo inmutable
    AuditExportReceipt y cálculo estricto del hash SHA-256 para garantizar el no repudio.
    """

    login_url = "dashboard:login"

    def post(self, request: HttpRequest) -> HttpResponse:
        from arcamitte.permissions import can_view_audit_logs
        from arcamitte.selectors.audit import get_scoped_audit_logs_for_user

        user = request.user
        if not can_view_audit_logs(user):
            raise PermissionDenied(
                _(
                    "Se requieren privilegios de Administrador o Auditor para exportar auditorías certificadas."
                )
            )
        qs = get_scoped_audit_logs_for_user(user).order_by("-created_at")

        query = request.POST.get("q", "").strip()
        if query:
            qs = qs.filter(
                models.Q(ip_address__icontains=query)
                | models.Q(details__icontains=query)
                | models.Q(email__icontains=query)
                | models.Q(document__file_hash__icontains=query)
                | models.Q(document__original_filename__icontains=query)
            )

        action = request.POST.get("action", "").strip()
        if action:
            qs = qs.filter(action=action)

        reason = (
            request.POST.get("reason", "").strip()
            or "Auditoría periódica de cumplimiento ENS"
        )
        client_ip = get_client_ip(request)

        from arcamitte.services import create_certified_audit_export

        csv_bytes, receipt = create_certified_audit_export(
            user=request.user,
            queryset=qs,
            filters={"query": query, "action": action},
            reason=reason,
            client_ip=client_ip,
        )

        filename = f"arcamitte_auditoria_certificada_{receipt.receipt_id}_{timezone.now().strftime('%Y%m%d_%H%M%S')}.csv"
        response = HttpResponse(csv_bytes, content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        response["X-Arcamitte-Receipt-ID"] = receipt.receipt_id
        response["X-Arcamitte-Export-Hash"] = receipt.export_hash
        apply_no_store_headers(response)
        return response


class DashboardAuditVerifyChainView(LoginRequiredMixin, View):
    """
    Verifica la integridad de la cadena criptográfica completa de logs (Hash Chaining).
    Identifica cualquier corrupción o manipulación no autorizada en la base de datos.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/audit_verify_chain.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        from arcamitte.permissions import can_verify_audit_chain
        from arcamitte.views import _allow_sliding_window_request

        if not can_verify_audit_chain(request.user):
            raise PermissionDenied(
                _(
                    "Se requieren privilegios de Auditor o Administrador para verificar la cadena criptográfica de auditoría."
                )
            )
        rate_key = f"arcamitte_verify_chain_rate_{request.user.pk}"
        allowed, _wait = _allow_sliding_window_request(rate_key, limit=10, window_seconds=60)
        if not allowed:
            return HttpResponse(
                _("Ha superado el límite de verificaciones de cadena por minuto."),
                status=429,
            )
        from arcamitte.services import verify_audit_log_chain

        result = verify_audit_log_chain()
        return render(
            request,
            self.template_name,
            {
                "active_nav": "audit",
                "result": result,
            },
        )


def _get_scoped_audit_receipts_for_user(user: Any) -> Any:
    """Restringe el acceso a AuditExportReceipt al perímetro autorizado del usuario."""
    from arcamitte.permissions import can_view_audit_logs, is_global_auditor

    if not can_view_audit_logs(user):
        raise PermissionDenied(
            _(
                "Se requieren privilegios de Administrador o Auditor para consultar recibos de auditoría."
            )
        )
    qs = AuditExportReceipt.objects.select_related("exported_by", "scope_uo")
    if is_global_admin(user) or is_global_auditor(user):
        return qs
    audited_uos = OrganizationalUnit.objects.filter(
        memberships__user=user,
        memberships__is_active=True,
        memberships__role__in=[
            UserUOMembership.Role.ADMIN,
            UserUOMembership.Role.AUDITOR,
        ],
        is_active=True,
    )
    return qs.filter(
        models.Q(exported_by=user) | models.Q(scope_uo__in=audited_uos)
    ).distinct()


class DashboardAuditReceiptListView(LoginRequiredMixin, ListView):
    """
    Directorio histórico de recibos oficiales de exportación de auditoría (AuditExportReceipt).
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/audit_receipt_list.html"
    context_object_name = "receipts"
    paginate_by = 25

    def get_queryset(self) -> Any:
        qs = _get_scoped_audit_receipts_for_user(self.request.user).order_by(
            "-created_at"
        )
        q = self.request.GET.get("q", "").strip()
        if q:
            qs = qs.filter(
                models.Q(receipt_id__icontains=q)
                | models.Q(export_hash__icontains=q)
                | models.Q(exported_by__username__icontains=q)
                | models.Q(reason__icontains=q)
            )
        return qs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        context["active_nav"] = "audit"
        context["query"] = self.request.GET.get("q", "")
        return context


class DashboardAuditVerifyReceiptView(LoginRequiredMixin, View):
    """
    Verificador de autenticidad y no repudio de exportaciones de auditoría.
    Permite contrastar un código de recibo, hash o archivo CSV subido contra la base de datos.
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/audit_verify_receipt.html"
    MAX_VERIFY_CSV_BYTES = 25 * 1024 * 1024  # 25 MB

    def _verify_scoped(
        self, user: Any, term: str, file_bytes: bytes | None = None
    ) -> dict[str, Any]:
        scoped_qs = _get_scoped_audit_receipts_for_user(user)
        clean_term = (term or "").strip()
        if not scoped_qs.filter(
            models.Q(receipt_id=clean_term.upper())
            | models.Q(export_hash=clean_term.lower())
        ).exists():
            return {
                "found": False,
                "is_valid": False,
                "error": str(
                    _(
                        "No se encontró ningún recibo oficial autorizado con el identificador o hash indicado."
                    )
                ),
            }
        from arcamitte.services import verify_export_receipt

        return verify_export_receipt(clean_term, file_bytes=file_bytes)

    def get(self, request: HttpRequest) -> HttpResponse:
        _get_scoped_audit_receipts_for_user(request.user)
        initial_term = request.GET.get("term", "").strip()
        result = None
        if initial_term:
            result = self._verify_scoped(request.user, initial_term)
        return render(
            request,
            self.template_name,
            {
                "active_nav": "audit",
                "term": initial_term,
                "result": result,
            },
        )

    def post(self, request: HttpRequest) -> HttpResponse:
        _get_scoped_audit_receipts_for_user(request.user)
        receipt_id_or_hash = request.POST.get("term", "").strip()
        uploaded_file = request.FILES.get("csv_file")
        file_bytes = None
        if uploaded_file:
            if getattr(uploaded_file, "size", 0) > self.MAX_VERIFY_CSV_BYTES:
                messages.error(
                    request,
                    _("El archivo CSV supera el tamaño máximo permitido para verificación (25 MB)."),
                )
                return render(
                    request,
                    self.template_name,
                    {"active_nav": "audit", "term": receipt_id_or_hash, "result": None},
                    status=400,
                )
            file_bytes = uploaded_file.read(self.MAX_VERIFY_CSV_BYTES + 1)
            if len(file_bytes) > self.MAX_VERIFY_CSV_BYTES:
                messages.error(
                    request,
                    _("El archivo CSV supera el tamaño máximo permitido para verificación (25 MB)."),
                )
                return render(
                    request,
                    self.template_name,
                    {"active_nav": "audit", "term": receipt_id_or_hash, "result": None},
                    status=400,
                )

        result = self._verify_scoped(
            request.user, receipt_id_or_hash, file_bytes=file_bytes
        )
        return render(
            request,
            self.template_name,
            {
                "active_nav": "audit",
                "term": receipt_id_or_hash,
                "result": result,
            },
        )


class DashboardAuditReceiptTSRDownloadView(LoginRequiredMixin, View):
    """
    Descarga el token criptográfico de sellado de tiempo RFC 3161 (.TSR)
    asociado a un recibo de auditoría certificado dentro del perímetro autorizado.
    """

    login_url = "dashboard:login"

    def get(self, request: HttpRequest, receipt_id: str) -> HttpResponse:
        scoped_qs = _get_scoped_audit_receipts_for_user(request.user)
        receipt = get_object_or_404(scoped_qs, receipt_id=receipt_id)
        if not receipt.timestamp_token:
            raise Http404(
                _("El recibo no dispone de un sello de tiempo RFC 3161 asociado.")
            )

        from arcamitte.timestamping import token_from_base64

        try:
            tsr_bytes = token_from_base64(receipt.timestamp_token)
        except Exception:
            tsr_bytes = receipt.timestamp_token.encode()

        response = HttpResponse(
            tsr_bytes,
            content_type="application/timestamp-reply",
        )
        response["Content-Disposition"] = (
            f'attachment; filename="recibo_{receipt.receipt_id}.tsr"'
        )
        response["Content-Length"] = len(tsr_bytes)
        return apply_no_store_headers(response)


class DashboardTOTPVerifyView(View):
    """
    Vista de verificación de segundo factor (2FA / TOTP RFC 6238).
    Intercepta usuarios preautenticados que requieren validación de código temporal
    o código de recuperación de rescate antes de establecer la sesión completa.
    """

    template_name = "arcamitte/totp_verify.html"
    PREAUTH_TTL_SECONDS = 300
    MAX_PREAUTH_ATTEMPTS = 5

    def _clear_preauth_session(self, request: HttpRequest) -> None:
        for key in (
            "_totp_preauth_user_id",
            "_totp_preauth_client_ip",
            "_totp_preauth_ts",
            "_totp_preauth_attempts",
            "_totp_pending_secret",
        ):
            request.session.pop(key, None)

    def _validate_preauth_context(self, request: HttpRequest) -> Any:
        import time as _time

        user_id = request.session.get("_totp_preauth_user_id")
        if not user_id:
            return None

        # Validar TTL de sesión pre-auth (5 min) si existe timestamp
        preauth_ts = request.session.get("_totp_preauth_ts")
        if preauth_ts is not None and (int(_time.time()) - int(preauth_ts)) > self.PREAUTH_TTL_SECONDS:
            self._clear_preauth_session(request)
            return None

        # Validar vinculación de IP pre-auth si está activa
        if getattr(settings, "ARCAMITTE_SESSION_IP_BINDING", True):
            expected_ip = request.session.get("_totp_preauth_client_ip")
            current_ip = get_client_ip(request)
            if expected_ip and current_ip and expected_ip != current_ip:
                self._clear_preauth_session(request)
                return None

        return User.objects.filter(pk=user_id, is_active=True).first()

    def get(self, request: HttpRequest) -> HttpResponse:
        user = self._validate_preauth_context(request)
        if not user:
            return redirect("dashboard:login")

        profile = get_or_create_user_profile(user)
        must_setup_first = not profile.is_totp_enabled

        setup_qr_data_uri = None
        setup_secret = None
        if must_setup_first:
            from arcamitte.totp import (
                generate_qr_svg_data_uri,
                generate_totp_secret,
                get_totp_uri,
            )

            setup_secret = request.session.get("_totp_pending_secret")
            if not setup_secret:
                setup_secret = generate_totp_secret()
                request.session["_totp_pending_secret"] = setup_secret
            uri = get_totp_uri(secret=setup_secret, username=user.username)
            setup_qr_data_uri = generate_qr_svg_data_uri(uri)

        response = render(
            request,
            self.template_name,
            {
                "username": user.username,
                "must_setup_first": must_setup_first,
                "setup_qr_data_uri": setup_qr_data_uri,
                "setup_secret": setup_secret,
            },
        )
        return apply_no_store_headers(response)

    def post(self, request: HttpRequest) -> HttpResponse:
        from django.contrib.sessions.models import Session

        user = self._validate_preauth_context(request)
        if not user:
            return redirect("dashboard:login")

        profile = get_or_create_user_profile(user)
        client_ip = get_client_ip(request)
        code = request.POST.get("code", "").strip()

        # Control anti-fuerza bruta sobre intentos fallidos de TOTP en sesión pre-auth
        attempts = int(request.session.get("_totp_preauth_attempts", 0))
        if attempts >= self.MAX_PREAUTH_ATTEMPTS:
            self._clear_preauth_session(request)
            from arcamitte.services import record_failed_login

            record_failed_login(username=user.username, client_ip=client_ip)
            messages.error(
                request,
                _(
                    "Se ha superado el número máximo de intentos de verificación 2FA. Inicie sesión nuevamente."
                ),
            )
            return redirect("dashboard:login")

        # Caso 1: Activación inicial obligatoria (fail-closed: siempre existe profile)
        if not profile.is_totp_enabled:
            setup_secret = request.session.get("_totp_pending_secret")
            from arcamitte.totp import (
                generate_qr_svg_data_uri,
                generate_scratch_codes,
                get_totp_uri,
                verify_totp_code,
            )

            if not setup_secret or not verify_totp_code(setup_secret, code):
                request.session["_totp_preauth_attempts"] = attempts + 1
                record_audit_log(
                    action=DocumentAccessLog.Action.TOTP_FALLIDO,
                    email=user.email or user.username,
                    ip=client_ip,
                    user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                    result=DocumentAccessLog.Result.FAILURE,
                    actor_username=user.username,
                    details={"fase": "enrolamiento_inicial", "intento": attempts + 1},
                )
                uri = get_totp_uri(secret=setup_secret or "", username=user.username)
                response = render(
                    request,
                    self.template_name,
                    {
                        "username": user.username,
                        "must_setup_first": True,
                        "setup_qr_data_uri": (
                            generate_qr_svg_data_uri(uri) if setup_secret else None
                        ),
                        "setup_secret": setup_secret,
                        "error": _(
                            "El código de 6 dígitos introducido es incorrecto o no coincide con la aplicación autenticadora."
                        ),
                    },
                    status=400,
                )
                return apply_no_store_headers(response)

            plain_codes, hashed_codes = generate_scratch_codes(8)
            profile.enable_totp(secret=setup_secret, scratch_hashes=hashed_codes)
            self._clear_preauth_session(request)

            record_audit_log(
                action=DocumentAccessLog.Action.TOTP_CONFIGURADO,
                email=user.email or user.username,
                ip=client_ip,
                user_agent=request.META.get("HTTP_USER_AGENT", ""),
                details={
                    "usuario": user.username,
                    "evento": "2fa_activado_inicial_obligatorio",
                },
            )
            from django.contrib.auth import login as auth_login

            old_session_key = profile.current_session_key
            auth_login(request, user)
            request.session["_arca_client_ip"] = client_ip
            request.session["_arca_mfa_verified"] = True
            request.session["_arca_session_initialized"] = True
            if request.session.session_key:
                if old_session_key and old_session_key != request.session.session_key:
                    Session.objects.filter(session_key=old_session_key).delete()
                profile.current_session_key = request.session.session_key
                profile.save(update_fields=["current_session_key", "updated_at"])

            from arcamitte.services import record_successful_login

            record_successful_login(
                user=user,
                client_ip=client_ip,
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
            )
            request.session["_just_generated_scratch_codes"] = plain_codes
            messages.success(
                request,
                _(
                    "Autenticación en Dos Pasos (2FA) configurada con éxito. Guarde sus códigos de rescate."
                ),
            )
            return redirect("dashboard:totp_setup")

        # Caso 2: Verificación normal de TOTP o código de rescate (fail-closed)
        from arcamitte.services import verify_user_totp_or_scratch

        is_valid, method = verify_user_totp_or_scratch(
            user=user, code=code, client_ip=client_ip
        )
        if not is_valid or method not in ("totp", "scratch"):
            new_attempts = attempts + 1
            request.session["_totp_preauth_attempts"] = new_attempts
            from arcamitte.services import record_failed_login

            record_audit_log(
                action=DocumentAccessLog.Action.TOTP_FALLIDO,
                email=user.email or user.username,
                ip=client_ip,
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:500],
                result=DocumentAccessLog.Result.FAILURE,
                actor_username=user.username,
                details={"fase": "verificacion_login", "intento": new_attempts},
            )
            bf_res = record_failed_login(username=user.username, client_ip=client_ip)
            if new_attempts >= self.MAX_PREAUTH_ATTEMPTS or bf_res.get("user_locked"):
                self._clear_preauth_session(request)
                messages.error(
                    request,
                    _(
                        "Se ha superado el número máximo de intentos de verificación 2FA. Inicie sesión nuevamente."
                    ),
                )
                return redirect("dashboard:login")
            response = render(
                request,
                self.template_name,
                {
                    "username": user.username,
                    "must_setup_first": False,
                    "error": _(
                        "El código de 6 dígitos o código de rescate es inválido o ha expirado."
                    ),
                },
                status=400,
            )
            return apply_no_store_headers(response)

        # Autenticación completada con éxito
        from django.contrib.auth import login as auth_login

        old_session_key = profile.current_session_key
        auth_login(request, user)
        self._clear_preauth_session(request)
        request.session["_arca_client_ip"] = client_ip
        request.session["_arca_mfa_verified"] = True
        request.session["_arca_session_initialized"] = True

        if request.session.session_key:
            if old_session_key and old_session_key != request.session.session_key:
                Session.objects.filter(session_key=old_session_key).delete()
            profile.current_session_key = request.session.session_key
            profile.save(update_fields=["current_session_key", "updated_at"])

        from arcamitte.services import record_successful_login

        record_successful_login(
            user=user,
            client_ip=client_ip,
            user_agent=self.request.META.get("HTTP_USER_AGENT", "")[:500],
        )

        if method == "scratch":
            messages.warning(
                request,
                _(
                    "Ha accedido utilizando un código de rescate de emergencia. "
                    "Le quedan %(count)s códigos disponibles."
                )
                % {"count": len(profile.totp_scratch_codes)},
            )

        if is_global_admin(user):
            request.session.setdefault("dashboard_mode", "governance")
        return redirect("dashboard:home")


class DashboardTOTPSetupView(LoginRequiredMixin, View):
    """
    Vista de administración de Autenticación de Doble Factor (2FA / TOTP)
    para el usuario autenticado (alta de 2FA, generación de códigos de rescate).
    """

    login_url = "dashboard:login"
    template_name = "arcamitte/totp_setup.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        profile = getattr(request.user, "arcamitte_profile", None)
        if not profile:
            from arcamitte.models import get_or_create_user_profile

            profile = get_or_create_user_profile(request.user)

        just_generated = request.session.pop("_just_generated_scratch_codes", None)

        if profile.is_totp_enabled:
            from arcamitte.services import is_totp_mandatory_for_user

            response = render(
                request,
                self.template_name,
                {
                    "is_enabled": True,
                    "is_mfa_mandatory": is_totp_mandatory_for_user(request.user),
                    "scratch_codes_count": len(profile.totp_scratch_codes),
                    "just_generated_scratch_codes": just_generated,
                },
            )
            return apply_no_store_headers(response)

        from arcamitte.totp import (
            generate_qr_svg_data_uri,
            generate_totp_secret,
            get_totp_uri,
        )

        secret = request.session.get("_totp_pending_secret")
        if not secret:
            secret = generate_totp_secret()
            request.session["_totp_pending_secret"] = secret

        uri = get_totp_uri(secret=secret, username=request.user.username)
        qr_data_uri = generate_qr_svg_data_uri(uri)

        response = render(
            request,
            self.template_name,
            {
                "is_enabled": False,
                "secret": secret,
                "qr_data_uri": qr_data_uri,
                "uri": uri,
                "just_generated_scratch_codes": just_generated,
            },
        )
        return apply_no_store_headers(response)

    def post(self, request: HttpRequest) -> HttpResponse:
        profile = getattr(request.user, "arcamitte_profile", None)
        if not profile:
            from arcamitte.models import get_or_create_user_profile

            profile = get_or_create_user_profile(request.user)

        action = request.POST.get("action")

        # Regeneración de códigos de rescate
        if action == "regenerate_scratch":
            if not profile.is_totp_enabled:
                return redirect("dashboard:totp_setup")

            confirm_code = request.POST.get("confirmation_code", "").strip()
            from arcamitte.services import verify_user_totp_or_scratch

            is_valid, method = verify_user_totp_or_scratch(
                request.user, confirm_code
            )
            if not is_valid or method not in ("totp", "scratch"):
                messages.error(
                    request,
                    _(
                        "Debe confirmar la regeneración introduciendo un código TOTP vigente (o código de rescate)."
                    ),
                )
                return redirect("dashboard:totp_setup")

            from arcamitte.totp import generate_scratch_codes

            plain_codes, hashed_codes = generate_scratch_codes(8)
            profile.totp_scratch_codes = hashed_codes
            profile.save(update_fields=["totp_scratch_codes", "updated_at"])

            from arcamitte.models import DocumentAccessLog
            from arcamitte.services import record_audit_log

            record_audit_log(
                action=DocumentAccessLog.Action.TOTP_CONFIGURADO,
                email=request.user.email or request.user.username,
                ip=get_client_ip(request),
                user_agent=request.META.get("HTTP_USER_AGENT", ""),
                details={
                    "usuario": request.user.username,
                    "evento": "codigos_rescate_regenerados",
                },
            )
            messages.success(
                request,
                _(
                    "Se han generado nuevos códigos de rescate. Guarde los nuevos códigos inmediatamente."
                ),
            )
            response = render(
                request,
                self.template_name,
                {
                    "is_enabled": True,
                    "scratch_codes_count": 8,
                    "just_generated_scratch_codes": plain_codes,
                },
            )
            return apply_no_store_headers(response)

        # Activación inicial voluntaria
        secret = request.session.get("_totp_pending_secret")
        if not secret:
            messages.error(
                request,
                _(
                    "La sesión de configuración de 2FA ha expirado. Por favor, vuelva a intentarlo."
                ),
            )
            return redirect("dashboard:totp_setup")

        code = request.POST.get("code", "").strip()
        from arcamitte.totp import (
            generate_qr_svg_data_uri,
            generate_scratch_codes,
            get_totp_uri,
            verify_totp_code,
        )

        if not verify_totp_code(secret, code):
            uri = get_totp_uri(secret=secret, username=request.user.username)
            return render(
                request,
                self.template_name,
                {
                    "is_enabled": False,
                    "secret": secret,
                    "qr_data_uri": generate_qr_svg_data_uri(uri),
                    "uri": uri,
                    "error": _(
                        "El código de 6 dígitos introducido es incorrecto o no coincide con la aplicación autenticadora."
                    ),
                },
                status=400,
            )

        plain_codes, hashed_codes = generate_scratch_codes(8)
        profile.enable_totp(secret=secret, scratch_hashes=hashed_codes)
        request.session.pop("_totp_pending_secret", None)
        request.session["_arca_mfa_verified"] = True

        from arcamitte.models import DocumentAccessLog
        from arcamitte.services import record_audit_log

        record_audit_log(
            action=DocumentAccessLog.Action.TOTP_CONFIGURADO,
            email=request.user.email or request.user.username,
            ip=get_client_ip(request),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
            details={"usuario": request.user.username, "evento": "2fa_activado"},
        )
        messages.success(
            request,
            _(
                "¡Autenticación de Doble Factor activada exitosamente! Guarde sus códigos de rescate en un lugar seguro."
            ),
        )
        from arcamitte.services import is_totp_mandatory_for_user

        response = render(
            request,
            self.template_name,
            {
                "is_enabled": True,
                "is_mfa_mandatory": is_totp_mandatory_for_user(request.user),
                "scratch_codes_count": 8,
                "just_generated_scratch_codes": plain_codes,
            },
        )
        return apply_no_store_headers(response)


class DashboardTOTPDisableView(LoginRequiredMixin, View):
    """
    Vista para desactivar la Autenticación de Doble Factor (2FA) voluntaria.
    Exige verificación de un código TOTP vigente (o código de rescate).
    """

    login_url = "dashboard:login"

    def post(self, request: HttpRequest) -> HttpResponse:
        from arcamitte.services import is_totp_mandatory_for_user

        if is_totp_mandatory_for_user(request.user):
            messages.error(
                request,
                _(
                    "La directiva de seguridad corporativa exige 2FA obligatorio para su perfil institucional. "
                    "No tiene permisos para desactivar este control."
                ),
            )
            return redirect("dashboard:totp_setup")

        confirm_input = request.POST.get("confirmation_code", "").strip()
        from arcamitte.services import verify_user_totp_or_scratch

        is_valid, method = verify_user_totp_or_scratch(request.user, confirm_input)
        if not is_valid or method not in ("totp", "scratch"):
            messages.error(
                request,
                _(
                    "Debe proporcionar un código TOTP vigente (o código de rescate) para desactivar 2FA."
                ),
            )
            return redirect("dashboard:totp_setup")

        profile = getattr(request.user, "arcamitte_profile", None)
        if profile:
            profile.disable_totp()

        from arcamitte.models import DocumentAccessLog
        from arcamitte.services import record_audit_log

        record_audit_log(
            action=DocumentAccessLog.Action.TOTP_CONFIGURADO,
            email=request.user.email or request.user.username,
            ip=get_client_ip(request),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
            details={
                "usuario": request.user.username,
                "evento": "2fa_desactivado",
            },
        )
        messages.success(
            request,
            _(
                "La autenticación en dos pasos (2FA) ha sido desactivada para su cuenta."
            ),
        )
        return redirect("dashboard:totp_setup")
