from __future__ import annotations

from typing import Any

from django.http import HttpRequest
from django.utils.translation import gettext_lazy as _

from arcamitte.models import UserUOMembership
from arcamitte.permissions import is_global_admin, is_global_auditor


def arcamitte_dashboard_context(request: HttpRequest) -> dict[str, Any]:
    """
    Inyecta en todas las plantillas el estado de gobernanza del usuario, el modo de interfaz
    y la información de rol y Unidad Organizativa activa, utilizando exclusivamente is_global_admin.
    """
    csp_nonce = getattr(request, "csp_nonce", "")
    user = getattr(request, "user", None)
    if not user or not user.is_authenticated:
        return {
            "csp_nonce": csp_nonce,
            "dashboard_mode": "operational",
            "is_global_admin": False,
            "is_global_auditor": False,
            "user_is_uo_admin": False,
            "user_is_auditor": False,
            "user_can_view_audit_logs": False,
            "user_can_view_analytics": False,
            "user_primary_role": None,
            "user_primary_role_display": "",
            "user_primary_uo_alias": "",
            "user_primary_uo_name": "",
        }

    is_global = is_global_admin(user)
    is_global_aud = is_global_auditor(user)
    default_mode = "governance" if (is_global or is_global_aud) else "operational"
    mode = request.session.get("dashboard_mode", default_mode)

    active_memberships = list(
        UserUOMembership.objects.filter(
            user=user, is_active=True, uo__is_active=True
        )
        .select_related("uo")
        .order_by("id")
    )
    primary_membership = active_memberships[0] if active_memberships else None
    active_roles = {m.role for m in active_memberships}

    is_admin = is_global or (UserUOMembership.Role.ADMIN in active_roles)
    is_auditor = is_global or is_global_aud or (UserUOMembership.Role.AUDITOR in active_roles)

    can_view_audit_logs = is_global or is_global_aud or is_admin or is_auditor
    can_view_analytics = can_view_audit_logs

    if is_global:
        user_primary_role = "GLOBAL_ADMIN"
        user_primary_role_display = str(_("Administrador Global"))
        user_primary_uo_alias = ""
        user_primary_uo_name = ""
    elif is_global_aud:
        user_primary_role = "GLOBAL_AUDITOR"
        user_primary_role_display = str(_("Auditor Global de Seguridad"))
        user_primary_uo_alias = ""
        user_primary_uo_name = ""
    elif primary_membership:
        user_primary_role = primary_membership.role
        user_primary_role_display = str(primary_membership.get_role_display())
        user_primary_uo_alias = primary_membership.uo.alias
        user_primary_uo_name = primary_membership.uo.name
    else:
        user_primary_role = "STANDALONE"
        user_primary_role_display = str(_("Personal / Sin UO"))
        user_primary_uo_alias = ""
        user_primary_uo_name = ""

    return {
        "csp_nonce": csp_nonce,
        "dashboard_mode": mode,
        "is_global_admin": is_global,
        "is_global_auditor": is_global_aud,
        "user_is_uo_admin": is_admin,
        "user_is_auditor": is_auditor,
        "user_can_view_audit_logs": can_view_audit_logs,
        "user_can_view_analytics": can_view_analytics,
        "user_primary_role": user_primary_role,
        "user_primary_role_display": user_primary_role_display,
        "user_primary_uo_alias": user_primary_uo_alias,
        "user_primary_uo_name": user_primary_uo_name,
        "primary_membership": primary_membership,
    }
