import re
from typing import Any

from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from arcamitte.models import OrganizationalUnit
from arcamitte.validators import validate_safe_email

User = get_user_model()

HASH_REGEX = re.compile(r"^[0-9a-fA-F]{64}$")


class RequestAccessForm(forms.Form):
    """
    Formulario público para solicitar el canje desatendido mediante Hash SHA-256 y OTP.

    Regla de Oro 1: CERO TRANSPORTE DEL BINARIO POR EL CLIENTE.
    El usuario final NUNCA sube el archivo .enc para identificarse.
    El localizador oficial y prueba de trámite es exclusivamente el hash SHA-256.
    """

    file_hash = forms.CharField(
        label=_("Identificador del Documento (Hash SHA-256)"),
        max_length=64,
        min_length=64,
        widget=forms.TextInput(
            attrs={
                "class": "form-control font-mono",
                "placeholder": _("Cadena hexadecimal de 64 caracteres"),
                "id": "file_hash",
                "autocomplete": "off",
                "autocapitalize": "none",
                "autocorrect": "off",
                "spellcheck": "false",
                "enterkeyhint": "next",
            }
        ),
        help_text=_(
            "Identificador de 64 caracteres facilitado para la descarga del documento."
        ),
    )
    email = forms.EmailField(
        label=_("Correo Electrónico"),
        widget=forms.EmailInput(
            attrs={
                "class": "form-control",
                "placeholder": _("su-correo@empresa.com"),
                "id": "email",
                "autocomplete": "email",
                "spellcheck": "false",
                "enterkeyhint": "done",
            }
        ),
        help_text=_(
            "Dirección de correo autorizada donde recibirá el código de verificación."
        ),
    )

    def clean_file_hash(self) -> str:
        raw_hash = (self.cleaned_data.get("file_hash") or "").strip().lower()
        if not HASH_REGEX.match(raw_hash):
            raise ValidationError(
                _(
                    "El identificador SHA-256 debe componerse de 64 caracteres hexadecimales [0-9a-f]."
                )
            )
        return raw_hash

    def clean_email(self) -> str:
        raw_email = self.cleaned_data.get("email", "")
        return validate_safe_email(raw_email)


class RedeemOtpForm(forms.Form):
    """
    Formulario para la descarga y verificación mediante código de 6 dígitos.
    """

    file_hash = forms.CharField(
        max_length=64,
        min_length=64,
        widget=forms.HiddenInput(attrs={"id": "redeem_file_hash"}),
        required=True,
    )
    email = forms.EmailField(
        widget=forms.HiddenInput(attrs={"id": "redeem_email"}),
        required=True,
    )
    otp_code = forms.CharField(
        label=_("Código de Verificación (6 dígitos)"),
        max_length=6,
        min_length=6,
        widget=forms.TextInput(
            attrs={
                "class": "form-control font-mono text-center fs-3 fw-bold",
                "style": "letter-spacing: 0.35rem;",
                "placeholder": "123456",
                "id": "otp_code",
                "maxlength": "6",
                "inputmode": "numeric",
                "pattern": "[0-9]{6}",
                "autocomplete": "one-time-code",
                "enterkeyhint": "done",
                "spellcheck": "false",
                "autofocus": "autofocus",
            }
        ),
        help_text=_(
            "Introduzca el código de 6 dígitos recibido en su correo electrónico."
        ),
    )

    def clean_file_hash(self) -> str:
        raw_hash = (self.cleaned_data.get("file_hash") or "").strip().lower()
        if not HASH_REGEX.match(raw_hash):
            raise ValidationError(_("El identificador SHA-256 no es válido."))
        return raw_hash

    def clean_email(self) -> str:
        raw_email = self.cleaned_data.get("email", "")
        return validate_safe_email(raw_email)

    def clean_otp_code(self) -> str:
        code = (self.cleaned_data.get("otp_code") or "").strip()
        if not code.isdigit() or len(code) != 6:
            raise ValidationError(
                _("El código de verificación debe contener 6 dígitos numéricos.")
            )
        return code


class OrganizationalUnitForm(forms.ModelForm):
    """
    Formulario para creación y edición de Unidades Organizativas.
    Adapta los campos disponibles en función de si el usuario es superusuario o admin de UO.
    """

    class Meta:
        model = OrganizationalUnit
        fields = ["numeric_code", "alias", "name", "email", "description", "is_active"]
        widgets = {
            "numeric_code": forms.NumberInput(
                attrs={"class": "form-control", "placeholder": "1001"}
            ),
            "alias": forms.TextInput(
                attrs={
                    "class": "form-control text-uppercase font-mono",
                    "placeholder": "LEGAL",
                }
            ),
            "name": forms.TextInput(
                attrs={
                    "class": "form-control",
                    "placeholder": _("Asesoría Jurídica y Cumplimiento"),
                }
            ),
            "email": forms.EmailInput(
                attrs={"class": "form-control", "placeholder": "legal@empresa.com"}
            ),
            "description": forms.Textarea(attrs={"class": "form-control", "rows": 3}),
            "is_active": forms.CheckboxInput(attrs={"class": "form-check-input"}),
        }

    def __init__(self, *args: Any, is_global_admin: bool = False, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.is_global_admin = is_global_admin
        if not self.is_global_admin:
            # Los administradores de UO no pueden alterar el código ni el alias ya fijados
            if "numeric_code" in self.fields:
                self.fields["numeric_code"].disabled = True
            if "alias" in self.fields:
                self.fields["alias"].disabled = True
            if "is_active" in self.fields:
                self.fields["is_active"].disabled = True

    def clean_alias(self) -> str:
        alias = (self.cleaned_data.get("alias") or "").strip().upper()
        if not re.match(r"^[A-Z0-9_\-]+$", alias):
            raise ValidationError(
                _("El alias solo puede contener letras mayúsculas, números y guiones.")
            )
        return alias


class UserManagementForm(forms.ModelForm):
    """
    Formulario de administración de cuentas de usuario.
    Permite gestionar datos personales, estado activo y roles globales.
    Incorpora salvaguardas estrictas contra auto-bloqueo y auto-degradación de privilegios.
    """

    class Meta:
        model = User
        fields = ["username", "email", "first_name", "last_name", "is_active"]
        widgets = {
            "username": forms.TextInput(attrs={"class": "form-control font-mono"}),
            "email": forms.EmailInput(attrs={"class": "form-control"}),
            "first_name": forms.TextInput(attrs={"class": "form-control"}),
            "last_name": forms.TextInput(attrs={"class": "form-control"}),
            "is_active": forms.CheckboxInput(attrs={"class": "form-check-input"}),
        }

    def __init__(
        self,
        *args: Any,
        is_global_admin: bool = False,
        is_superuser: bool | None = None,
        current_user: Any = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        if is_superuser is not None:
            is_global_admin = is_superuser
        self.is_global_admin = is_global_admin
        self.current_user = current_user
        self.is_self = bool(
            self.instance
            and getattr(self.instance, "pk", None)
            and self.current_user
            and getattr(self.current_user, "pk", None) == self.instance.pk
        )

        if "email" in self.fields:
            self.fields["email"].required = True

        if "is_active" in self.fields:
            self.fields["is_active"].label = _("Cuenta Activa / Operativa")
            self.fields["is_active"].help_text = _(
                "Determina si el usuario puede iniciar sesión y operar en la plataforma. Si se desmarca, se revocan todas sus sesiones activas."
            )
            if self.is_self:
                self.fields["is_active"].disabled = True
                self.fields["is_active"].help_text = _(
                    "Protegido por seguridad: No puede desactivar su propia cuenta de usuario."
                )

        if self.is_global_admin:
            initial_mfa = False
            initial_global = False
            initial_global_auditor = False
            initial_expires = None
            if self.instance and getattr(self.instance, "pk", None):
                profile = getattr(self.instance, "arcamitte_profile", None)
                if profile:
                    initial_mfa = getattr(profile, "is_mfa_enforced", False)
                    initial_global = getattr(profile, "is_global_admin", False)
                    initial_global_auditor = getattr(profile, "is_global_auditor", False)
                    initial_expires = getattr(profile, "account_expires_at", None)

            self.fields["is_mfa_enforced"] = forms.BooleanField(
                required=False,
                label=_("Exigir Segundo Factor (2FA / TOTP) Obligatorio"),
                widget=forms.CheckboxInput(attrs={"class": "form-check-input"}),
                initial=initial_mfa,
                help_text=_(
                    "Aplica una directiva estricta de seguridad individual que obliga a este usuario a enrolar y validar un segundo factor TOTP para acceder al sistema."
                ),
            )
            self.fields["is_global_admin"] = forms.BooleanField(
                required=False,
                label=_("Administrador Global de Seguridad"),
                widget=forms.CheckboxInput(attrs={"class": "form-check-input"}),
                initial=initial_global,
                help_text=_(
                    "Concede soberanía y control total sobre toda la plataforma sin restricciones: gestión de todas las UOs, todos los usuarios, credenciales API M2M y auditoría forense global."
                ),
            )
            self.fields["is_global_auditor"] = forms.BooleanField(
                required=False,
                label=_("Auditor Global de Seguridad (Solo Lectura)"),
                widget=forms.CheckboxInput(attrs={"class": "form-check-input"}),
                initial=initial_global_auditor,
                help_text=_(
                    "Rol segregado (ENS op.acc.3) con acceso global de solo lectura a registros de auditoría, verificación de cadena y recibos, sin permisos de escritura ni administración."
                ),
            )
            self.fields["account_expires_at"] = forms.DateTimeField(
                required=False,
                label=_("Fecha de expiración de la cuenta"),
                widget=forms.DateTimeInput(
                    attrs={"class": "form-control", "type": "datetime-local"},
                    format="%Y-%m-%dT%H:%M",
                ),
                input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"],
                initial=initial_expires.strftime("%Y-%m-%dT%H:%M") if initial_expires else None,
                help_text=_(
                    "Fecha límite tras la cual la cuenta queda inhabilitada automáticamente (ENS op.acc.4)."
                ),
            )
            if self.is_self:
                if initial_global:
                    self.fields["is_global_admin"].disabled = True
                    self.fields["is_global_admin"].help_text = _(
                        "Protegido por seguridad: No puede revocar sus propios privilegios de administrador global."
                    )
                    self.fields["is_global_auditor"].disabled = True
                    self.fields["is_global_auditor"].help_text = _(
                        "Incompatible con Administrador Global por segregación de funciones (ENS op.acc.3)."
                    )
                self.fields["account_expires_at"].disabled = True
                self.fields["account_expires_at"].help_text = _(
                    "Protegido por seguridad: No puede programar la caducidad de su propia cuenta."
                )

    def clean_is_active(self) -> bool:
        is_active = self.cleaned_data.get("is_active", True)
        if self.is_self and not is_active:
            raise ValidationError(
                _(
                    "Por motivos de seguridad y continuidad del servicio, no puede desactivar su propia cuenta de usuario."
                )
            )
        profile = getattr(self.instance, "arcamitte_profile", None) if (self.instance and self.instance.pk) else None
        if (
            self.instance
            and self.instance.pk
            and profile
            and profile.is_global_admin
            and not is_active
        ):
            from arcamitte.models import UserProfile
            other_global_admins = (
                UserProfile.objects.filter(is_global_admin=True, user__is_active=True)
                .exclude(user_id=self.instance.pk)
                .count()
            )
            if other_global_admins == 0:
                raise ValidationError(
                    _(
                        "No es posible desactivar al único superusuario activo del sistema."
                    )
                )
        return is_active

    def clean_is_global_admin(self) -> bool:
        is_global = self.cleaned_data.get("is_global_admin", False)
        # Compatibilidad con envíos directos de 'is_superuser'
        if not is_global and self.data.get("is_superuser") in (
            True,
            "True",
            "true",
            "1",
            "on",
        ):
            is_global = True

        profile = getattr(self.instance, "arcamitte_profile", None) if (self.instance and self.instance.pk) else None
        was_global = profile.is_global_admin if profile else False

        if self.is_self and was_global and not is_global:
            raise ValidationError(
                _(
                    "Por motivos de seguridad, no puede revocar sus propios privilegios de administrador global."
                )
            )

        if self.instance and self.instance.pk and was_global and not is_global:
            from arcamitte.models import UserProfile
            other_global_admins = (
                UserProfile.objects.filter(is_global_admin=True, user__is_active=True)
                .exclude(user_id=self.instance.pk)
                .count()
            )
            if other_global_admins == 0:
                raise ValidationError(
                    _(
                        "No es posible revocar los privilegios al único superusuario activo del sistema."
                    )
                )
        return is_global

    def clean_account_expires_at(self) -> Any:
        expires_at = self.cleaned_data.get("account_expires_at")
        if expires_at is None:
            return None
        if timezone.is_naive(expires_at):
            expires_at = timezone.make_aware(expires_at)
        is_new_user = not (self.instance and getattr(self.instance, "pk", None))
        if (is_new_user or self.cleaned_data.get("is_active", True)) and expires_at <= timezone.now():
            raise ValidationError(
                _(
                    "La fecha de expiración de una cuenta activa debe ser posterior al instante actual."
                )
            )
        return expires_at

    def clean(self) -> dict[str, Any]:
        cleaned_data = super().clean()
        # Restricción jerárquica estricta: Solo un superusuario global puede conceder privilegios
        if not self.is_global_admin:
            if (
                self.data.get("is_global_admin")
                or cleaned_data.get("is_global_admin")
                or self.data.get("is_global_auditor")
                or cleaned_data.get("is_global_auditor")
                or self.data.get("is_superuser")
                or cleaned_data.get("is_superuser")
                or self.data.get("is_staff")
                or cleaned_data.get("is_staff")
            ):
                raise ValidationError(
                    _(
                        "Solo un superusuario global puede conceder privilegios administrativos o de superusuario."
                    )
                )
        else:
            is_global = cleaned_data.get("is_global_admin", False)
            if not is_global and self.data.get("is_superuser") in (
                True,
                "True",
                "true",
                "1",
                "on",
            ):
                is_global = True
            is_auditor = cleaned_data.get("is_global_auditor", False)
            if is_global and is_auditor:
                raise ValidationError(
                    _(
                        "Segregación de funciones (ENS op.acc.3): una misma cuenta no puede ser simultáneamente Administrador Global y Auditor Global de solo lectura."
                    )
                )
            cleaned_data["is_global_admin"] = is_global
            cleaned_data["is_superuser"] = is_global
            cleaned_data["is_staff"] = is_global
        return cleaned_data

    def clean_username(self) -> str:
        username = (self.cleaned_data.get("username") or "").strip()
        if len(username) < 3:
            raise ValidationError(
                _("El nombre de usuario debe tener al menos 3 caracteres.")
            )

        # Regla anti-colisión: el nombre de usuario no puede coincidir con el correo de otro usuario
        qs_email_collision = User.objects.filter(email__iexact=username)
        if self.instance and self.instance.pk:
            qs_email_collision = qs_email_collision.exclude(pk=self.instance.pk)
        if qs_email_collision.exists():
            raise ValidationError(
                _(
                    "El nombre de usuario coincide con el correo electrónico registrado por otra cuenta."
                )
            )
        return username

    def clean_email(self) -> str:
        raw_email = (self.cleaned_data.get("email") or "").strip().lower()
        if not raw_email:
            raise ValidationError(
                _("El correo electrónico corporativo es estrictamente obligatorio.")
            )
        clean_email = validate_safe_email(raw_email)

        # 1. Unicidad estricta e insensible a mayúsculas
        qs_dup = User.objects.filter(email__iexact=clean_email)
        if self.instance and self.instance.pk:
            qs_dup = qs_dup.exclude(pk=self.instance.pk)
        if qs_dup.exists():
            raise ValidationError(
                _("Ya existe otro usuario registrado con este correo electrónico.")
            )

        # 2. Regla anti-colisión: el correo no puede coincidir con el nombre de usuario de otra cuenta
        qs_user_collision = User.objects.filter(username__iexact=clean_email)
        if self.instance and self.instance.pk:
            qs_user_collision = qs_user_collision.exclude(pk=self.instance.pk)
        if qs_user_collision.exists():
            raise ValidationError(
                _(
                    "El correo electrónico coincide con el nombre de usuario de otra cuenta registrada."
                )
            )
        return clean_email

    def save(self, commit: bool = True) -> Any:
        user = super().save(commit=False)
        user.is_superuser = False
        user.is_staff = False
        if commit:
            user.save()
            from arcamitte.models import get_or_create_user_profile

            profile = get_or_create_user_profile(user)
            if self.is_global_admin:
                is_global = self.cleaned_data.get("is_global_admin", False)
                profile.is_global_admin = is_global
                update_fields = ["is_global_admin"]
                if "is_mfa_enforced" in self.cleaned_data:
                    profile.is_mfa_enforced = self.cleaned_data.get(
                        "is_mfa_enforced", False
                    )
                    update_fields.append("is_mfa_enforced")
                if "is_global_auditor" in self.cleaned_data:
                    profile.is_global_auditor = self.cleaned_data.get(
                        "is_global_auditor", False
                    )
                    update_fields.append("is_global_auditor")
                if "account_expires_at" in self.cleaned_data:
                    profile.account_expires_at = self.cleaned_data.get(
                        "account_expires_at"
                    )
                    update_fields.append("account_expires_at")
                profile.save(update_fields=update_fields)
            user.arcamitte_profile = profile
        return user


class PasswordResetRequestForm(forms.Form):
    """
    Formulario de autoservicio para solicitud de reseteo de contraseña olvidada.
    """

    identity = forms.CharField(
        label=_("Usuario o Correo Electrónico"),
        widget=forms.TextInput(
            attrs={
                "class": "form-control form-control-lg",
                "placeholder": _("su_usuario o nombre@empresa.com"),
                "autocomplete": "username",
                "autofocus": "autofocus",
            }
        ),
        help_text=_(
            "Introduzca su nombre de usuario o la dirección de correo corporativa vinculada a su cuenta."
        ),
    )

    def clean_identity(self) -> str:
        return (self.cleaned_data.get("identity") or "").strip()


class PasswordChangeCustomForm(forms.Form):
    """
    Formulario para actualización obligatoria o voluntaria de contraseña.
    Aplica directivas estrictas de complejidad, no reutilización y confirmación (NIST SP 800-63B / ENS).
    """

    current_password = forms.CharField(
        label=_("Contraseña Actual / Temporal"),
        widget=forms.PasswordInput(
            attrs={
                "class": "form-control",
                "id": "id_current_password",
                "autocomplete": "current-password",
                "placeholder": "••••••••••••",
            }
        ),
    )
    new_password = forms.CharField(
        label=_("Nueva Contraseña"),
        widget=forms.PasswordInput(
            attrs={
                "class": "form-control",
                "id": "id_new_password",
                "autocomplete": "new-password",
                "placeholder": "••••••••••••",
            }
        ),
        help_text=_(
            "Debe contener al menos 12 caracteres e incluir mayúsculas, minúsculas, números y símbolos especiales, sin reutilizar sus últimas 5 contraseñas."
        ),
    )
    confirm_password = forms.CharField(
        label=_("Confirmar Nueva Contraseña"),
        widget=forms.PasswordInput(
            attrs={
                "class": "form-control",
                "id": "id_confirm_password",
                "autocomplete": "new-password",
                "placeholder": "••••••••••••",
            }
        ),
    )

    def __init__(self, user: Any, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.user = user

    def clean_current_password(self) -> str:
        current_password = self.cleaned_data.get("current_password", "")
        if not self.user.check_password(current_password):
            raise ValidationError(_("La contraseña actual o temporal no es correcta."))
        return current_password

    def clean(self) -> dict[str, Any]:
        cleaned_data = super().clean()
        current_password = cleaned_data.get("current_password")
        new_password = cleaned_data.get("new_password")
        confirm_password = cleaned_data.get("confirm_password")

        if new_password and confirm_password:
            if new_password != confirm_password:
                self.add_error(
                    "confirm_password", _("Las nuevas contraseñas no coinciden.")
                )
            elif (current_password and new_password == current_password) or (
                self.user and self.user.check_password(new_password)
            ):
                self.add_error(
                    "new_password",
                    _(
                        "La nueva contraseña no puede ser idéntica a la contraseña actual o temporal."
                    ),
                )
            else:
                try:
                    validate_password(new_password, user=self.user)
                except ValidationError as exc:
                    self.add_error("new_password", exc)

        return cleaned_data


class BatchImportForm(forms.Form):
    """
    Formulario para la importación masiva de Unidades Organizativas y Usuarios vía archivo JSON.
    """

    MAX_BATCH_JSON_BYTES = 5 * 1024 * 1024  # 5 MB

    json_file = forms.FileField(
        label=_("Archivo JSON de aprovisionamiento"),
        widget=forms.ClearableFileInput(
            attrs={
                "class": "form-control",
                "accept": ".json,application/json",
            }
        ),
        help_text=_(
            "Seleccione un archivo con extensión .json (máx. 5 MB) estructurado conforme al esquema oficial (organizational_units y users)."
        ),
    )

    def clean_json_file(self) -> Any:
        f = self.cleaned_data.get("json_file")
        if not f:
            raise ValidationError(_("Debe adjuntar un archivo JSON."))
        if not f.name.lower().endswith(".json"):
            raise ValidationError(_("El archivo debe tener extensión .json."))
        if getattr(f, "size", 0) > self.MAX_BATCH_JSON_BYTES:
            raise ValidationError(
                _("El archivo JSON excede el tamaño máximo permitido de 5 MB.")
            )
        return f
