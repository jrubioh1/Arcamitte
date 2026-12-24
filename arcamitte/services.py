from __future__ import annotations

import atexit
import concurrent.futures
import hashlib
import io
import logging
import os
import re
import secrets
import sys
import threading
from datetime import timedelta
from typing import Any, BinaryIO, cast

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.files.base import File
from django.core.mail import send_mail
from django.db import models, transaction
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from arcamitte.crypto import (
    ArcamitteCryptoError,
    decrypt_stream_to_spooled_file,
    encrypt_stream_to_spooled_file,
    generate_dek,
)

from arcamitte.permissions import (
    can_audit_download,
    can_burn_download,
    is_global_admin,
)
from arcamitte.models import (
    AccessVerificationToken,
    DocumentAccessLog,
    EncryptedDocument,
    OrganizationalUnit,
    UserUOMembership,
    default_document_expiry,
    get_or_create_user_profile,
)
from arcamitte.validators import (
    normalize_and_validate_email_list,
    validate_document_file,
    validate_safe_email,
)

logger = logging.getLogger(__name__)

CHUNK_SIZE: int = (
    64 * 1024
)  # 64 KB para lectura segura por bloques anti-DoS (OWASP A04)
HASH_REGEX = re.compile(r"^[0-9a-fA-F]{64}$")
GENERIC_ACCESS_MESSAGE = _(
    "Si los datos indicados corresponden a un documento disponible y una dirección de correo "
    "autorizada, recibirá en breve un código de verificación en su buzón."
)
TIMING_ATTACK_PBKDF2_ITERATIONS: int = int(
    getattr(settings, "ARCAMITTE_TIMING_PBKDF2_ITERATIONS", 20_000)
)


def _simulate_timing_mitigation_hash(payload: bytes | str = b"timing_mitigation") -> None:
    """Ejecuta una iteración PBKDF2 con sal criptográfica aleatoria para mitigar ataques de temporización."""
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    hashlib.pbkdf2_hmac(
        "sha256",
        data,
        secrets.token_bytes(16),
        TIMING_ATTACK_PBKDF2_ITERATIONS,
    )

_EMAIL_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None
_EMAIL_EXECUTOR_LOCK = threading.Lock()


def get_email_executor() -> concurrent.futures.ThreadPoolExecutor:
    """Retorna la instancia global thread-safe del pool de hilos acotado para envío no bloqueante."""
    global _EMAIL_EXECUTOR
    if _EMAIL_EXECUTOR is None:
        with _EMAIL_EXECUTOR_LOCK:
            if _EMAIL_EXECUTOR is None:
                max_workers = int(getattr(settings, "ARCAMITTE_EMAIL_MAX_WORKERS", 8))
                _EMAIL_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
                    max_workers=max_workers,
                    thread_name_prefix="arcamitte_email_worker",
                )
    return _EMAIL_EXECUTOR


def shutdown_email_executor(wait: bool = True) -> None:
    """Cierra ordenadamente el pool de hilos de correo/SIEM al apagar el proceso."""
    global _EMAIL_EXECUTOR
    with _EMAIL_EXECUTOR_LOCK:
        executor = _EMAIL_EXECUTOR
        _EMAIL_EXECUTOR = None
    if executor is not None:
        executor.shutdown(wait=wait, cancel_futures=False)


def _reset_email_executor_after_fork() -> None:
    """Reinicia el estado del pool en procesos hijos tras fork() para evitar deadlocks."""
    global _EMAIL_EXECUTOR, _EMAIL_EXECUTOR_LOCK
    _EMAIL_EXECUTOR = None
    _EMAIL_EXECUTOR_LOCK = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_email_executor_after_fork)

atexit.register(shutdown_email_executor)


def _send_mail_worker(
    subject: str,
    message: str,
    from_email: str,
    recipient_list: list[str],
    fail_silently: bool,
) -> None:
    try:
        send_mail(
            subject=subject,
            message=message,
            from_email=from_email,
            recipient_list=recipient_list,
            fail_silently=fail_silently,
        )
    except Exception as exc:
        logger.error(
            f"[ARCAMITTE ERROR] Fallo al enviar correo asíncrono a {recipient_list}: {exc}"
        )


def dispatch_email(
    subject: str,
    message: str,
    from_email: str | None = None,
    recipient_list: list[str] | None = None,
    fail_silently: bool = True,
    sync: bool | None = None,
) -> concurrent.futures.Future | None:
    """
    Despacha el envío de correos de forma desacoplada y no bloqueante.
    Bajo alta concurrencia, utiliza un ThreadPoolExecutor acotado para no saturar
    los hilos de los web workers (gunicorn/uvicorn/asgi).
    En entorno de tests o si ARCAMITTE_ASYNC_EMAIL está desactivado, se ejecuta síncronamente.
    """
    sender: str = str(
        from_email
        or getattr(settings, "DEFAULT_FROM_EMAIL", "no-reply@arcamitte.local")
        or "no-reply@arcamitte.local"
    )
    recipients = recipient_list or []

    if sync is None:
        async_enabled = getattr(settings, "ARCAMITTE_ASYNC_EMAIL", True)
        is_testing = (
            getattr(settings, "TESTING", False)
            or ("test" in sys.argv)
            or ("pytest" in sys.modules)
            or str(getattr(settings, "EMAIL_BACKEND", "")).endswith(
                "locmem.EmailBackend"
            )
        )
        sync = (not async_enabled) or is_testing

    if sync:
        try:
            send_mail(
                subject=subject,
                message=message,
                from_email=sender,
                recipient_list=recipients,
                fail_silently=fail_silently,
            )
        except Exception as exc:
            logger.error(f"[ARCAMITTE ERROR] Fallo al enviar correo síncrono: {exc}")
            if not fail_silently:
                raise
        return None
    else:
        from arcamitte.outbox import enqueue_email_job

        enqueue_email_job(
            subject=subject,
            message=message,
            from_email=sender,
            recipient_list=recipients,
            fail_silently=fail_silently,
        )
        return None


def get_uo_recipient_emails(
    uo: OrganizationalUnit | None, include_members: bool = True
) -> list[str]:
    """Delegado a arcamitte.selectors.uos.get_uo_recipient_emails (arquitectura Services/Selectors)."""
    from arcamitte.selectors.uos import get_uo_recipient_emails as _selector_get_uo_recipient_emails

    return _selector_get_uo_recipient_emails(uo, include_members=include_members)


def calculate_file_sha256(file_obj: Any) -> str:
    """
    Calcula el hash criptográfico SHA-256 de un archivo binario mediante lectura en streaming.
    Preserva y restaura el cursor de lectura del stream.
    """
    hasher = hashlib.sha256()
    original_position = 0

    if hasattr(file_obj, "tell"):
        try:
            original_position = file_obj.tell()
        except (OSError, AttributeError):
            original_position = 0

    if hasattr(file_obj, "seek"):
        file_obj.seek(0)

    if hasattr(file_obj, "chunks"):
        for chunk in file_obj.chunks(CHUNK_SIZE):
            hasher.update(chunk)
    else:
        while True:
            chunk = file_obj.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)

    if hasattr(file_obj, "seek"):
        file_obj.seek(original_position)

    return hasher.hexdigest().lower()


def shred_and_delete_file(file_field: Any) -> bool:
    """
    Función de borrado seguro compatible con almacenamiento local y remoto (S3/MinIO):
    - En almacenamiento local (con .path accesible): sobrescribe el binario por bloques
      de 64 KB con os.urandom + fsync antes de desvincular (NIST SP 800-88).
    - En almacenamiento remoto (S3/Blob/custom Storage): invoca storage.delete() de forma
      limpia, complementado por Crypto-Shredding (destrucción de la DEK en base de datos).
    """
    if not file_field:
        return False

    try:
        try:
            file_field.close()
        except OSError:
            pass
        except AttributeError:
            pass

        path = None
        try:
            path = file_field.path
        except (AttributeError, NotImplementedError, ValueError):
            path = None

        if path and os.path.exists(path):
            file_size = os.path.getsize(path)
            if file_size > 0:
                # Modo "r+b" (sin O_APPEND) para sobrescribir bloques reales in-place (NIST SP 800-88)
                with open(path, "r+b", buffering=0) as f:
                    f.seek(0)
                    remaining = file_size
                    while remaining > 0:
                        to_write = min(remaining, CHUNK_SIZE)
                        f.write(os.urandom(to_write))
                        remaining -= to_write
                    f.flush()
                    os.fsync(f.fileno())
                    f.truncate(0)
                    os.fsync(f.fileno())
            os.remove(path)
            logger.info(
                "[ARCAMITTE AUDIT] Shredding físico completado por bloques para: %s",
                path,
            )
        else:
            file_name = getattr(file_field, "name", None)
            storage = getattr(file_field, "storage", None)
            if file_name and storage is not None:
                logger.info(
                    "[ARCAMITTE AUDIT] Eliminación en almacenamiento remoto (+ Crypto-Shredding DEK) para: %s",
                    file_name,
                )

        file_field.delete(save=False)
        return True
    except Exception as exc:
        logger.error(
            "[ARCAMITTE ERROR] Fallo durante trituración segura de archivo: %s", exc
        )
        try:
            file_field.delete(save=False)
        except Exception as del_exc:
            logger.warning(
                "[ARCAMITTE WARNING] Fallo secundario al desvincular campo de archivo: %s",
                del_exc,
            )
        return False


def get_fernet_engine() -> Any:
    """
    Retorna el motor criptográfico ArcamitteKeyring (CCN-STIC-807 Nivel ALTO / ENS op.exp.11),
    que cifra y descifra todos los secretos (DEKs, TOTP, Outbox) en AES-256-GCM (ARCA_KEK_V2:).
    """
    from arcamitte.crypto import ArcamitteKeyring

    primary_key = getattr(settings, "ARCAMITTE_FERNET_KEY", None)
    configured_keys = getattr(settings, "ARCAMITTE_FERNET_KEYS", [])

    keys: list[str] = []
    if primary_key:
        keys.append(primary_key.decode("utf-8") if isinstance(primary_key, bytes) else str(primary_key))
    for k in configured_keys:
        k_str = k.decode("utf-8") if isinstance(k, bytes) else str(k)
        if k_str not in keys:
            keys.append(k_str)

    if not keys:
        raise ValueError("settings.ARCAMITTE_FERNET_KEY no se encuentra configurada.")

    return ArcamitteKeyring(keys)


def record_audit_log(
    action: str,
    email: str = "",
    ip: str | None = None,
    user_agent: str = "",
    details: str | dict[str, Any] = "",
    document: Any = None,
    origin_uo: Any = None,
    target_uo: Any = None,
    ip_address: str | None = None,
    result: str | None = None,
    actor_username: str = "",
) -> Any:
    """
    Crea y persiste un registro de auditoría en DocumentAccessLog con encadenamiento
    criptográfico íntegro (Hash Chaining) conforme a ENS RD 311/2022 (op.exp.8 / op.exp.10).
    """
    import json
    from django.core.serializers.json import DjangoJSONEncoder
    from arcamitte.models import DocumentAccessLog

    effective_ip = ip or ip_address

    details_str = (
        json.dumps(details, ensure_ascii=False, cls=DjangoJSONEncoder)
        if isinstance(details, dict)
        else str(details or "")
    )
    return DocumentAccessLog.objects.create(
        document=document,
        email=email,
        action=action,
        result=result or DocumentAccessLog.Result.SUCCESS,
        actor_username=actor_username or "",
        details=details_str,
        origin_uo=origin_uo,
        target_uo=target_uo,
        ip_address=effective_ip,
        user_agent=user_agent,
    )


def get_server_fernet_key() -> bytes:
    """Obtiene y normaliza la clave activa de servidor ARCAMITTE_FERNET_KEY en bytes."""
    key = getattr(settings, "ARCAMITTE_FERNET_KEY", None)
    if not key:
        raise ValueError("settings.ARCAMITTE_FERNET_KEY no se encuentra configurada.")
    if isinstance(key, str):
        return key.strip().encode("utf-8")
    return key


def reactivate_document(
    document: EncryptedDocument,
    original_file: Any,
    new_emails: list[str] | str | Any = None,
    burn_policy: str | None = None,
    new_description: str | None = None,
    origin_uo: OrganizationalUnit | None = None,
    target_uo: OrganizationalUnit | None = None,
    uploaded_by: Any = None,
    admin_user: Any = None,
    client_ip: str | None = None,
    user_agent: str | None = None,
    expires_at: Any | None = None,
) -> EncryptedDocument:
    """
    Reactiva un documento existente (consumido o activo) re-cifrándolo con una nueva DEK,
    reemplazando la lista de destinatarios autorizados exclusivamente por los nuevos correos
    y preservando todo el historial previo en DocumentAccessLog.
    """
    validate_document_file(original_file)
    max_file_size = getattr(settings, "ARCAMITTE_MAX_FILE_SIZE", 50 * 1024 * 1024)
    if getattr(original_file, "size", 0) > max_file_size:
        raise ValidationError(
            _("El archivo excede el tamaño máximo permitido de %(max_mb).0f MB.")
            % {"max_mb": max_file_size / (1024 * 1024)}
        )

    # Validar destinatarios antes de tocar almacenamiento
    normalized_emails = (
        normalize_and_validate_email_list(new_emails)
        if new_emails is not None
        else document.allowed_emails
    )

    # Escaneo antivirus ClamAV en memoria también en reactivación
    if getattr(settings, "ARCAMITTE_CLAMAV_ENABLED", False):
        import socket
        from arcamitte.antivirus import AntivirusError, scan_file_stream

        try:
            is_clean, threat_name = scan_file_stream(original_file)
            if not is_clean:
                actor_obj = uploaded_by or admin_user
                record_audit_log(
                    action=DocumentAccessLog.Action.MALWARE_DETECTADO,
                    email=getattr(actor_obj, "email", "desconocido") or "desconocido",
                    ip=client_ip,
                    user_agent=user_agent or "",
                    result=DocumentAccessLog.Result.DENIED,
                    actor_username=getattr(actor_obj, "username", ""),
                    details={
                        "threat_name": threat_name,
                        "filename": getattr(original_file, "name", document.original_filename),
                        "context": "reactivation",
                    },
                    document=document,
                    origin_uo=origin_uo or document.origin_uo,
                    target_uo=target_uo or document.target_uo,
                )
                dispatch_siem_event(
                    event_type="malware_detected",
                    details={
                        "threat_name": threat_name,
                        "filename": getattr(original_file, "name", document.original_filename),
                        "context": "reactivation",
                        "uploaded_by": getattr(actor_obj, "username", "anonymous"),
                    },
                    ip_address=client_ip,
                )
                raise ValidationError(
                    _(
                        "Amenaza de malware detectada por el motor antivirus: %(threat)s. "
                        "La reactivación ha sido bloqueada."
                    )
                    % {"threat": threat_name}
                )
        except (AntivirusError, socket.error) as av_exc:
            if not getattr(settings, "ARCAMITTE_CLAMAV_FAIL_OPEN", False):
                raise ValidationError(
                    _(
                        "El motor antivirus ClamAV no está disponible para inspeccionar el archivo. "
                        "Por política de seguridad estricta (Fail-Secure), la subida ha sido bloqueada."
                    )
                ) from av_exc

    new_hash = calculate_file_sha256(original_file)
    if new_hash != document.file_hash:
        raise ValidationError(
            _(
                "El archivo proporcionado no coincide con el hash SHA-256 del documento original."
            )
        )

    dek: bytes = generate_dek()
    engine = get_fernet_engine()
    encrypted_dek_str = engine.encrypt(dek).decode("utf-8")

    filename = (
        getattr(original_file, "name", document.original_filename)
        or document.original_filename
    )
    clean_filename = os.path.basename(filename)
    enc_filename = f"{clean_filename}.enc"

    old_file_name: str | None = None
    old_file_storage: Any = None
    saved_new_name: str | None = None
    with transaction.atomic():
        locked_doc = (
            EncryptedDocument.objects.select_for_update(of=("self",))
            .filter(pk=document.pk)
            .first()
        )
        if not locked_doc:
            raise ValidationError(_("El documento a reactivar ya no existe."))

        if locked_doc.encrypted_file and locked_doc.encrypted_file.name:
            old_file_name = locked_doc.encrypted_file.name
            old_file_storage = locked_doc.encrypted_file.storage

        try:
            with encrypt_stream_to_spooled_file(original_file, dek=dek, chunk_size=CHUNK_SIZE) as encrypted_tmp:
                locked_doc.encrypted_file.save(enc_filename, File(encrypted_tmp), save=False)
                saved_new_name = locked_doc.encrypted_file.name

            locked_doc.encrypted_dek = encrypted_dek_str
            locked_doc.allowed_emails = normalized_emails
            if burn_policy:
                locked_doc.burn_policy = burn_policy
            if locked_doc.classification == EncryptedDocument.Classification.RESTRINGIDO:
                locked_doc.burn_policy = EncryptedDocument.BurnPolicy.FIRST_ACCESS
            if new_description is not None:
                locked_doc.description = new_description
            if origin_uo is not None:
                locked_doc.origin_uo = origin_uo
            if target_uo is not None:
                locked_doc.target_uo = target_uo
            if uploaded_by is not None:
                locked_doc.uploaded_by = uploaded_by

            if expires_at is not None:
                locked_doc.expires_at = expires_at
            elif locked_doc.is_expired():
                locked_doc.expires_at = default_document_expiry()

            locked_doc.is_consumed = False
            locked_doc.consumed_by = None
            locked_doc.consumed_at = None
            locked_doc.consumed_recipients = []
            locked_doc.save()
        except Exception:
            if saved_new_name:
                try:
                    locked_doc.encrypted_file.storage.delete(saved_new_name)
                except Exception as cleanup_exc:
                    logger.warning(
                        "[ARCAMITTE STORAGE] Fallo al limpiar blob tras error en reactivación: %s",
                        cleanup_exc,
                    )
            raise

        # Invalidar tokens pendientes previos de este documento
        AccessVerificationToken.objects.filter(document=locked_doc, is_used=False).update(
            is_used=True
        )

        admin_identifier = (
            getattr(admin_user, "email", None)
            or getattr(admin_user, "username", None)
            or str(admin_user or "admin")
        )
        DocumentAccessLog.objects.create(
            document=locked_doc,
            email=admin_identifier,
            action=DocumentAccessLog.Action.REACTIVACION_DOCUMENTO,
            origin_uo=locked_doc.origin_uo,
            target_uo=locked_doc.target_uo,
            ip_address=client_ip,
            user_agent=user_agent,
        )

    if old_file_name and old_file_name != saved_new_name and old_file_storage is not None:
        from django.db.models.fields.files import FieldFile

        old_field_file = FieldFile(
            EncryptedDocument(),
            EncryptedDocument._meta.get_field("encrypted_file"),
            old_file_name,
        )
        old_field_file.storage = old_file_storage
        _schedule_post_commit_shred(old_field_file)

    logger.info(
        f"[ARCAMITTE AUDIT] Documento {locked_doc.file_hash[:12]}... reactivado exitosamente por '{admin_identifier}'."
    )
    return locked_doc


def terminate_document_manually(
    document: EncryptedDocument,
    admin_user: Any,
    client_ip: str | None = None,
    user_agent: str | None = None,
    reason: str = "",
) -> tuple[bool, str]:
    """
    Finaliza deliberadamente el asiento de un documento en la pasarela segura.
    Garantiza la inmutabilidad del asiento y de los logs de auditoría:
    1. Tritura físicamente el archivo cifrado en disco con borrado seguro (shredding).
    2. Marca el documento como consumido (is_consumed=True, consumed_at=now()).
    3. Registra la constancia de vicisitud en DocumentAccessLog con acción FINALIZACION_MANUAL.
    """
    if document.is_consumed:
        return False, str(
            _(
                "El asiento ya se encuentra finalizado y el archivo ha sido retirado."
            )
        )

    user_identifier = getattr(admin_user, "username", str(admin_user))
    user_email = getattr(admin_user, "email", user_identifier) or user_identifier

    file_to_shred: Any = None
    with transaction.atomic():
        locked_doc = (
            EncryptedDocument.objects.select_for_update(of=("self",))
            .filter(pk=document.pk)
            .first()
        )
        if not locked_doc or locked_doc.is_consumed:
            return False, str(
                _(
                    "El asiento ya se encuentra finalizado y el archivo ha sido retirado."
                )
            )

        file_to_shred = locked_doc.encrypted_file if locked_doc.encrypted_file else None

        # Crypto-Shredding: destrucción irreversible de la DEK y referencia física en BD
        locked_doc.encrypted_file = None
        locked_doc.encrypted_dek = ""
        locked_doc.is_consumed = True
        locked_doc.consumed_at = timezone.now()
        locked_doc.consumed_by = f"Finalizado manualmente por {user_identifier}"
        locked_doc.save(
            update_fields=[
                "encrypted_file",
                "encrypted_dek",
                "is_consumed",
                "consumed_at",
                "consumed_by",
                "updated_at",
            ]
        )

        # Invalidar cualquier token OTP pendiente del documento terminado
        AccessVerificationToken.objects.filter(
            document=locked_doc, is_used=False
        ).update(is_used=True)

        detail_text = (
            f"Asiento finalizado manualmente por {user_identifier} ({user_email})."
        )
        if reason:
            detail_text += f" Motivo: {reason.strip()}"

        DocumentAccessLog.objects.create(
            document=locked_doc,
            email=user_email,
            action=DocumentAccessLog.Action.FINALIZACION_MANUAL,
            origin_uo=locked_doc.origin_uo,
            target_uo=locked_doc.target_uo,
            ip_address=client_ip,
            user_agent=user_agent,
            details=detail_text,
        )

        document.encrypted_file = None
        document.encrypted_dek = ""
        document.is_consumed = True
        document.consumed_at = locked_doc.consumed_at
        document.consumed_by = locked_doc.consumed_by

        logger.info(
            f"[ARCAMITTE AUDIT] Asiento {locked_doc.file_hash[:12]}... finalizado manualmente por {user_identifier}."
        )

    if file_to_shred:
        _schedule_post_commit_shred(file_to_shred)

    return True, str(
        _(
            "Asiento finalizado correctamente. El archivo ha sido destruido físicamente y la vicisitud ha quedado registrada en la auditoría legal."
        )
    )


def check_and_expire_document(
    document: EncryptedDocument,
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> bool:
    """
    Comprueba si un documento ha sobrepasado su plazo de caducidad (expires_at).
    Si ha caducado y continúa activo:
    1. Tritura físicamente el archivo en disco.
    2. Marca el documento como consumido por caducidad automática.
    3. Registra la constancia de vicisitud en DocumentAccessLog con CADUCIDAD_AUTOMATICA.
    Retorna True si el documento caducó y fue cerrado, False en caso contrario.
    """
    if document.is_consumed or not document.is_expired():
        return False

    file_to_shred: Any = None
    with transaction.atomic():
        doc = (
            EncryptedDocument.objects.select_for_update(of=("self",))
            .filter(pk=document.pk)
            .first()
        )
        if not doc or doc.is_consumed or not doc.is_expired():
            return False

        file_to_shred = doc.encrypted_file if doc.encrypted_file else None

        # Crypto-Shredding: destrucción irreversible de la DEK en base de datos
        doc.encrypted_file = None
        doc.encrypted_dek = ""
        doc.is_consumed = True
        doc.consumed_at = timezone.now()
        doc.consumed_by = "Sistema (Caducidad automática sin acceso en plazo)"
        doc.save(
            update_fields=[
                "encrypted_file",
                "encrypted_dek",
                "is_consumed",
                "consumed_at",
                "consumed_by",
                "updated_at",
            ]
        )

        AccessVerificationToken.objects.filter(document=doc, is_used=False).update(
            is_used=True
        )

        expiry_str = (
            doc.expires_at.strftime("%Y-%m-%d %H:%M")
            if doc.expires_at
            else "desconocida"
        )
        DocumentAccessLog.objects.create(
            document=doc,
            email="sistema@arcamitte.local",
            action=DocumentAccessLog.Action.CADUCIDAD_AUTOMATICA,
            origin_uo=doc.origin_uo,
            target_uo=doc.target_uo,
            ip_address=client_ip,
            user_agent=user_agent,
            details=f"Asiento cerrado automáticamente al haber vencido su plazo de disponibilidad ({expiry_str}) sin acceso previo.",
        )

        logger.info(
            f"[ARCAMITTE AUDIT] Asiento {doc.file_hash[:12]}... cerrado automáticamente por caducidad vencida."
        )

    if file_to_shred:
        _schedule_post_commit_shred(file_to_shred)

    document.encrypted_file = None
    document.encrypted_dek = ""
    document.is_consumed = True
    document.consumed_at = doc.consumed_at
    document.consumed_by = doc.consumed_by
    return True


def process_expired_documents() -> int:
    """
    Procesa por lotes todos los documentos activos cuya fecha de caducidad
    haya sido superada. Cierra los asientos, tritura sus archivos físicos
    y levanta las correspondientes vicisitudes de auditoría.
    Retorna el número de asientos cerrados por caducidad.
    """
    now = timezone.now()
    qs = EncryptedDocument.objects.filter(
        is_consumed=False, expires_at__lte=now
    ).order_by("id")
    count = 0
    for doc in qs.iterator(chunk_size=100):
        if check_and_expire_document(doc):
            count += 1
    logger.info(
        f"[ARCAMITTE] Proceso de caducidad completado: {count} documentos cerrados."
    )
    return count


def upload_and_encrypt_document(
    original_file: Any,
    allowed_emails: list[str] | str | Any,
    burn_policy: str = EncryptedDocument.BurnPolicy.FIRST_ACCESS,
    description: str | None = None,
    reopen_existing: bool = False,
    origin_uo: OrganizationalUnit | None = None,
    target_uo: OrganizationalUnit | None = None,
    uploaded_by: Any = None,
    admin_user: Any = None,
    client_ip: str | None = None,
    user_agent: str | None = None,
    precalculated_hash: str | None = None,
    expires_at: Any | None = None,
    classification: str | None = None,
) -> EncryptedDocument:
    """
    Servicio de registro y cifrado desatendido de documentos confidenciales.

    Si 'reopen_existing=True' y ya existe un documento con el mismo hash SHA-256,
    se reactiva automáticamente re-cifrando en disco y actualizando destinatarios
    sin duplicar el identificador en base de datos.

    Retorna: EncryptedDocument (con atributo '_is_reactivated' indicando si fue reactivación)
    """
    validate_document_file(original_file)

    max_size = getattr(settings, "ARCAMITTE_MAX_FILE_SIZE", 50 * 1024 * 1024)
    file_size = getattr(original_file, "size", None)
    if file_size is not None and file_size > max_size:
        raise ValidationError(
            _("El archivo excede el tamaño máximo permitido de %(max_size)s MB.")
            % {"max_size": max_size // (1024 * 1024)}
        )

    # --------------------------------------------------------------------------
    # FASE B: Inspección Antivirus en Memoria (ClamAV zINSTREAM)
    # Zero Disk Footprint: Inspección del flujo antes del cifrado en reposo
    # --------------------------------------------------------------------------
    if getattr(settings, "ARCAMITTE_CLAMAV_ENABLED", False):
        import socket
        from arcamitte.antivirus import (
            scan_file_stream,
            AntivirusError,
        )

        try:
            is_clean, threat_name = scan_file_stream(original_file)
            if not is_clean:
                record_audit_log(
                    action=DocumentAccessLog.Action.MALWARE_DETECTADO,
                    email=getattr(uploaded_by, "email", "desconocido"),
                    ip=client_ip,
                    user_agent=user_agent or "",
                    details={
                        "threat_name": threat_name,
                        "filename": getattr(original_file, "name", "documento"),
                        "file_size": file_size,
                    },
                    document=None,
                    origin_uo=origin_uo,
                    target_uo=target_uo,
                )
                dispatch_siem_event(
                    event_type="malware_detected",
                    details={
                        "threat_name": threat_name,
                        "filename": getattr(original_file, "name", "documento"),
                        "origin_uo": origin_uo.alias if origin_uo else None,
                        "uploaded_by": getattr(uploaded_by, "username", "anonymous"),
                    },
                    ip_address=client_ip,
                )
                raise ValidationError(
                    _(
                        "Amenaza de malware detectada por el motor antivirus: %(threat)s. "
                        "La subida ha sido bloqueada y registrada para auditoría legal."
                    )
                    % {"threat": threat_name}
                )
        except (AntivirusError, socket.error) as av_exc:
            fail_open = getattr(settings, "ARCAMITTE_CLAMAV_FAIL_OPEN", False)
            if not fail_open:
                raise ValidationError(
                    _(
                        "El motor antivirus ClamAV no está disponible para inspeccionar el archivo. "
                        "Por política de seguridad estricta (Fail-Secure), la subida ha sido bloqueada."
                    )
                ) from av_exc

    # Resolución del usuario que sube el archivo
    if uploaded_by is None and admin_user is not None:
        if hasattr(admin_user, "is_authenticated") and admin_user.is_authenticated:
            uploaded_by = admin_user

    # Comprobación de seguridad y segregación de funciones (ENS op.acc.2 / op.acc.3)
    if (
        uploaded_by is not None
        and not is_global_admin(uploaded_by)
    ):
        from arcamitte.permissions import can_upload_to_uo

        if origin_uo is not None:
            if not UserUOMembership.objects.filter(
                user=uploaded_by, uo=origin_uo, is_active=True, uo__is_active=True
            ).exists():
                raise ValidationError(
                    _("El usuario no pertenece a la UO emisora seleccionada.")
                )
            if not can_upload_to_uo(uploaded_by, origin_uo):
                raise ValidationError(
                    _(
                        "Segregación de funciones (ENS op.acc.3): el rol de Auditor es de solo inspección y no puede emitir ni cifrar documentos."
                    )
                )
        elif not can_upload_to_uo(uploaded_by, None):
            raise ValidationError(
                _(
                    "Segregación de funciones (ENS op.acc.3): su rol de auditoría no permite emitir nuevos documentos."
                )
            )

    normalized_emails = normalize_and_validate_email_list(allowed_emails)
    file_hash = (precalculated_hash or "").strip().lower() or calculate_file_sha256(
        original_file
    )

    existing_doc = EncryptedDocument.objects.filter(file_hash=file_hash).first()
    if existing_doc:
        if reopen_existing:
            # Comprobación de seguridad: El usuario debe pertenecer a la origin_uo del documento existente si no es superusuario
            if (
                uploaded_by is not None
                and not is_global_admin(uploaded_by)
            ):
                if existing_doc.origin_uo is not None:
                    if not UserUOMembership.objects.filter(
                        user=uploaded_by,
                        uo=existing_doc.origin_uo,
                        is_active=True,
                        uo__is_active=True,
                    ).exists():
                        raise ValidationError(
                            _(
                                "Ya existe un documento registrado con este mismo hash pero pertenece a otra Unidad Organizativa. No tiene autorización para reactivarlo."
                            )
                        )
                    # Solo un ADMIN de la UO emisora puede reactivar un documento ya cerrado o sobrescribir uno ajeno
                    is_origin_admin = UserUOMembership.objects.filter(
                        user=uploaded_by,
                        uo=existing_doc.origin_uo,
                        is_active=True,
                        uo__is_active=True,
                        role=UserUOMembership.Role.ADMIN,
                    ).exists()
                    if not is_origin_admin and (
                        existing_doc.is_consumed
                        or (existing_doc.uploaded_by_id and existing_doc.uploaded_by_id != uploaded_by.id)
                    ):
                        raise ValidationError(
                            _(
                                "Solo un Administrador de la Unidad Organizativa emisora puede reactivar o sobrescribir un asiento documental ya existente."
                            )
                        )
                elif existing_doc.uploaded_by != uploaded_by:
                    raise ValidationError(
                        _(
                            "Ya existe un documento registrado con este mismo hash correspondiente a un asiento personal de otro usuario. No tiene autorización para reactivarlo."
                        )
                    )

            reactivated = reactivate_document(
                document=existing_doc,
                original_file=original_file,
                new_emails=normalized_emails,
                burn_policy=burn_policy,
                new_description=description,
                origin_uo=origin_uo,
                target_uo=target_uo,
                uploaded_by=uploaded_by,
                admin_user=admin_user,
                client_ip=client_ip,
                user_agent=user_agent,
                expires_at=expires_at,
            )
            reactivated._is_reactivated = True
            return reactivated
        raise ValidationError(
            _("Ya existe un documento registrado con este mismo hash SHA-256.")
        )

    dek: bytes = generate_dek()
    engine = get_fernet_engine()
    encrypted_dek_str: str = engine.encrypt(dek).decode("utf-8")

    filename = getattr(original_file, "name", "documento")
    clean_filename = os.path.basename(filename)
    encrypted_filename = f"{clean_filename}.enc"

    effective_classification = (
        classification
        if classification in EncryptedDocument.Classification.values
        else EncryptedDocument.Classification.CONFIDENCIAL
    )
    effective_burn_policy = burn_policy or EncryptedDocument.BurnPolicy.FIRST_ACCESS
    # ENS mp.info.2: La clasificación RESTRINGIDO impone política de descarga única (FIRST_ACCESS)
    if effective_classification == EncryptedDocument.Classification.RESTRINGIDO:
        effective_burn_policy = EncryptedDocument.BurnPolicy.FIRST_ACCESS

    doc_kwargs: dict[str, Any] = {
        "original_filename": clean_filename,
        "file_hash": file_hash,
        "encrypted_dek": encrypted_dek_str,
        "allowed_emails": normalized_emails,
        "burn_policy": effective_burn_policy,
        "classification": effective_classification,
        "is_consumed": False,
        "origin_uo": origin_uo,
        "target_uo": target_uo,
        "uploaded_by": uploaded_by,
    }
    if description is not None:
        doc_kwargs["description"] = description
    if expires_at is not None:
        doc_kwargs["expires_at"] = expires_at

    # --------------------------------------------------------------------------
    # FASE B: Sellado Criptográfico Cualificado de Tiempo (RFC 3161 — ENS mp.info.4)
    # --------------------------------------------------------------------------
    rfc3161_obtained = False
    if getattr(settings, "ARCAMITTE_RFC3161_ENABLED", False):
        from arcamitte.timestamping import (
            request_rfc3161_timestamp,
            token_to_base64,
            TimestampingError,
        )

        try:
            raw_hash_bytes = bytes.fromhex(file_hash)
            tsr_bytes = request_rfc3161_timestamp(raw_hash_bytes)
            doc_kwargs["timestamp_token"] = token_to_base64(tsr_bytes)
            doc_kwargs["timestamp_authority"] = getattr(
                settings, "ARCAMITTE_RFC3161_TSA_URL", ""
            )
            rfc3161_obtained = True
        except TimestampingError as ts_exc:
            if not getattr(settings, "ARCAMITTE_RFC3161_FAIL_OPEN", False):
                raise ValidationError(
                    _(
                        "No se pudo obtener el sello de tiempo cualificado RFC 3161 obligatorio (Fail-Closed ENS mp.info.4)."
                    )
                ) from ts_exc
            logger.warning(
                "[RFC3161 FAIL-OPEN] No se pudo obtener sello de tiempo para el documento %s: %s",
                file_hash[:12],
                ts_exc,
            )

    document = EncryptedDocument(**doc_kwargs)
    saved_blob_name: str | None = None
    try:
        with encrypt_stream_to_spooled_file(original_file, dek=dek, chunk_size=CHUNK_SIZE) as encrypted_tmp:
            document.encrypted_file.save(encrypted_filename, File(encrypted_tmp), save=False)
            saved_blob_name = document.encrypted_file.name
            document.save()
    except Exception:
        if saved_blob_name:
            try:
                document.encrypted_file.storage.delete(saved_blob_name)
            except Exception as cleanup_exc:
                logger.warning(
                    "[ARCAMITTE STORAGE] Fallo al limpiar blob huérfano tras error de subida: %s",
                    cleanup_exc,
                )
        raise

    uploader_email = getattr(uploaded_by, "email", "") or getattr(uploaded_by, "username", "sistema")
    uploader_username = getattr(uploaded_by, "username", "sistema")
    record_audit_log(
        action=DocumentAccessLog.Action.DOCUMENTO_SUBIDO,
        email=uploader_email,
        ip=client_ip,
        user_agent=user_agent or "",
        actor_username=uploader_username,
        details={
            "doc_hash": file_hash,
            "filename": clean_filename,
            "classification": effective_classification,
            "burn_policy": effective_burn_policy,
            "recipients_count": len(normalized_emails),
        },
        document=document,
        origin_uo=origin_uo,
        target_uo=target_uo,
    )
    if rfc3161_obtained:
        record_audit_log(
            action=DocumentAccessLog.Action.SELLO_TIEMPO_RFC3161_GENERADO,
            email=uploader_email,
            ip=client_ip,
            user_agent=user_agent or "",
            actor_username=uploader_username,
            details={
                "doc_hash": file_hash,
                "tsa_url": document.timestamp_authority,
            },
            document=document,
            origin_uo=origin_uo,
            target_uo=target_uo,
        )

    logger.info(
        f"[ARCAMITTE AUDIT] Documento registrado exitosamente: id={document.pk} "
        f"hash={document.file_hash[:12]}... política={document.burn_policy}"
    )
    document._is_reactivated = False
    return document


def request_document_access(
    file_hash: str,
    email: str,
    client_ip: str | None = None,
    user_agent: str | None = None,
    base_url: str | None = None,
) -> tuple[bool, str]:
    """
    Servicio de solicitud desatendida de acceso a documentos confidenciales.
    Mitigación de enumeración y timing attacks con PBKDF2 simulado.
    """
    clean_hash = (file_hash or "").strip().lower()
    clean_email = (email or "").strip().lower()

    if not HASH_REGEX.match(clean_hash):
        _simulate_timing_mitigation_hash(clean_email)
        return True, str(GENERIC_ACCESS_MESSAGE)

    try:
        normalized_email = validate_safe_email(clean_email)
    except ValidationError:
        _simulate_timing_mitigation_hash(b"invalid_email")
        return True, str(GENERIC_ACCESS_MESSAGE)

    document = EncryptedDocument.objects.filter(file_hash=clean_hash).first()

    if not document:
        _simulate_timing_mitigation_hash(normalized_email)
        return True, str(GENERIC_ACCESS_MESSAGE)

    # Verificación de autorización previa (Mitigación de enumeración y fuga de metadatos)
    if not document.is_email_authorized(normalized_email):
        _simulate_timing_mitigation_hash(normalized_email)
        return True, str(GENERIC_ACCESS_MESSAGE)

    # Verificación de caducidad del asiento (vencimiento de plazo)
    if not document.is_consumed and document.is_expired():
        check_and_expire_document(document, client_ip=client_ip, user_agent=user_agent)

    # Caso 1: El documento ya fue consumido por completo (notificar exclusivamente al autorizado)
    if document.is_consumed:
        consumed_at_str = (
            document.consumed_at.strftime("%Y-%m-%d %H:%M:%S UTC")
            if document.consumed_at
            else _("fecha no registrada")
        )
        consumed_by_str = document.consumed_by or _("un usuario autorizado")
        doc_name = document.original_filename or f"Documento_{document.file_hash[:8]}"
        desc_part = (
            f"• Descripción: {document.description}\n" if document.description else ""
        )

        post_consume_message = (
            f"Estimado/a usuario/a,\n\n"
            f"Le informamos de que el documento solicitado ya fue retirado de la pasarela el {consumed_at_str} por {consumed_by_str} "
            f"y no se encuentra disponible para su descarga.\n\n"
            f"DATOS DEL DOCUMENTO:\n"
            f"• Archivo: {doc_name}\n"
            f"{desc_part}"
            f"• Identificador (SHA-256): {document.file_hash}\n\n"
            f"Por motivos de confidencialidad y seguridad, el documento deja de estar accesible en la plataforma tras su entrega. "
            f"Si precisa una copia, por favor solicítela directamente a dicha dirección.\n\n"
            f"Atentamente,\n"
            f"Servicio de Entrega Segura - Arcamitte"
        )

        from arcamitte.utils import sanitize_email_subject

        safe_doc_name = sanitize_email_subject(doc_name)
        dispatch_email(
            subject=_("Información sobre su solicitud: Documento '%(filename)s'")
            % {"filename": safe_doc_name},
            message=post_consume_message,
            from_email=getattr(
                settings, "DEFAULT_FROM_EMAIL", "no-reply@arcamitte.local"
            ),
            recipient_list=[normalized_email],
            fail_silently=True,
        )

        DocumentAccessLog.objects.create(
            document=document,
            email=normalized_email,
            action=DocumentAccessLog.Action.INTENTO_POST_CONSUMO,
            origin_uo=document.origin_uo,
            target_uo=document.target_uo,
            ip_address=client_ip,
            user_agent=user_agent,
        )
        return True, str(GENERIC_ACCESS_MESSAGE)

    # Caso 2: Política ALL_RECIPIENTS y el destinatario ya descargó su copia individual
    if (
        document.burn_policy == EncryptedDocument.BurnPolicy.ALL_RECIPIENTS
        and document.is_email_consumed(normalized_email)
    ):
        DocumentAccessLog.objects.create(
            document=document,
            email=normalized_email,
            action=DocumentAccessLog.Action.INTENTO_POST_CONSUMO,
            origin_uo=document.origin_uo,
            target_uo=document.target_uo,
            ip_address=client_ip,
            user_agent=user_agent,
        )
        doc_name = document.original_filename or f"Documento_{document.file_hash[:8]}"
        desc_part = (
            f"• Descripción: {document.description}\n" if document.description else ""
        )
        from arcamitte.utils import sanitize_email_subject

        safe_doc_name = sanitize_email_subject(doc_name)
        dispatch_email(
            subject=_("Aviso: Copia ya descargada de '%(filename)s'")
            % {"filename": safe_doc_name},
            message=(
                f"Estimado/a usuario/a,\n\n"
                f"Le comunicamos que su dirección de correo ya ha descargado previamente este documento.\n\n"
                f"DATOS DEL DOCUMENTO:\n"
                f"• Archivo: {doc_name}\n"
                f"{desc_part}"
                f"• Identificador (SHA-256): {document.file_hash}\n\n"
                f"Por motivos de seguridad, cada destinatario autorizado dispone de una única descarga. "
                f"Si necesita volver a consultar el archivo, por favor revise sus descargas locales o contacte con el remitente.\n\n"
                f"Atentamente,\n"
                f"Servicio de Entrega Segura - Arcamitte"
            ),
            from_email=getattr(
                settings, "DEFAULT_FROM_EMAIL", "no-reply@arcamitte.local"
            ),
            recipient_list=[normalized_email],
            fail_silently=True,
        )
        return True, str(GENERIC_ACCESS_MESSAGE)

    # Caso 3: Documento activo y correo en lista blanca (operación atómica con Outbox cifrado)
    if document.is_email_authorized(normalized_email):
        # ENS op.acc.5: Límite horario acumulado de solicitudes OTP por (documento, correo)
        hourly_limit = int(getattr(settings, "ARCAMITTE_OTP_EMAIL_HOURLY_LIMIT", 10) or 10)
        one_hour_ago = timezone.now() - timedelta(hours=1)
        recent_otp_count = AccessVerificationToken.objects.filter(
            document=document,
            email=normalized_email,
            created_at__gte=one_hour_ago,
        ).count()
        if recent_otp_count >= hourly_limit:
            _simulate_timing_mitigation_hash()
            record_audit_log(
                action=DocumentAccessLog.Action.ACCESO_DENEGADO,
                email=normalized_email,
                ip=client_ip,
                user_agent=user_agent or "",
                result=DocumentAccessLog.Result.DENIED,
                document=document,
                origin_uo=document.origin_uo,
                target_uo=document.target_uo,
                details={
                    "motivo": "otp_hourly_limit_exceeded",
                    "recent_count": recent_otp_count,
                    "limit": hourly_limit,
                },
            )
            return True, str(GENERIC_ACCESS_MESSAGE)

        # Registrar SOLICITUD_OTP para trazabilidad completa y métrica otp_solicitados (ENS op.exp.8 / op.mon.2)
        record_audit_log(
            action=DocumentAccessLog.Action.SOLICITUD_OTP,
            email=normalized_email,
            ip=client_ip,
            user_agent=user_agent or "",
            document=document,
            origin_uo=document.origin_uo,
            target_uo=document.target_uo,
            details="Solicitud de código OTP temporal procesada.",
        )

        otp_code = "".join(secrets.choice("0123456789") for _ in range(6))
        expires_at = timezone.now() + timedelta(minutes=15)

        try:
            redeem_path = reverse("arcamitte:redeem-otp")
        except Exception:
            redeem_path = "/arcamitte/canjear/"

        query_params = f"?hash={document.file_hash}"
        redeem_url = (
            f"{base_url.rstrip('/')}{redeem_path}{query_params}"
            if base_url
            else f"{redeem_path}{query_params}"
        )

        policy_note = (
            "El documento permanecerá disponible hasta que todos los destinatarios autorizados hayan completado su descarga."
            if document.burn_policy == EncryptedDocument.BurnPolicy.ALL_RECIPIENTS
            else "Por motivos de seguridad y confidencialidad, el documento dejará de estar disponible una vez completada la primera descarga."
        )

        from arcamitte.utils import sanitize_email_subject

        doc_name = document.original_filename or f"Documento_{document.file_hash[:8]}"
        safe_doc_name = sanitize_email_subject(doc_name)
        desc_part = (
            f"• Descripción: {document.description}\n" if document.description else ""
        )
        email_subject = str(
            _("Código de verificación para '%(filename)s' - Arcamitte")
            % {"filename": safe_doc_name}
        )
        email_body = (
            f"Estimado/a usuario/a,\n\n"
            f"Ha solicitado el acceso al siguiente documento:\n"
            f"• Archivo: {doc_name}\n"
            f"{desc_part}"
            f"• Identificador (SHA-256):\n"
            f"  {document.file_hash}\n\n"
            f"Su código de verificación temporal es:\n"
            f"{otp_code}\n\n"
            f"Validez: 15 minutos (máximo 3 intentos permitidos).\n\n"
            f"Puede acceder directamente a la descarga a través del siguiente enlace:\n"
            f"{redeem_url}\n\n"
            f"Aviso de seguridad:\n"
            f"{policy_note}\n\n"
            f"Atentamente,\n"
            f"Servicio de Entrega Segura - Arcamitte"
        )

        from arcamitte.models import OutboundJob
        from arcamitte.outbox import enqueue_email_job

        with transaction.atomic():
            locked_doc = (
                EncryptedDocument.objects.select_for_update(of=("self",))
                .filter(pk=document.pk)
                .first()
            )
            if not locked_doc or locked_doc.is_consumed or locked_doc.is_expired():
                return True, str(GENERIC_ACCESS_MESSAGE)

            AccessVerificationToken.objects.filter(
                document=locked_doc,
                email=normalized_email,
                is_used=False,
            ).update(is_used=True)

            new_token = AccessVerificationToken(
                document=locked_doc,
                email=normalized_email,
                expires_at=expires_at,
                is_used=False,
                failed_attempts=0,
            )
            new_token.set_otp_code(otp_code)
            new_token.save()

            enqueue_email_job(
                subject=email_subject,
                message=email_body,
                from_email=getattr(
                    settings, "DEFAULT_FROM_EMAIL", "no-reply@arcamitte.local"
                ),
                recipient_list=[normalized_email],
                priority=OutboundJob.Priority.HIGH,
                audit_action=DocumentAccessLog.Action.OTP_ENVIADO,
                audit_document=locked_doc,
                audit_email=normalized_email,
                audit_ip=client_ip,
                audit_user_agent=user_agent or "",
                fail_silently=False,
            )

        return True, str(GENERIC_ACCESS_MESSAGE)

    # Correo no autorizado: PBKDF2 simulado y respuesta neutra
    _simulate_timing_mitigation_hash(normalized_email)
    return True, str(GENERIC_ACCESS_MESSAGE)


def generate_corporate_email_text(
    document: EncryptedDocument, base_url: str | None = None
) -> str:
    """
    Genera el texto formal para notificar al destinatario,
    incluyendo nombre del archivo, descripción, identificador SHA-256 e instrucciones de acceso.
    """
    url_root = str(
        base_url
        or getattr(settings, "ARCAMITTE_BASE_URL", "https://127.0.0.1:8000")
        or "https://127.0.0.1:8000"
    ).rstrip("/")
    solicitar_url = f"{url_root}/arcamitte/solicitar/?hash={document.file_hash}"
    policy_desc = (
        "El documento permanecerá disponible en la plataforma hasta que todos los destinatarios autorizados hayan completado su descarga."
        if document.burn_policy == EncryptedDocument.BurnPolicy.ALL_RECIPIENTS
        else "Por motivos de seguridad y confidencialidad, el documento dejará de estar disponible una vez completada la primera descarga."
    )
    desc_part = (
        f"\n• Descripción: {document.description}" if document.description else ""
    )

    return (
        f"Estimado/a destinatario/a,\n\n"
        f"Le informamos de que se ha puesto a su disposición el siguiente documento para su descarga segura a través de Arcamitte:\n\n"
        f"DATOS DEL DOCUMENTO:\n"
        f"• Nombre del archivo: {document.original_filename}"
        f"{desc_part}\n"
        f"• Identificador (Hash SHA-256):\n"
        f"  {document.file_hash}\n\n"
        f"INSTRUCCIONES DE DESCARGA:\n"
        f"1. Acceda al siguiente enlace para iniciar la descarga:\n"
        f"   {solicitar_url}\n"
        f"2. Indique su dirección de correo electrónico para recibir un código de verificación temporal.\n"
        f"3. Introduzca el código recibido en la pasarela para descargar el archivo.\n\n"
        f"AVISO DE SEGURIDAD:\n"
        f"{policy_desc}\n\n"
        f"Atentamente,\n"
        f"Servicio de Entrega Segura - Arcamitte"
    )


def _apply_forensic_watermark_if_needed(
    document: EncryptedDocument,
    decrypted_bytes: bytes,
    recipient_label: str,
    client_ip: str | None,
) -> tuple[bool, bytes, bool, str]:
    """
    Aplica la marca de agua forense en metadatos PDF antes de entregar o destruir el archivo.
    Respeta política Fail-Closed por defecto (ARCAMITTE_WATERMARK_FAIL_OPEN=False):
    si el estampado falla, aborta la operación sin entregar ni quemar el documento.

    Retorna: (ok, payload_bytes, watermark_applied, error_message)
    """
    if not getattr(settings, "ARCAMITTE_WATERMARK_ENABLED", True):
        return True, decrypted_bytes, False, ""

    is_pdf = document.original_filename.lower().endswith(".pdf") or decrypted_bytes.startswith(b"%PDF")
    if not is_pdf:
        return True, decrypted_bytes, False, ""

    from arcamitte.watermark import WatermarkError, apply_pdf_watermark

    try:
        watermarked = apply_pdf_watermark(
            pdf_content=decrypted_bytes,
            recipient_email=recipient_label,
            client_ip=client_ip or "",
            doc_hash=document.file_hash,
        )
        return True, watermarked, True, ""
    except WatermarkError as wm_exc:
        fail_open = getattr(settings, "ARCAMITTE_WATERMARK_FAIL_OPEN", False)
        if fail_open:
            logger.warning(
                "[WATERMARK FAIL-OPEN] Fallo al aplicar marca forense a %s: %s",
                document.file_hash[:12],
                wm_exc,
            )
            return True, decrypted_bytes, False, ""
        logger.error(
            "[WATERMARK FAIL-CLOSED] Entrega bloqueada por fallo en trazabilidad forense de %s: %s",
            document.file_hash[:12],
            wm_exc,
        )
        return (
            False,
            b"",
            False,
            str(
                _(
                    "No se pudo aplicar la marca de agua forense obligatoria al PDF. "
                    "Por política de seguridad (Fail-Closed), la descarga ha sido bloqueada y el documento permanece intacto."
                )
            ),
        )
    except Exception as wm_exc:
        fail_open = getattr(settings, "ARCAMITTE_WATERMARK_FAIL_OPEN", False)
        if fail_open:
            logger.warning(
                "[WATERMARK FAIL-OPEN] Error imprevisto en marca forense para %s: %s",
                document.file_hash[:12],
                wm_exc,
            )
            return True, decrypted_bytes, False, ""
        logger.error(
            "[WATERMARK FAIL-CLOSED] Error imprevisto bloqueando entrega de %s: %s",
            document.file_hash[:12],
            wm_exc,
        )
        return (
            False,
            b"",
            False,
            str(
                _(
                    "No se pudo aplicar la marca de agua forense obligatoria al PDF. "
                    "Por política de seguridad (Fail-Closed), la descarga ha sido bloqueada y el documento permanece intacto."
                )
            ),
        )


def _decrypt_document_to_spooled_file(document: EncryptedDocument) -> BinaryIO:
    """
    Descifra la DEK (ArcamitteKeyring AES-256-GCM) y el archivo binario en streaming AES-256-GCM (ARCA1)
    hacia un SecureSpooledTemporaryFile acotado en RAM con cierre determinista del stream origen.
    """
    if not document.encrypted_dek:
        raise ArcamitteCryptoError("La DEK del documento ha sido destruida (Crypto-Shredded).")
    if not document.encrypted_file:
        raise ArcamitteCryptoError("El archivo cifrado no está disponible en almacenamiento.")

    engine = get_fernet_engine()
    dek_bytes = engine.decrypt(document.encrypted_dek.encode("utf-8"))

    with document.encrypted_file.open("rb") as enc_stream:
        return cast(BinaryIO, decrypt_stream_to_spooled_file(enc_stream, dek=dek_bytes))


def _stream_needs_pdf_watermark(document: EncryptedDocument, decrypted_stream: BinaryIO) -> bool:
    """Determina sin cargar el archivo completo en RAM si debe aplicarse marca forense PDF."""
    if not getattr(settings, "ARCAMITTE_WATERMARK_ENABLED", True):
        return False
    if document.original_filename.lower().endswith(".pdf"):
        return True
    pos = decrypted_stream.tell()
    decrypted_stream.seek(0)
    magic = decrypted_stream.read(4)
    decrypted_stream.seek(pos)
    return magic == b"%PDF"


def _prepare_delivery_stream_with_watermark(
    document: EncryptedDocument,
    decrypted_stream: BinaryIO,
    recipient_label: str,
    client_ip: str | None,
) -> tuple[bool, BinaryIO | None, bool, str]:
    """
    Si el archivo es PDF y el watermark está activo, aplica el estampado forense (Fail-Closed).
    En caso contrario, devuelve el SpooledTemporaryFile en streaming sin cargarlo en RAM.
    """
    if not _stream_needs_pdf_watermark(document, decrypted_stream):
        # ENS mp.info.5: Limpieza de metadatos en documentos OpenXML/ODF
        if bool(getattr(settings, "ARCAMITTE_STRIP_DOCUMENT_METADATA", True)):
            ext = os.path.splitext((document.original_filename or "").lower())[1]
            if ext in {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".odg"}:
                from arcamitte.watermark import sanitize_office_document_stream

                sanitized = sanitize_office_document_stream(decrypted_stream, ext)
                if sanitized is not decrypted_stream:
                    decrypted_stream.close()
                    return True, sanitized, False, ""
        decrypted_stream.seek(0)
        return True, decrypted_stream, False, ""

    from arcamitte.watermark import WatermarkError, apply_watermark_to_pdf_stream

    fail_open = getattr(settings, "ARCAMITTE_WATERMARK_FAIL_OPEN", False)
    try:
        watermarked_stream = apply_watermark_to_pdf_stream(
            pdf_stream=decrypted_stream,
            recipient_email=recipient_label,
            client_ip=client_ip or "N/A",
            doc_hash=document.file_hash,
        )
        decrypted_stream.close()
        return True, watermarked_stream, True, ""
    except WatermarkError as wm_exc:
        if fail_open:
            logger.warning(
                "[ARCAMITTE WATERMARK] Error aplicando marca forense (fail-open): %s",
                wm_exc,
            )
            decrypted_stream.seek(0)
            return True, decrypted_stream, False, ""
        decrypted_stream.close()
        return (
            False,
            None,
            False,
            str(
                _(
                    "No se pudo aplicar la marca de agua forense obligatoria al PDF. "
                    "Por política de seguridad Fail-Closed el documento no ha sido destruido."
                )
            ),
        )


def _schedule_post_commit_shred(file_field: Any) -> None:
    """
    Ejecuta shred_and_delete_file() únicamente después de confirmarse el COMMIT en BD:
    - En producción con autocommit estándar (fuera de atomic), tritura de inmediato tras el commit.
    - Si existe una transacción envolvente activa en producción (ej. ATOMIC_REQUESTS=True),
      difiere la trituración a transaction.on_commit().
    - En pruebas django.test.TestCase (donde la transacción envolvente nunca hace commit real),
      tritura tras haber salido sin error del savepoint interno.
    """
    from django.db import connection

    if not file_field:
        return

    if connection.in_atomic_block:
        is_testing = (
            getattr(settings, "TESTING", False)
            or ("pytest" in sys.modules)
            or ("test" in sys.argv)
        )
        if not is_testing:
            def _run_shred() -> None:
                shred_and_delete_file(file_field)

            transaction.on_commit(_run_shred)
            return

    shred_and_delete_file(file_field)


def _close_stream_silently(stream: BinaryIO | None) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except OSError:
        pass


def consume_document_stream_with_otp(
    file_hash: str,
    email: str,
    entered_otp: str,
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[bool, BinaryIO | None, str, str]:
    """
    Servicio de canje y descifrado en streaming AES-256-GCM (ARCA1) por OTP.
    Separa el ciclo en tres fases para evitar bloqueos largos de BD y pérdida de datos:
    - Fase A (transacción corta): valida token/documento/OTP con select_for_update().
    - Fase B (fuera de transacción): descifra en streaming y aplica marca forense PDF (Fail-Closed).
    - Fase C (transacción corta): re-verifica estado con select_for_update(), consume atómicamente,
      ejecuta Crypto-Shredding (encrypted_dek='') y difiere el shredding físico a post-commit.
    """
    clean_hash = (file_hash or "").strip().lower()
    clean_email = (email or "").strip().lower()
    clean_otp = (entered_otp or "").strip()
    delivery_stream: BinaryIO | None = None

    try:
        # ----------------------------------------------------------------------
        # FASE A (Transacción corta): validación, bloqueo de fila (PostgreSQL-safe)
        # y reserva atómica (claimed_at) para evitar carreras Burn-After-Read.
        # ----------------------------------------------------------------------
        token_id: int | None = None
        with transaction.atomic():
            token = (
                AccessVerificationToken.objects.select_for_update(of=("self",))
                .filter(
                    document__file_hash=clean_hash,
                    email=clean_email,
                    is_used=False,
                )
                .order_by("-created_at")
                .first()
            )

            if not token or not token.is_valid():
                return (
                    False,
                    None,
                    "",
                    str(_("El código de verificación no es válido o ha expirado.")),
                )

            # Evitar que dos peticiones paralelas con el mismo OTP ejecuten Fase B a la vez
            lease_cutoff = timezone.now() - timedelta(seconds=60)
            if token.claimed_at and token.claimed_at > lease_cutoff:
                return (
                    False,
                    None,
                    "",
                    str(_("Existe una descarga en curso para este código de verificación. Espere unos segundos.")),
                )

            document = (
                EncryptedDocument.objects.select_for_update(of=("self",))
                .filter(pk=token.document_id)
                .first()
            )
            if not document:
                return (
                    False,
                    None,
                    "",
                    str(_("El documento ya no se encuentra disponible para su descarga.")),
                )

            # ENS op.acc.5: Verificar el OTP ANTES de revelar el estado del documento (anti-oráculo)
            is_match = token.verify_otp_code(clean_otp)

            if not is_match:
                token.register_failed_attempt()
                if token.failed_attempts >= 3:
                    DocumentAccessLog.objects.create(
                        document=document,
                        email=token.email,
                        action=DocumentAccessLog.Action.OTP_INVALIDO_BLOQUEADO,
                        result=DocumentAccessLog.Result.DENIED,
                        origin_uo=document.origin_uo,
                        target_uo=document.target_uo,
                        ip_address=client_ip,
                        user_agent=user_agent,
                    )
                    return (
                        False,
                        None,
                        "",
                        str(
                            _(
                                "Ha superado el número máximo de intentos permitidos. El acceso ha sido bloqueado por seguridad."
                            )
                        ),
                    )
                DocumentAccessLog.objects.create(
                    document=document,
                    email=token.email,
                    action=DocumentAccessLog.Action.OTP_INTENTO_FALLIDO,
                    result=DocumentAccessLog.Result.FAILURE,
                    origin_uo=document.origin_uo,
                    target_uo=document.target_uo,
                    ip_address=client_ip,
                    user_agent=user_agent,
                    details=f"Intento fallido #{token.failed_attempts} de verificación OTP.",
                )
                return (
                    False,
                    None,
                    "",
                    str(_("El código de verificación no es válido o ha expirado.")),
                )

            if not document.is_consumed and document.is_expired():
                check_and_expire_document(document, client_ip=client_ip, user_agent=user_agent)
                token.is_used = True
                token.save(update_fields=["is_used"])
                return (
                    False,
                    None,
                    "",
                    str(
                        _(
                            "El plazo de disponibilidad de este documento ha expirado y el archivo ha sido retirado de la plataforma."
                        )
                    ),
                )

            if document.is_consumed:
                token.is_used = True
                token.save(update_fields=["is_used"])
                return (
                    False,
                    None,
                    "",
                    str(_("El documento ya no se encuentra disponible para su descarga.")),
                )

            if (
                document.burn_policy == EncryptedDocument.BurnPolicy.ALL_RECIPIENTS
                and document.is_email_consumed(token.email)
            ):
                token.is_used = True
                token.save(update_fields=["is_used"])
                return (
                    False,
                    None,
                    "",
                    str(
                        _(
                            "Usted ya ha descargado este documento con anterioridad. Cada destinatario dispone de un único acceso."
                        )
                    ),
                )

            if not document.encrypted_file:
                return (
                    False,
                    None,
                    "",
                    str(_("El archivo cifrado no está disponible en el servidor.")),
                )

            # Reclamo atómico del token durante la Fase B
            token.claimed_at = timezone.now()
            token.save(update_fields=["claimed_at"])

            token_id = token.pk
            doc_id = document.pk
            token_email = token.email
            doc_snapshot = document

        # ----------------------------------------------------------------------
        # FASE B (FUERA de transacción BD): I/O de descifrado + CPU watermark
        # ----------------------------------------------------------------------
        try:
            decrypted_stream = _decrypt_document_to_spooled_file(doc_snapshot)
            wm_ok, delivery_stream, wm_applied, wm_error = _prepare_delivery_stream_with_watermark(
                document=doc_snapshot,
                decrypted_stream=decrypted_stream,
                recipient_label=token_email,
                client_ip=client_ip,
            )
            if not wm_ok:
                AccessVerificationToken.objects.filter(pk=token_id).update(claimed_at=None)
                return False, None, "", wm_error
        except Exception:
            if token_id is not None:
                AccessVerificationToken.objects.filter(pk=token_id).update(claimed_at=None)
            raise

        # ----------------------------------------------------------------------
        # FASE C (Transacción corta): re-verificación, consumo y Crypto-Shredding
        # ----------------------------------------------------------------------
        file_to_shred: Any = None
        original_filename = doc_snapshot.original_filename

        with transaction.atomic():
            locked_token = (
                AccessVerificationToken.objects.select_for_update(of=("self",))
                .filter(pk=token_id)
                .first()
            )
            locked_doc = (
                EncryptedDocument.objects.select_for_update(of=("self",))
                .filter(pk=doc_id)
                .first()
            )
            if (
                not locked_token
                or locked_token.is_used
                or not locked_doc
                or locked_doc.is_consumed
                or (
                    locked_doc.burn_policy == EncryptedDocument.BurnPolicy.ALL_RECIPIENTS
                    and locked_doc.is_email_consumed(token_email)
                )
            ):
                _close_stream_silently(delivery_stream)
                delivery_stream = None
                return (
                    False,
                    None,
                    "",
                    str(_("El documento ya no se encuentra disponible para su descarga.")),
                )

            locked_token.is_used = True
            locked_token.claimed_at = None
            locked_token.save(update_fields=["is_used", "claimed_at"])

            consumed_list = list(locked_doc.consumed_recipients or [])
            if token_email not in [
                e.strip().lower() for e in consumed_list if isinstance(e, str)
            ]:
                consumed_list.append(token_email)
            locked_doc.consumed_recipients = consumed_list

            should_burn = False
            if locked_doc.burn_policy == EncryptedDocument.BurnPolicy.ALL_RECIPIENTS:
                if locked_doc.are_all_recipients_consumed():
                    should_burn = True
                    locked_doc.consumed_by = (
                        f"todos los destinatarios autorizados "
                        f"({len(consumed_list)}/{len(locked_doc.allowed_emails)})"
                    )
                else:
                    should_burn = False
                    locked_doc.consumed_by = (
                        f"Parcial: {len(consumed_list)}/{len(locked_doc.allowed_emails)}"
                    )
            else:
                should_burn = True
                locked_doc.consumed_by = token_email

            if should_burn:
                file_to_shred = locked_doc.encrypted_file
                locked_doc.encrypted_file = None
                locked_doc.encrypted_dek = ""
                locked_doc.is_consumed = True
                locked_doc.consumed_at = timezone.now()
                locked_doc.save(
                    update_fields=[
                        "encrypted_file",
                        "encrypted_dek",
                        "is_consumed",
                        "consumed_by",
                        "consumed_at",
                        "consumed_recipients",
                    ]
                )
                log_action = DocumentAccessLog.Action.DESCIFRADO_EXITOSO_BURN
                logger.info(
                    "[ARCAMITTE AUDIT] Crypto-Shredding confirmado y destrucción física programada para documento %s... por %s.",
                    locked_doc.file_hash[:12],
                    token_email,
                )
            else:
                locked_doc.save(update_fields=["consumed_by", "consumed_recipients"])
                log_action = DocumentAccessLog.Action.DESCIFRADO_PARCIAL_PRESERVADO
                logger.info(
                    "[ARCAMITTE AUDIT] Descifrado parcial preservado para documento %s... por %s.",
                    locked_doc.file_hash[:12],
                    token_email,
                )

            DocumentAccessLog.objects.create(
                document=locked_doc,
                email=token_email,
                action=log_action,
                origin_uo=locked_doc.origin_uo,
                target_uo=locked_doc.target_uo,
                ip_address=client_ip,
                user_agent=user_agent,
            )

            if wm_applied:
                DocumentAccessLog.objects.create(
                    document=locked_doc,
                    email=token_email,
                    action=DocumentAccessLog.Action.MARCA_AGUA_APLICADA,
                    details="Marca de agua forense inyectada en descarga con OTP.",
                    origin_uo=locked_doc.origin_uo,
                    target_uo=locked_doc.target_uo,
                    ip_address=client_ip,
                    user_agent=user_agent,
                )

        # Post-commit (fuera de bloqueos BD): shredding físico / borrado remoto
        if file_to_shred:
            _schedule_post_commit_shred(file_to_shred)

        return (
            True,
            delivery_stream,
            original_filename,
            str(_("Documento descifrado con éxito.")),
        )

    except Exception as exc:
        _close_stream_silently(delivery_stream)
        logger.error(
            "[ARCAMITTE ERROR] Fallo durante descifrado y canje del documento: %s",
            exc,
        )
        return (
            False,
            None,
            "",
            str(_("Se produjo un error al procesar el descifrado del documento.")),
        )


def consume_document_with_otp(
    file_hash: str,
    email: str,
    entered_otp: str,
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[bool, bytes, str, str]:
    """
    Wrapper programático sobre consume_document_stream_with_otp() que retorna bytes.
    Para respuestas HTTP de archivos grandes, preferir consume_document_stream_with_otp().
    """
    ok, stream, filename, message = consume_document_stream_with_otp(
        file_hash=file_hash,
        email=email,
        entered_otp=entered_otp,
        client_ip=client_ip,
        user_agent=user_agent,
    )
    if not ok or stream is None:
        return False, b"", filename, message
    try:
        stream.seek(0)
        return True, stream.read(), filename, message
    finally:
        stream.close()


def check_and_auto_close_if_file_missing(
    document: EncryptedDocument,
    user_identifier: str = "sistema@arcamitte.local",
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> bool:
    """
    Verifica la existencia física del archivo cifrado en disco.
    Si el archivo no se encuentra y el documento aún figura como activo o no consumido,
    clausura formalmente el asiento (is_active=False, is_consumed=True) y levanta
    una vicisitud inmutable de auditoría en DocumentAccessLog.

    Retorna True si el archivo existe en disco; False si no existe (y se clausuró).
    """
    file_exists = False
    if document.encrypted_file and document.encrypted_file.name:
        try:
            file_exists = bool(
                document.encrypted_file.storage.exists(document.encrypted_file.name)
            )
        except Exception as exc:
            # Fail-safe ante errores transitorios de almacenamiento (p.ej. S3/MinIO timeout):
            # NUNCA destruir encrypted_dek por un error de red/E/S.
            logger.error(
                "[ARCAMITTE STORAGE] Error transitorio verificando existencia de '%s'; "
                "se preserva el asiento sin crypto-shredding: %s",
                document.encrypted_file.name,
                exc,
            )
            return True

    if not file_exists and (document.is_active or not document.is_consumed):
        with transaction.atomic():
            locked_doc = (
                EncryptedDocument.objects.select_for_update(of=("self",))
                .filter(pk=document.pk)
                .first()
            )
            if not locked_doc or locked_doc.is_consumed:
                return False
            locked_doc.encrypted_dek = ""
            locked_doc.is_consumed = True
            if not locked_doc.consumed_at:
                locked_doc.consumed_at = timezone.now()
            locked_doc.save(update_fields=["encrypted_dek", "is_consumed", "consumed_at"])
            document.encrypted_dek = ""
            document.is_consumed = True
            document.consumed_at = locked_doc.consumed_at

            action = (
                DocumentAccessLog.Action.CADUCIDAD_AUTOMATICA
                if locked_doc.is_expired()
                else DocumentAccessLog.Action.FINALIZACION_MANUAL
            )
            DocumentAccessLog.objects.create(
                document=locked_doc,
                email=user_identifier or "sistema@arcamitte.local",
                action=action,
                details=str(
                    _(
                        "Cierre automático del asiento: el archivo físico cifrado ya no se encuentra en el almacenamiento seguro (retirada física consumada)."
                    )
                ),
                origin_uo=locked_doc.origin_uo,
                target_uo=locked_doc.target_uo,
                ip_address=client_ip or "127.0.0.1",
                user_agent=user_agent or "Arcamitte-Integrity-Guard",
            )
            logger.warning(
                f"[ARCAMITTE INTEGRITY] Asiento {locked_doc.file_hash[:12]} clausurado automáticamente: "
                f"el archivo físico cifrado no existe en almacenamiento seguro."
            )

    return file_exists


def admin_decrypt_document(
    document: EncryptedDocument,
    admin_user: Any = None,
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[bool, bytes, str, str]:
    """
    Descarga de auditoría administrativa preservada:
    Permite al personal de auditoría descargar una copia descifrada mientras el documento
    NO haya sido consumido, SIN destruir el archivo ni marcar is_consumed = True.
    """
    # Autorización SIEMPRE antes de inspeccionar/mutar estado del documento
    if (
        admin_user
        and hasattr(admin_user, "is_authenticated")
        and admin_user.is_authenticated
        and not can_audit_download(admin_user, document)
    ):
        return (
            False,
            b"",
            "",
            str(_("No tiene permisos de auditoría en la UO asociada a este documento.")),
        )

    file_present = check_and_auto_close_if_file_missing(
        document=document,
        user_identifier=str(
            getattr(admin_user, "email", None)
            or getattr(admin_user, "username", None)
            or "admin"
        ),
        client_ip=client_ip,
        user_agent=user_agent,
    )
    if not file_present:
        return (
            False,
            b"",
            "",
            str(
                _(
                    "El archivo físico no se encuentra disponible en almacenamiento seguro. El asiento ha sido clausurado con constancia de vicisitud."
                )
            ),
        )

    if document.is_consumed:
        return (
            False,
            b"",
            "",
            str(_("El documento ya ha sido consumido y destruido del servidor.")),
        )

    if not document.encrypted_file:
        return False, b"", "", str(_("El archivo cifrado no está disponible."))

    try:
        admin_identifier = (
            getattr(admin_user, "email", None)
            or getattr(admin_user, "username", None)
            or str(admin_user or "admin_auditor")
        )

        decrypted_stream = _decrypt_document_to_spooled_file(document)
        wm_ok, delivery_stream, wm_applied, wm_error = _prepare_delivery_stream_with_watermark(
            document=document,
            decrypted_stream=decrypted_stream,
            recipient_label=f"AUDITOR:{admin_identifier}",
            client_ip=client_ip,
        )
        if not wm_ok or delivery_stream is None:
            return False, b"", "", wm_error

        try:
            delivery_stream.seek(0)
            final_bytes = delivery_stream.read()
        finally:
            delivery_stream.close()

        DocumentAccessLog.objects.create(
            document=document,
            email=admin_identifier,
            action=DocumentAccessLog.Action.ADMIN_DESCARGA_PRESERVADA,
            details=f"Descarga de auditoría legal preservada realizada por '{admin_identifier}'.",
            origin_uo=document.origin_uo,
            target_uo=document.target_uo,
            ip_address=client_ip,
            user_agent=user_agent,
        )

        if wm_applied:
            DocumentAccessLog.objects.create(
                document=document,
                email=admin_identifier,
                action=DocumentAccessLog.Action.MARCA_AGUA_APLICADA,
                details=f"Marca de agua forense inyectada en descarga administrativa por '{admin_identifier}'.",
                origin_uo=document.origin_uo,
                target_uo=document.target_uo,
                ip_address=client_ip,
                user_agent=user_agent,
            )

        logger.info(
            "[ARCAMITTE AUDIT] Descarga administrativa preservada realizada por '%s' para documento %s...",
            admin_identifier,
            document.file_hash[:12],
        )

        return (
            True,
            final_bytes,
            document.original_filename,
            str(_("Descarga de auditoría completada.")),
        )

    except Exception as exc:
        logger.error(
            f"[ARCAMITTE ERROR] Error en descarga de auditoría administrativa: {exc}"
        )
        return False, b"", "", str(_("Error al descifrar el documento para auditoría."))


decrypt_document_for_audit = admin_decrypt_document


def admin_download_and_burn_document(
    document: EncryptedDocument,
    admin_user: Any = None,
    reason: str = "",
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[bool, bytes, str, str]:
    """
    Descarga de entrega y clausura definitiva del asiento documental (Consumo Destructivo):
    Descifra el archivo aplicando la marca de agua forense, destruye físicamente el binario
    del almacenamiento seguro en disco (shred_and_delete_file) y finaliza el asiento con
    constancia legal de vicisitud y justificación legal (ENS ALTO / NIST SP 800-88).
    """
    # Control de autorización estricto ANTES de revelar estado del documento
    if (
        admin_user
        and hasattr(admin_user, "is_authenticated")
        and admin_user.is_authenticated
        and not can_burn_download(admin_user, document)
    ):
        return (
            False,
            b"",
            "",
            str(_("No tiene autorización para clausurar este asiento documental.")),
        )

    if document.is_consumed:
        return (
            False,
            b"",
            "",
            str(_("El documento ya ha sido consumido y destruido del servidor.")),
        )

    if not document.encrypted_file:
        return False, b"", "", str(_("El archivo cifrado no está disponible."))

    try:
        admin_identifier = (
            getattr(admin_user, "email", None)
            or getattr(admin_user, "username", None)
            or str(admin_user or "admin_operador")
        )

        # FASE A (Transacción corta): comprobar disponibilidad y leer snapshot (PostgreSQL-safe)
        with transaction.atomic():
            doc_snapshot = (
                EncryptedDocument.objects.select_for_update(of=("self",))
                .filter(pk=document.pk)
                .first()
            )
            if not doc_snapshot or doc_snapshot.is_consumed:
                return (
                    False,
                    b"",
                    "",
                    str(_("El documento ya ha sido consumido y destruido del servidor.")),
                )
            if not doc_snapshot.encrypted_file:
                return False, b"", "", str(_("El archivo cifrado no está disponible."))

        # FASE B (FUERA de transacción BD): descifrado AES-256-GCM + marca forense PDF (Fail-Closed)
        decrypted_stream = _decrypt_document_to_spooled_file(doc_snapshot)
        wm_ok, delivery_stream, wm_applied, wm_error = _prepare_delivery_stream_with_watermark(
            document=doc_snapshot,
            decrypted_stream=decrypted_stream,
            recipient_label=f"CIERRE:{admin_identifier}",
            client_ip=client_ip,
        )
        if not wm_ok or delivery_stream is None:
            return False, b"", "", wm_error

        try:
            delivery_stream.seek(0)
            final_bytes = delivery_stream.read()
        finally:
            delivery_stream.close()

        # FASE C (Transacción corta): re-verificar, Crypto-Shredding y auditoría atómica (PostgreSQL-safe)
        file_to_shred: Any = None
        with transaction.atomic():
            locked_doc = (
                EncryptedDocument.objects.select_for_update(of=("self",))
                .filter(pk=document.pk)
                .first()
            )
            if not locked_doc or locked_doc.is_consumed:
                return (
                    False,
                    b"",
                    "",
                    str(_("El documento ya ha sido consumido y destruido del servidor.")),
                )

            file_to_shred = locked_doc.encrypted_file
            locked_doc.encrypted_file = None
            locked_doc.encrypted_dek = ""
            locked_doc.is_consumed = True
            locked_doc.consumed_at = timezone.now()
            locked_doc.consumed_by = admin_identifier
            locked_doc.save(
                update_fields=[
                    "encrypted_file",
                    "encrypted_dek",
                    "is_consumed",
                    "consumed_at",
                    "consumed_by",
                    "updated_at",
                ]
            )

            details_text = (
                f"Asiento documental clausurado y descargado por '{admin_identifier}'. "
                f"Archivo físico destruido con borrado seguro NIST SP 800-88. Motivo legal: {reason or 'Clausura de asiento y entrega segura'}"
            )

            DocumentAccessLog.objects.create(
                document=locked_doc,
                email=admin_identifier,
                action=DocumentAccessLog.Action.FINALIZACION_MANUAL,
                details=details_text,
                origin_uo=locked_doc.origin_uo,
                target_uo=locked_doc.target_uo,
                ip_address=client_ip,
                user_agent=user_agent,
            )

            if wm_applied:
                DocumentAccessLog.objects.create(
                    document=locked_doc,
                    email=admin_identifier,
                    action=DocumentAccessLog.Action.MARCA_AGUA_APLICADA,
                    details=f"Marca de agua forense inyectada en clausura destructiva por '{admin_identifier}'.",
                    origin_uo=locked_doc.origin_uo,
                    target_uo=locked_doc.target_uo,
                    ip_address=client_ip,
                    user_agent=user_agent,
                )

            document.is_consumed = locked_doc.is_consumed
            document.consumed_at = locked_doc.consumed_at
            document.consumed_by = locked_doc.consumed_by

        # Post-commit (fuera de bloqueos BD): shredding físico / borrado remoto
        if file_to_shred:
            _schedule_post_commit_shred(file_to_shred)

        logger.info(
            "[ARCAMITTE AUDIT] Descarga con clausura y destrucción física completada para %s... por %s.",
            document.file_hash[:12],
            admin_identifier,
        )
        return (
            True,
            final_bytes,
            document.original_filename,
            str(_("Asiento documental clausurado y archivo descargado con éxito.")),
        )

    except Exception as exc:
        logger.error(
            f"[ARCAMITTE ERROR] Error durante la clausura y descarga del documento: {exc}"
        )
        return (
            False,
            b"",
            "",
            str(_("Error al procesar la clausura y descarga del documento.")),
        )


ROLE_PERMISSIONS_MAP: dict[str, list[str]] = {
    UserUOMembership.Role.OPERATOR: [
        "view_encrypteddocument",
        "add_encrypteddocument",
        "change_encrypteddocument",
        "view_organizationalunit",
    ],
    UserUOMembership.Role.AUDITOR: [
        "view_encrypteddocument",
        "can_audit_download",
        "view_documentaccesslog",
        "view_organizationalunit",
        "view_accessverificationtoken",
    ],
    UserUOMembership.Role.ADMIN: [
        "view_encrypteddocument",
        "add_encrypteddocument",
        "change_encrypteddocument",
        "can_audit_download",
        "view_documentaccesslog",
        "view_accessverificationtoken",
        "view_organizationalunit",
        "change_organizationalunit",
    ],
}


def revoke_user_sessions(user: Any) -> int:
    """
    Revoca inmediatamente la sesión activa registrada en UserProfile y cualquier sesión
    Django asociada al usuario (ENS op.acc.4 — revocación efectiva en cambios de privilegios).
    """
    if not user or not getattr(user, "pk", None):
        return 0
    from django.contrib.sessions.models import Session

    profile = get_or_create_user_profile(user)
    revoked = 0
    if profile.current_session_key:
        deleted, _ = Session.objects.filter(session_key=profile.current_session_key).delete()
        revoked += deleted
        profile.current_session_key = ""
        profile.save(update_fields=["current_session_key", "updated_at"])

    target_uid = str(user.pk)
    keys_to_delete: list[str] = []
    for sess in Session.objects.filter(expire_date__gte=timezone.now()).iterator(chunk_size=500):
        try:
            data = sess.get_decoded()
            if str(data.get("_auth_user_id", "")) == target_uid:
                keys_to_delete.append(sess.session_key)
        except Exception:
            logger.debug(
                "[ARCAMITTE] Sesión ilegible omitida durante revocación para usuario pk=%s.",
                user.pk,
                exc_info=True,
            )
            continue
    if keys_to_delete:
        deleted, _ = Session.objects.filter(session_key__in=keys_to_delete).delete()
        revoked += deleted
    return revoked


def sync_user_role_permissions(user: Any, role: str | None = None) -> list[str]:
    """
    Sincroniza y reemplaza (revoca permisos previos obsoletos — ENS op.acc.4) los grupos y
    permisos de Django correspondientes a las membresías activas del usuario en UOs activas.
    """
    if not user or is_global_admin(user):
        return []

    from django.contrib.auth.models import Group, Permission

    user_roles: set[str] = set()
    if role:
        user_roles.add(role)
    memberships = UserUOMembership.objects.filter(
        user=user, is_active=True, uo__is_active=True
    )
    for m in memberships:
        user_roles.add(m.role)

    if not user_roles:
        user_roles.add(UserUOMembership.Role.OPERATOR)

    assigned_codenames: set[str] = set()
    target_groups: list[Any] = []
    for r in user_roles:
        group_name = f"Arcamitte_{r}"
        group, _ = Group.objects.get_or_create(name=group_name)

        role_perms = ROLE_PERMISSIONS_MAP.get(r, [])
        group_permissions = list(
            Permission.objects.filter(
                content_type__app_label="arcamitte",
                codename__in=role_perms,
            )
        )
        group.permissions.set(group_permissions)
        target_groups.append(group)
        assigned_codenames.update(role_perms)

    managed_group_names = {f"Arcamitte_{r}" for r in UserUOMembership.Role.values}
    stale_groups = user.groups.filter(name__in=managed_group_names).exclude(
        pk__in=[g.pk for g in target_groups]
    )
    if stale_groups.exists():
        user.groups.remove(*stale_groups)
    if target_groups:
        user.groups.add(*target_groups)

    direct_permissions = list(
        Permission.objects.filter(
            content_type__app_label="arcamitte",
            codename__in=assigned_codenames,
        )
    )
    stale_direct = user.user_permissions.filter(content_type__app_label="arcamitte").exclude(
        pk__in=[p.pk for p in direct_permissions]
    )
    if stale_direct.exists():
        user.user_permissions.remove(*stale_direct)
    if direct_permissions:
        user.user_permissions.add(*direct_permissions)

    return list(assigned_codenames)


def process_batch_import_json(data: Any) -> tuple[int, int, list[str]]:
    """
    Importa masivamente Unidades Organizativas y Usuarios desde un diccionario JSON estructurado.
    Formato esperado:
    {
        "organizational_units": [
            {
                "numeric_code": 1001,
                "alias": "RRHH",
                "name": "Dirección de Recursos Humanos",
                "email": "rrhh@empresa.com",
                "description": "Gestión de personal y talento",
                "is_active": true
            }
        ],
        "users": [
            {
                "username": "mgarcia",
                "email": "mgarcia@empresa.com",
                "first_name": "María",
                "last_name": "García",
                "role": "ADMIN",
                "uo_alias": "RRHH",
                "is_global_admin": false,
                "is_mfa_enforced": false,
                "password": "PasswordOpcional123"
            }
        ]
    }
    """
    if not isinstance(data, dict):
        raise ValidationError(
            _("El contenido JSON debe ser un objeto/diccionario raíz.")
        )

    uo_list = data.get("organizational_units", [])
    user_list = data.get("users", [])

    if not isinstance(uo_list, list) or not isinstance(user_list, list):
        raise ValidationError(
            _("'organizational_units' y 'users' deben ser listas JSON.")
        )

    max_batch_items = 500
    if len(uo_list) > max_batch_items or len(user_list) > max_batch_items:
        raise ValidationError(
            _(
                "La carga masiva excede el límite de seguridad de %(max_items)d registros por bloque."
            )
            % {"max_items": max_batch_items}
        )

    uos_processed = 0
    users_processed = 0
    feedback_notes = []

    User = get_user_model()

    with transaction.atomic():
        # 1. Procesar Unidades Organizativas
        for uo_data in uo_list:
            if not isinstance(uo_data, dict):
                raise ValidationError(
                    _("Cada entrada en 'organizational_units' debe ser un objeto JSON.")
                )
            code = uo_data.get("numeric_code")
            alias = (uo_data.get("alias") or "").strip().upper()
            name = (uo_data.get("name") or "").strip()
            email = (uo_data.get("email") or "").strip().lower()
            description = (uo_data.get("description") or "").strip()
            uo_is_active = bool(uo_data.get("is_active", True))

            if not code or not alias or not name or not email:
                raise ValidationError(
                    _(
                        "Cada UO debe incluir obligatoriamente 'numeric_code', 'alias', 'name' y 'email'. Entrada inválida: %(data)s"
                    )
                    % {"data": uo_data}
                )

            try:
                code_int = int(code)
            except (ValueError, TypeError):
                raise ValidationError(
                    _(
                        "El campo 'numeric_code' en UO '%(alias)s' debe ser un número entero válido: %(code)s"
                    )
                    % {"alias": alias, "code": code}
                ) from None

            clean_email = validate_safe_email(email)

            uo, created = OrganizationalUnit.objects.update_or_create(
                numeric_code=code_int,
                defaults={
                    "alias": alias,
                    "name": name,
                    "email": clean_email,
                    "description": description,
                    "is_active": uo_is_active,
                },
            )
            uos_processed += 1
            action_desc = "creada" if created else "actualizada"
            feedback_notes.append(
                f"UO [{uo.numeric_code}] {uo.alias} {action_desc} exitosamente."
            )

        # 2. Procesar Usuarios, Membresías y Gobernanza
        for u_data in user_list:
            if not isinstance(u_data, dict):
                raise ValidationError(
                    _("Cada entrada en 'users' debe ser un objeto JSON.")
                )
            username = (u_data.get("username") or "").strip()
            email = (u_data.get("email") or "").strip().lower()
            first_name = (u_data.get("first_name") or "").strip()
            last_name = (u_data.get("last_name") or "").strip()
            user_is_active = bool(u_data.get("is_active", True))

            is_global_admin_flag = bool(u_data.get("is_global_admin", False))
            is_mfa_enforced_flag = bool(u_data.get("is_mfa_enforced", False))
            must_change_pwd_param = u_data.get("must_change_password")

            raw_role = (
                (u_data.get("role") or UserUOMembership.Role.OPERATOR).strip().upper()
            )
            if raw_role == "OPERADOR":
                raw_role = UserUOMembership.Role.OPERATOR
            elif raw_role in ("ADMINISTRADOR", "ADMIN_UO"):
                raw_role = UserUOMembership.Role.ADMIN

            uo_alias = (u_data.get("uo_alias") or "").strip().upper()
            uo_code = u_data.get("uo_numeric_code") or u_data.get("uo_code")
            memberships_data = u_data.get("memberships")
            raw_password = u_data.get("password")

            if not username or not email:
                redacted_entry = {
                    k: ("[REDACTED]" if any(s in str(k).lower() for s in ("pass", "secret", "token")) else v)
                    for k, v in u_data.items()
                }
                raise ValidationError(
                    _(
                        "Cada usuario debe incluir obligatoriamente 'username' y 'email'. Entrada inválida: %(data)s"
                    )
                    % {"data": redacted_entry}
                )

            clean_email = validate_safe_email(email)

            # Resolver lista de UOs a vincular (soporta formato plano y lista 'memberships')
            memberships_to_process = []
            if memberships_data and isinstance(memberships_data, list):
                for m_item in memberships_data:
                    if isinstance(m_item, dict):
                        m_alias = (m_item.get("uo_alias") or "").strip().upper()
                        m_code = m_item.get("uo_code") or m_item.get("uo_numeric_code")
                        m_role = (m_item.get("role") or UserUOMembership.Role.OPERATOR).strip().upper()
                        if m_role == "OPERADOR":
                            m_role = UserUOMembership.Role.OPERATOR
                        elif m_role in ("ADMINISTRADOR", "ADMIN_UO"):
                            m_role = UserUOMembership.Role.ADMIN
                        memberships_to_process.append((m_alias, m_code, m_role))
            elif uo_alias or uo_code:
                memberships_to_process.append((uo_alias, uo_code, raw_role))

            # Para usuarios departamentales es obligatorio al menos una UO
            if not is_global_admin_flag and not memberships_to_process:
                raise ValidationError(
                    _(
                        "El usuario departamental '%(username)s' requiere asignar 'uo_alias' o 'uo_numeric_code'."
                    )
                    % {"username": username}
                )

            # Resolver objetos UO
            target_memberships = []
            for m_alias, m_code, m_role in memberships_to_process:
                target_uo = None
                if m_alias:
                    target_uo = OrganizationalUnit.objects.filter(alias=m_alias).first()
                if not target_uo and m_code:
                    try:
                        target_uo = OrganizationalUnit.objects.filter(
                            numeric_code=int(m_code)
                        ).first()
                    except (ValueError, TypeError):
                        target_uo = None

                if not target_uo:
                    raise ValidationError(
                        _(
                            "No se encontró la UO '%(uo)s' asociada al usuario '%(username)s'. Debe definirse previamente."
                        )
                        % {"uo": m_alias or m_code, "username": username}
                    )

                role = (
                    m_role
                    if m_role in UserUOMembership.Role.values
                    else UserUOMembership.Role.OPERATOR
                )
                target_memberships.append((target_uo, role))

            # Desacoplamiento total de Django Admin y unicidad case-insensitive (ENS op.acc.1)
            user = User.objects.filter(username__iexact=username).first()
            email_conflict_qs = User.objects.filter(email__iexact=clean_email)
            if user is not None and user.pk is not None:
                email_conflict_qs = email_conflict_qs.exclude(pk=user.pk)
            if email_conflict_qs.exists():
                raise ValidationError(
                    _("El correo '%(email)s' ya pertenece a otra cuenta en el sistema.")
                    % {"email": clean_email}
                )
            user_created = False
            must_change = False
            password_to_record = None

            if not user:
                user = User(
                    username=username,
                    email=clean_email,
                    first_name=first_name,
                    last_name=last_name,
                    is_active=user_is_active,
                    is_staff=False,
                    is_superuser=False,
                )
                if raw_password:
                    if not user.check_password(raw_password):
                        validate_password(raw_password, user=user)
                        user.set_password(raw_password)
                        password_to_record = raw_password
                        must_change = (
                            bool(must_change_pwd_param)
                            if must_change_pwd_param is not None
                            else False
                        )
                else:
                    auto_pass = generate_secure_temporary_password(length=14)
                    validate_password(auto_pass, user=user)
                    user.set_password(auto_pass)
                    password_to_record = auto_pass
                    must_change = (
                        bool(must_change_pwd_param)
                        if must_change_pwd_param is not None
                        else True
                    )
                user.save()
                user_created = True
            else:
                user.email = clean_email
                if first_name:
                    user.first_name = first_name
                if last_name:
                    user.last_name = last_name
                user.is_active = user_is_active
                user.is_staff = False
                user.is_superuser = False
                if raw_password:
                    if not user.check_password(raw_password):
                        validate_password(raw_password, user=user)
                        user.set_password(raw_password)
                        password_to_record = raw_password
                        must_change = (
                            bool(must_change_pwd_param)
                            if must_change_pwd_param is not None
                            else False
                        )
                user.save()

            # Sincronizar directivas de UserProfile
            profile = get_or_create_user_profile(user)
            profile.is_global_admin = is_global_admin_flag
            profile.is_mfa_enforced = is_mfa_enforced_flag
            if must_change_pwd_param is not None or user_created:
                profile.must_change_password = must_change

            profile.save(
                update_fields=[
                    "is_global_admin",
                    "is_mfa_enforced",
                    "must_change_password",
                    "updated_at",
                ]
            )

            if password_to_record:
                record_password_change(user, password_to_record)
                if must_change_pwd_param is not None:
                    profile.must_change_password = bool(must_change_pwd_param)
                    profile.save(update_fields=["must_change_password"])

            # Procesar membresías de UO
            for target_uo, role in target_memberships:
                UserUOMembership.objects.update_or_create(
                    user=user,
                    uo=target_uo,
                    defaults={"role": role, "is_active": True},
                )
                sync_user_role_permissions(user, role)

            users_processed += 1
            action_desc = "creado" if user_created else "actualizado"
            uo_info = (
                ", ".join(f"{t[0].alias} ({t[1]})" for t in target_memberships)
                if target_memberships
                else "Administrador Global (sin UO departamental)"
            )
            feedback_notes.append(
                f"Usuario '{username}' ({clean_email}) {action_desc}: {uo_info}."
            )

    return uos_processed, users_processed, feedback_notes


def generate_secure_temporary_password(length: int = 14) -> str:
    """
    Genera una contraseña temporal criptográficamente robusta utilizando secrets.
    Garantiza la presencia de caracteres en mayúsculas, minúsculas, dígitos y símbolos.
    """
    import string

    length = max(length, 10)

    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$%&*+-_="

    pwd_chars = [
        secrets.choice(upper),
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(digits),
        secrets.choice(symbols),
        secrets.choice(symbols),
    ]

    all_chars = upper + lower + digits + symbols
    for _idx in range(length - len(pwd_chars)):
        pwd_chars.append(secrets.choice(all_chars))

    # Barajado criptográfico seguro (Fisher-Yates) evitando generadores pseudoaleatorios (SonarCloud S2245)
    for i in range(len(pwd_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        pwd_chars[i], pwd_chars[j] = pwd_chars[j], pwd_chars[i]
    return "".join(pwd_chars)


def reset_user_password_and_notify(
    user: Any,
    requested_by: Any = None,
    client_ip: str | None = None,
    user_agent: str = "",
) -> tuple[bool, str]:
    """
    Inicia un restablecimiento seguro de contraseña SIN transmitir contraseñas en texto
    claro por correo electrónico (ENS mp.s.1 / op.acc.6 / op.acc.4):
    - Invalida la contraseña actual y revoca sesiones activas del usuario.
    - Activa must_change_password = True.
    - Remite exclusivamente un enlace firmado de un solo uso con caducidad corta (30 min).
    - Registra la acción en DocumentAccessLog.
    """
    from django.contrib.auth.tokens import default_token_generator
    from django.utils.encoding import force_bytes
    from django.utils.http import urlsafe_base64_encode

    if not user or not getattr(user, "is_active", False):
        return False, str(_("El usuario no existe o se encuentra inactivo."))

    if not getattr(user, "email", None):
        return False, str(_("El usuario no tiene una dirección de correo configurada."))

    invalidation_pwd = generate_secure_temporary_password(length=24)
    user.set_password(invalidation_pwd)
    user.save(update_fields=["password"])
    revoke_user_sessions(user)

    profile = get_or_create_user_profile(user)
    profile.must_change_password = True
    profile.save(update_fields=["must_change_password", "updated_at"])

    uidb64 = urlsafe_base64_encode(force_bytes(user.pk))
    token = default_token_generator.make_token(user)
    base_url = getattr(settings, "ARCAMITTE_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
    try:
        reset_path = reverse(
            "dashboard:password_reset_confirm",
            kwargs={"uidb64": uidb64, "token": token},
        )
    except Exception:
        reset_path = f"/dashboard/recuperar-clave/{uidb64}/{token}/"
    reset_url = f"{base_url}{reset_path}"
    timeout_minutes = max(1, int(getattr(settings, "PASSWORD_RESET_TIMEOUT", 1800)) // 60)

    subject = str(_("[Arcamitte] Enlace seguro de restablecimiento de contraseña"))
    full_name = user.get_full_name() or user.username
    message = (
        f"Estimado/a {full_name},\n\n"
        f"Un administrador o solicitud de recuperación ha iniciado el restablecimiento seguro "
        f"de su contraseña en la plataforma Arcamitte.\n\n"
        f"Por motivos de seguridad (ENS Nivel ALTO), nunca se envían contraseñas en texto claro "
        f"por correo electrónico. Sus sesiones previas han sido cerradas automáticamente.\n\n"
        f"• Usuario: {user.username}\n"
        f"• Enlace de restablecimiento (un solo uso, válido {timeout_minutes} minutos):\n"
        f"  {reset_url}\n\n"
        f"Si usted no solicitó este cambio, contacte inmediatamente con el Responsable de Seguridad.\n\n"
        f"Atentamente,\n"
        f"Seguridad y Gobernanza de Acceso - Arcamitte"
    )

    dispatch_email(
        subject=subject,
        message=message,
        recipient_list=[user.email],
        fail_silently=False,
    )

    req_info = (
        getattr(requested_by, "username", "Autoservicio")
        if requested_by
        else "Autoservicio"
    )
    record_audit_log(
        action=DocumentAccessLog.Action.PASSWORD_RESETEADO,
        email=user.email or user.username,
        ip=client_ip,
        user_agent=user_agent,
        actor_username=req_info,
        details={
            "usuario_afectado": user.username,
            "solicitado_por": req_info,
            "metodo": "enlace_firmado_un_solo_uso",
            "caducidad_minutos": timeout_minutes,
        },
    )
    logger.info(
        "[ARCAMITTE SECURITY] Enlace de restablecimiento seguro emitido para usuario pk=%s por '%s'.",
        user.pk,
        req_info,
    )
    return True, str(
        _(
            "Se han revocado las sesiones activas y se ha remitido un enlace seguro de restablecimiento de un solo uso al correo del usuario."
        )
    )


def is_uo_admin(user: Any, uo: OrganizationalUnit) -> bool:
    """
    Verifica si el usuario dispone de privilegios de administración sobre la UO activa especificada.
    Los administradores globales tienen privilegios sobre todas las UOs.
    """
    if not user or not user.is_authenticated:
        return False
    if is_global_admin(user):
        return True
    return UserUOMembership.objects.filter(
        user=user,
        uo=uo,
        role=UserUOMembership.Role.ADMIN,
        is_active=True,
        uo__is_active=True,
    ).exists()


def get_user_administered_uos(user: Any) -> Any:
    """
    Retorna el conjunto de Unidades Organizativas activas donde el usuario tiene rol de Administrador.
    Si es Administrador Global, retorna todas las UOs del sistema.
    """
    if not user or not user.is_authenticated:
        return OrganizationalUnit.objects.none()
    if is_global_admin(user):
        return OrganizationalUnit.objects.all().order_by("numeric_code")
    return (
        OrganizationalUnit.objects.filter(
            is_active=True,
            memberships__user=user,
            memberships__role=UserUOMembership.Role.ADMIN,
            memberships__is_active=True,
        )
        .order_by("numeric_code")
        .distinct()
    )


def get_scoped_documents_for_request(
    request: Any,
) -> models.QuerySet[EncryptedDocument]:
    """Delegado a arcamitte.selectors.documents.get_scoped_documents_for_request (anti-N+1)."""
    from arcamitte.selectors.documents import (
        get_scoped_documents_for_request as _selector_get_scoped_documents,
    )

    return _selector_get_scoped_documents(request)


def can_user_or_token_terminate_document(
    request: Any, document: EncryptedDocument
) -> bool:
    """
    Comprueba si la entidad peticionaria (usuario o token M2M) dispone de potestad
    para terminar/revocar deliberadamente un asiento documental:
    - Superusuario / Token Maestro global: Sí.
    - Token de UO con scope 'documents:terminate': Sí, siempre que origin_uo == token.uo.
    - Usuario de sesión: Sí, si es Superusuario o Administrador de la UO emisora (origin_uo).
    """
    from arcamitte.models import APIToken, UserUOMembership

    token = getattr(request, "auth", None)
    if token and isinstance(token, APIToken) and token.is_valid():
        if not token.has_scope("documents:terminate"):
            return False
        if not token.uo and token.created_by and is_global_admin(token.created_by):
            return True
        return bool(token.uo and document.origin_uo_id == token.uo_id)

    user = getattr(request, "user", None)
    if user and user.is_authenticated:
        if is_global_admin(user):
            return True
        if document.origin_uo_id:
            return UserUOMembership.objects.filter(
                user=user,
                uo_id=document.origin_uo_id,
                role=UserUOMembership.Role.ADMIN,
                is_active=True,
            ).exists()
        # Asiento personal sin UO: el emisor original puede terminarlo
        return document.uploaded_by_id == user.id

    return False


def can_user_or_token_decrypt_for_audit(
    request: Any, document: EncryptedDocument
) -> bool:
    """
    Comprueba si la entidad peticionaria dispone de permiso de descifrado pericial
    para inspección legal / auditoría (sin activar la destrucción por lectura):
    - Superusuario / Token Maestro con scope 'documents:admin_decrypt': Sí.
    - Token de UO con scope 'documents:admin_decrypt': Sí, si su UO es origin_uo o target_uo.
    - Usuario de sesión: Sí, si es Superusuario, o Administrador/Auditor de origin_uo o target_uo.
    """
    from arcamitte.models import APIToken, UserUOMembership

    token = getattr(request, "auth", None)
    if token and isinstance(token, APIToken) and token.is_valid():
        if not token.has_scope("documents:admin_decrypt"):
            return False
        if not token.uo and token.created_by and is_global_admin(token.created_by):
            return True
        return bool(
            token.uo
            and (
                document.origin_uo_id == token.uo_id
                or document.target_uo_id == token.uo_id
            )
        )

    user = getattr(request, "user", None)
    if user and user.is_authenticated:
        from arcamitte.permissions import is_global_auditor

        if is_global_admin(user) or is_global_auditor(user):
            return True
        uo_ids = [
            uid
            for uid in (document.origin_uo_id, document.target_uo_id)
            if uid is not None
        ]
        if uo_ids:
            return UserUOMembership.objects.filter(
                user=user,
                uo_id__in=uo_ids,
                role__in=[UserUOMembership.Role.ADMIN, UserUOMembership.Role.AUDITOR],
                is_active=True,
            ).exists()
        return document.uploaded_by_id == user.id

    return False


def get_scoped_audit_logs_for_request(
    request: Any,
) -> models.QuerySet[DocumentAccessLog]:
    """
    Retorna el QuerySet de registros de auditoría accesibles para la petición:
    - Superusuario / Token Maestro sin UO con scope 'audit:read': todos los registros.
    - Token de UO con scope 'audit:read': registros vinculados a documentos de su UO o con origin_uo == token.uo.
    - Usuario en sesión: si es Superusuario ve todo; si es Administrador o Auditor de UO ve los de sus UOs.
    """
    from arcamitte.models import APIToken, DocumentAccessLog, UserUOMembership

    token = getattr(request, "auth", None)
    if token and isinstance(token, APIToken) and token.is_valid():
        if not token.has_scope("audit:read"):
            return DocumentAccessLog.objects.none()
        if not token.uo and token.created_by and is_global_admin(token.created_by):
            return DocumentAccessLog.objects.all().select_related(
                "document", "origin_uo", "target_uo"
            )
        if token.uo:
            return (
                DocumentAccessLog.objects.filter(
                    models.Q(origin_uo=token.uo)
                    | models.Q(target_uo=token.uo)
                    | models.Q(document__origin_uo=token.uo)
                    | models.Q(document__target_uo=token.uo)
                )
                .select_related("document", "origin_uo", "target_uo")
                .distinct()
            )

    user = getattr(request, "user", None)
    if user and user.is_authenticated:
        from arcamitte.permissions import is_global_auditor

        if is_global_admin(user) or is_global_auditor(user):
            return DocumentAccessLog.objects.all().select_related(
                "document", "origin_uo", "target_uo"
            )

        administered_or_audited_uos = OrganizationalUnit.objects.filter(
            memberships__user=user,
            memberships__role__in=[
                UserUOMembership.Role.ADMIN,
                UserUOMembership.Role.AUDITOR,
            ],
            memberships__is_active=True,
            is_active=True,
        ).distinct()

        return (
            DocumentAccessLog.objects.filter(
                models.Q(origin_uo__in=administered_or_audited_uos)
                | models.Q(target_uo__in=administered_or_audited_uos)
                | models.Q(document__origin_uo__in=administered_or_audited_uos)
                | models.Q(document__target_uo__in=administered_or_audited_uos)
            )
            .select_related("document", "origin_uo", "target_uo")
            .distinct()
        )

    return DocumentAccessLog.objects.none()


# ==============================================================================
# SERVICIOS DE SEGURIDAD PERIMETRAL, ANTI-FUERZA BRUTA Y NO REPUDIO DE LOGS
# ==============================================================================


def record_failed_login(username: str, client_ip: str | None = None) -> dict[str, Any]:
    """
    Registra un intento fallido de autenticación administrativa en Arcamitte.
    Evalúa umbrales de fuerza bruta defensiva por IP y por cuenta de usuario:
    - IP: Si supera ARCAMITTE_IP_BAN_FAILED_ATTEMPTS_THRESHOLD en la ventana temporal,
      la IP es baneada automáticamente en BannedIP y se envía alerta al SOC.
    - Usuario: Si el usuario existe y acumula ARCAMITTE_USER_MAX_FAILED_LOGINS,
      su cuenta queda bloqueada temporalmente y se remiten notificaciones de seguridad.
    """
    from arcamitte.models import DocumentAccessLog, get_or_create_user_profile
    from django.contrib.auth import get_user_model
    from django.core.cache import cache

    result: dict[str, Any] = {
        "ip_banned": False,
        "user_locked": False,
        "attempts": 0,
        "user_exists": False,
    }

    # 1. Control por IP (incremento atómico cache.add + cache.incr)
    if client_ip:
        ip_cache_key = f"arcamitte_ip_fails_{client_ip}"
        window_secs = getattr(settings, "ARCAMITTE_IP_BAN_WINDOW_MINUTES", 10) * 60
        if cache.add(ip_cache_key, 1, timeout=window_secs):
            ip_fails = 1
        else:
            try:
                ip_fails = int(cache.incr(ip_cache_key))
            except ValueError:
                cache.set(ip_cache_key, 1, timeout=window_secs)
                ip_fails = 1

        ip_threshold = getattr(
            settings, "ARCAMITTE_IP_BAN_FAILED_ATTEMPTS_THRESHOLD", 10
        )
        if ip_fails >= ip_threshold:
            duration_hours = getattr(
                settings, "ARCAMITTE_IP_BAN_DEFAULT_DURATION_HOURS", 24
            )
            ban_ip(
                ip_address=client_ip,
                reason=f"Exceso de intentos fallidos de autenticación ({ip_fails} fallos en ventana)",
                duration_hours=duration_hours,
            )
            result["ip_banned"] = True
            logger.warning(
                f"[ARCAMITTE SECURITY] IP {client_ip} baneada automáticamente tras {ip_fails} fallos."
            )

    # 2. Control por Usuario
    clean_username = (username or "").strip()
    if clean_username:
        User = get_user_model()
        user = User.objects.filter(
            models.Q(username__iexact=clean_username)
            | models.Q(email__iexact=clean_username)
        ).first()

        if user:
            result["user_exists"] = True
            profile = get_or_create_user_profile(user)
            failed_count = profile.register_failed_login()
            result["attempts"] = failed_count

            DocumentAccessLog.objects.create(
                document=None,
                email=user.email or user.username,
                action=DocumentAccessLog.Action.LOGIN_FALLIDO,
                result=DocumentAccessLog.Result.FAILURE,
                actor_username=user.username,
                details=f"Intento fallido #{failed_count} de autenticación para '{user.username}' desde IP {client_ip or 'desconocida'}.",
                ip_address=client_ip,
            )

            user_threshold = getattr(settings, "ARCAMITTE_USER_MAX_FAILED_LOGINS", 5)
            if failed_count >= user_threshold and not profile.is_locked:
                lockout_min = getattr(
                    settings, "ARCAMITTE_USER_LOCKOUT_DURATION_MINUTES", 30
                )
                profile.lock_account(minutes=lockout_min)
                result["user_locked"] = True

                DocumentAccessLog.objects.create(
                    document=None,
                    email=user.email or user.username,
                    action=DocumentAccessLog.Action.BLOQUEO_USUARIO,
                    result=DocumentAccessLog.Result.DENIED,
                    actor_username=user.username,
                    details=(
                        f"Cuenta del usuario '{user.username}' bloqueada temporalmente ({lockout_min} min) "
                        f"tras {failed_count} intentos fallidos consecutivos desde IP {client_ip or 'desconocida'}."
                    ),
                    ip_address=client_ip,
                )

                send_security_alert_user_locked(
                    user=user, client_ip=client_ip, lockout_minutes=lockout_min
                )
                send_security_alert_admin(
                    subject=f"[Arcamitte Seguridad] Cuenta de usuario '{user.username}' bloqueada por fuerza bruta",
                    message=(
                        f"Se ha activado el bloqueo de seguridad para la cuenta de usuario '{user.username}'.\n"
                        f"Intentos fallidos: {failed_count}\n"
                        f"IP origen: {client_ip or 'No disponible'}\n"
                        f"Fecha/Hora: {timezone.now().strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
                        f"Duración: {lockout_min} minutos."
                    ),
                    event_type="USER_LOCKOUT",
                    details={
                        "username": user.username,
                        "ip": client_ip,
                        "attempts": failed_count,
                    },
                )
                dispatch_siem_event(
                    event_type="user_lockout",
                    details={
                        "username": user.username,
                        "failed_attempts": failed_count,
                        "lockout_minutes": lockout_min,
                    },
                    actor=user.username,
                    ip=client_ip,
                )
                logger.warning(
                    "[ARCAMITTE SECURITY] Usuario pk=%s bloqueado por superar %d fallos.",
                    user.pk,
                    failed_count,
                )
        else:
            DocumentAccessLog.objects.create(
                document=None,
                email=clean_username[:254],
                action=DocumentAccessLog.Action.LOGIN_FALLIDO,
                result=DocumentAccessLog.Result.FAILURE,
                actor_username=clean_username[:150],
                details=f"Intento fallido de autenticación con identificador desconocido desde IP {client_ip or 'desconocida'}.",
                ip_address=client_ip,
            )

    return result


def record_successful_login(
    user: Any,
    client_ip: str | None = None,
    user_agent: str = "",
) -> None:
    """
    Registra un inicio de sesión exitoso (ENS op.exp.8 / op.acc.6):
    - Preserva la fecha de último acceso anterior y el número de fallos acumulados.
    - Restablece los contadores de fallos y asienta LOGIN_EXITOSO en DocumentAccessLog.
    """
    if not user or not user.is_authenticated:
        return
    from arcamitte.models import DocumentAccessLog, get_or_create_user_profile
    from django.core.cache import cache

    profile = get_or_create_user_profile(user)
    prev_failed = int(profile.failed_login_attempts or 0)
    prev_login = getattr(user, "last_login", None)

    profile.previous_login_at = prev_login
    profile.failed_attempts_since_last_login = prev_failed
    profile.failed_login_attempts = 0
    profile.locked_until = None
    profile.save(
        update_fields=[
            "previous_login_at",
            "failed_attempts_since_last_login",
            "failed_login_attempts",
            "locked_until",
            "updated_at",
        ]
    )

    DocumentAccessLog.objects.create(
        document=None,
        email=getattr(user, "email", "") or user.username,
        action=DocumentAccessLog.Action.LOGIN_EXITOSO,
        result=DocumentAccessLog.Result.SUCCESS,
        actor_username=user.username,
        details=f"Inicio de sesión exitoso de '{user.username}' desde IP {client_ip or 'desconocida'} (fallos previos: {prev_failed}).",
        ip_address=client_ip,
        user_agent=user_agent or None,
    )

    if client_ip:
        cache.delete(f"arcamitte_ip_fails_{client_ip}")


def ban_ip(
    ip_address: str,
    reason: str = "Bloqueo por actividad sospechosa",
    duration_hours: int | None = 24,
    created_by: Any = None,
) -> Any:
    """
    Incorpora o renueva una dirección IP en la lista negra perimetral BannedIP
    y actualiza la caché para intercepción inmediata con 0 latencia.
    """
    from arcamitte.models import BannedIP, DocumentAccessLog
    from django.core.cache import cache

    clean_ip = ip_address.strip()
    banned_until = (
        timezone.now() + timedelta(hours=duration_hours)
        if duration_hours and duration_hours > 0
        else None
    )

    banned_obj, _ = BannedIP.objects.update_or_create(
        ip_address=clean_ip,
        defaults={
            "reason": reason,
            "is_active": True,
            "banned_until": banned_until,
            "created_by": created_by,
        },
    )

    ttl = 300
    if banned_until:
        rem = int((banned_until - timezone.now()).total_seconds())
        ttl = max(10, min(ttl, rem))
    cache.set(f"arcamitte_banned_ip_{clean_ip}", "BANNED", timeout=ttl)

    admin_str = getattr(created_by, "username", "Sistema")
    DocumentAccessLog.objects.create(
        document=None,
        email=admin_str,
        action=DocumentAccessLog.Action.BANEO_IP,
        details=f"Dirección IP {clean_ip} incorporada a la lista negra. Motivo: {reason}. Vigencia: {banned_until or 'Permanente'}",
        ip_address=clean_ip,
    )

    send_security_alert_admin(
        subject=f"[Arcamitte Seguridad] Dirección IP {clean_ip} incorporada a lista negra",
        message=(
            f"La dirección IP {clean_ip} ha sido bloqueada perimetralmente.\n"
            f"Motivo: {reason}\n"
            f"Vigencia: {banned_until or 'Indefinida'}\n"
            f"Operador: {admin_str}"
        ),
        event_type="IP_BAN",
        details={
            "ip_address": clean_ip,
            "reason": reason,
            "banned_until": str(banned_until),
            "operator": admin_str,
        },
    )
    dispatch_siem_event(
        event_type="ip_ban",
        details={
            "ip_address": clean_ip,
            "reason": reason,
            "duration_hours": duration_hours,
            "banned_until": banned_until.isoformat() if banned_until else "permanent",
        },
        actor=admin_str,
        ip=clean_ip,
    )
    return banned_obj


def unban_ip(ip_address: str, operator: Any = None) -> bool:
    """Retira una IP de la lista negra y desbloquea su acceso perimetral."""
    from arcamitte.models import BannedIP, DocumentAccessLog
    from django.core.cache import cache

    clean_ip = ip_address.strip()
    banned_entry = BannedIP.objects.filter(ip_address=clean_ip, is_active=True).first()
    if not banned_entry:
        cache.delete(f"arcamitte_banned_ip_{clean_ip}")
        return False

    banned_entry.is_active = False
    banned_entry.save(update_fields=["is_active"])
    cache.set(f"arcamitte_banned_ip_{clean_ip}", "ALLOWED", timeout=60)

    admin_str = getattr(operator, "username", "Sistema")
    DocumentAccessLog.objects.create(
        document=None,
        email=admin_str,
        action=DocumentAccessLog.Action.BANEO_IP,
        details=f"Dirección IP {clean_ip} retirada de la lista negra de seguridad por {admin_str}.",
        ip_address=clean_ip,
    )
    return True


def unlock_user_account(
    user: Any,
    operator: Any = None,
    client_ip: str | None = None,
    user_agent: str = "",
) -> None:
    """Desbloquea inmediatamente la cuenta de un usuario y registra la vicisitud con contexto forense."""
    from arcamitte.models import DocumentAccessLog, get_or_create_user_profile

    profile = get_or_create_user_profile(user)
    profile.unlock_account()

    admin_str = getattr(operator, "username", "Sistema")
    DocumentAccessLog.objects.create(
        document=None,
        email=admin_str,
        action=DocumentAccessLog.Action.BLOQUEO_USUARIO,
        actor_username=admin_str,
        ip_address=client_ip,
        user_agent=user_agent or None,
        details=f"Cuenta del usuario '{user.username}' reactivada/desbloqueada manualmente por {admin_str}.",
    )


def record_password_change(
    user: Any,
    raw_password: str,
    client_ip: str | None = None,
    user_agent: str = "",
) -> None:
    """
    Registra el cambio de contraseña:
    - Almacena el hash en PasswordHistory.
    - Poda entradas antiguas conservando sólo las últimas N según ARCAMITTE_PASSWORD_HISTORY_LIMIT.
    - Actualiza password_changed_at en UserProfile y restablece must_change_password.
    - Asienta el evento PASSWORD_CAMBIADO en DocumentAccessLog (ENS op.exp.8 / op.acc.6).
    """
    from arcamitte.models import DocumentAccessLog, PasswordHistory, get_or_create_user_profile
    from django.contrib.auth.hashers import make_password

    profile = get_or_create_user_profile(user)
    profile.password_changed_at = timezone.now()
    profile.must_change_password = False
    profile.save(
        update_fields=["password_changed_at", "must_change_password", "updated_at"]
    )

    PasswordHistory.objects.create(
        user=user,
        hashed_password=make_password(raw_password),
    )

    limit = getattr(settings, "ARCAMITTE_PASSWORD_HISTORY_LIMIT", 5)
    old_ids = list(
        PasswordHistory.objects.filter(user=user)
        .order_by("-created_at")
        .values_list("id", flat=True)[limit:]
    )
    if old_ids:
        PasswordHistory.objects.filter(id__in=old_ids).delete()

    DocumentAccessLog.objects.create(
        document=None,
        email=getattr(user, "email", "") or user.username,
        action=DocumentAccessLog.Action.PASSWORD_CAMBIADO,
        actor_username=user.username,
        ip_address=client_ip,
        user_agent=user_agent or None,
        details=f"Contraseña actualizada satisfactoriamente para '{user.username}'.",
    )


def verify_audit_log_chain() -> dict[str, Any]:
    """
    Audita la integridad criptográfica de la cadena completa de logs de acceso (Hash Chaining).
    Itera en streaming (chunk_size=1000) y verifica:
    1. 'previous_hash' == 'log_hash' del bloque anterior (o génesis '0' * 64).
    2. 'log_hash' coincide con el hash canónico v2 (o heredado v1 para registros previos).
    3. La cabeza final coincide exactamente con AuditChainHead(pk=1) para detectar truncamiento de cola (ENS op.exp.10).
    """
    from arcamitte.models import AuditChainHead, DocumentAccessLog

    logs_qs = DocumentAccessLog.objects.select_related("document").order_by("id")
    expected_prev = "0" * 64
    total_verified = 0
    head_hash = expected_prev
    last_seen_id = 0

    for log in logs_qs.iterator(chunk_size=1000):
        if log.previous_hash != expected_prev:
            err_msg = (
                f"Ruptura de cadena en registro #{log.id}: previous_hash '{log.previous_hash[:12]}...' "
                f"no coincide con el bloque anterior '{expected_prev[:12]}...'."
            )
            dispatch_siem_event(
                event_type="log_tamper",
                details={"corrupted_log_id": log.id, "error": err_msg},
                actor="Auditor / Sistema",
            )
            return {
                "is_valid": False,
                "total_verified": total_verified,
                "corrupted_log_id": log.id,
                "error": err_msg,
            }

        recalculated = log.calculate_payload_hash(expected_prev)
        if log.log_hash != recalculated:
            err_msg = (
                f"Manipulación de datos en registro #{log.id}: log_hash '{log.log_hash[:12]}...' "
                f"difiere del hash recalculado sobre el payload '{recalculated[:12]}...'."
            )
            dispatch_siem_event(
                event_type="log_tamper",
                details={"corrupted_log_id": log.id, "error": err_msg},
                actor="Auditor / Sistema",
            )
            return {
                "is_valid": False,
                "total_verified": total_verified,
                "corrupted_log_id": log.id,
                "error": err_msg,
            }

        expected_prev = log.log_hash
        head_hash = log.log_hash
        last_seen_id = log.id
        total_verified += 1

    chain_head = AuditChainHead.objects.filter(pk=1).first()
    if chain_head and (chain_head.last_log_id != last_seen_id or chain_head.last_hash != head_hash):
        err_msg = (
            f"Discrepancia en cabeza de cadena (posible truncamiento de cola): "
            f"AuditChainHead registra #{chain_head.last_log_id} ({chain_head.last_hash[:12]}...), "
            f"pero el último registro presente es #{last_seen_id} ({head_hash[:12]}...)."
        )
        dispatch_siem_event(
            event_type="log_tamper",
            details={"corrupted_log_id": last_seen_id, "error": err_msg},
            actor="Auditor / Sistema",
        )
        return {
            "is_valid": False,
            "total_verified": total_verified,
            "corrupted_log_id": last_seen_id,
            "error": err_msg,
        }

    return {
        "is_valid": True,
        "total_verified": total_verified,
        "head_hash": head_hash,
    }


def create_certified_audit_export(
    user: Any,
    queryset: Any,
    filters: dict[str, Any] | None = None,
    reason: str = "",
    client_ip: str | None = None,
) -> tuple[bytes, Any]:
    """
    Genera un archivo CSV de auditoría certificado con sanitización estricta anti-CSV Injection.
    Calcula el hash SHA-256 exacto del volcado binario, genera el recibo oficial inmutable
    AuditExportReceipt y registra el asiento correspondiente en DocumentAccessLog para
    garantizar el pleno no repudio legal (ENS / eIDAS).
    """
    import csv
    import hashlib
    import uuid
    from arcamitte.models import AuditExportReceipt, DocumentAccessLog, OrganizationalUnit
    from arcamitte.validators import sanitize_csv_cell, sanitize_csv_header_value

    receipt_code = (
        f"ARCA-EXP-{timezone.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
    )
    timestamp_str = timezone.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    operator_str = sanitize_csv_header_value(getattr(user, "username", str(user)))
    operator_email = sanitize_csv_header_value(getattr(user, "email", "") or operator_str)
    safe_reason = sanitize_csv_header_value(reason) or "Sin justificación declarada"

    max_rows = int(getattr(settings, "ARCAMITTE_MAX_AUDIT_EXPORT_ROWS", 50000) or 50000)
    applied_filters = filters or {}

    rows_buffer = io.StringIO()
    writer = csv.writer(rows_buffer, delimiter=";", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(
        [
            "ID",
            "Fecha_Hora_UTC",
            "Accion_Codigo",
            "Accion_Descripcion",
            "Documento_Original",
            "Hash_SHA256_Documento",
            "IP_Solicitante",
            "Actor_Correo",
            "Detalles_Foreses",
            "Hash_Bloque_Anterior",
            "Hash_Criptografico_Registro",
        ]
    )

    exported_count = 0
    for log in queryset.select_related("document").iterator(chunk_size=1000):
        if exported_count >= max_rows:
            break
        doc_filename = log.document.original_filename if log.document else ""
        doc_hash = log.document_file_hash or (log.document.file_hash if log.document else "")
        writer.writerow(
            [
                sanitize_csv_cell(log.id),
                sanitize_csv_cell(log.created_at.strftime("%Y-%m-%d %H:%M:%S")),
                sanitize_csv_cell(log.action),
                sanitize_csv_cell(log.get_action_display()),
                sanitize_csv_cell(doc_filename),
                sanitize_csv_cell(doc_hash),
                sanitize_csv_cell(log.ip_address or ""),
                sanitize_csv_cell(log.email or ""),
                sanitize_csv_cell(log.details or ""),
                sanitize_csv_cell(log.previous_hash or ""),
                sanitize_csv_cell(log.log_hash or ""),
            ]
        )
        exported_count += 1

    count = exported_count
    header_lines = (
        "# ==============================================================================\n"
        "# ARCAMITTE - INFORME OFICIAL CERTIFICADO DE AUDITORÍA Y NO REPUDIO\n"
        "# ==============================================================================\n"
        f"# Identificador de Recibo : {receipt_code}\n"
        f"# Fecha de Generación     : {timestamp_str}\n"
        f"# Operador Responsable    : {operator_str} ({operator_email})\n"
        f"# Dirección IP Solicitud  : {sanitize_csv_header_value(client_ip) or 'No registrada'}\n"
        f"# Justificación Legal     : {safe_reason}\n"
        f"# Total de Registros      : {count}\n"
        "# ==============================================================================\n"
    )
    csv_bytes = ("\ufeff" + header_lines + rows_buffer.getvalue()).encode("utf-8")
    export_hash = hashlib.sha256(csv_bytes).hexdigest()

    scope_uo_obj = None
    if not is_global_admin(user):
        scope_uo_obj = (
            OrganizationalUnit.objects.filter(
                memberships__user=user,
                memberships__is_active=True,
                is_active=True,
            )
            .order_by("id")
            .first()
        )

    # --------------------------------------------------------------------------
    # FASE B: Sellado Criptográfico Cualificado RFC 3161 para Recibo de Exportación
    # --------------------------------------------------------------------------
    timestamp_token_b64 = ""
    tsa_authority = ""
    if getattr(settings, "ARCAMITTE_RFC3161_ENABLED", False):
        from arcamitte.timestamping import (
            request_rfc3161_timestamp,
            token_to_base64,
            TimestampingError,
        )

        try:
            tsr_bytes = request_rfc3161_timestamp(bytes.fromhex(export_hash))
            timestamp_token_b64 = token_to_base64(tsr_bytes)
            tsa_authority = getattr(
                settings, "ARCAMITTE_RFC3161_TSA_URL", "https://timestamp.digicert.com"
            )
        except TimestampingError as ts_exc:
            if not getattr(settings, "ARCAMITTE_RFC3161_FAIL_OPEN", False):
                raise RuntimeError(
                    f"Fallo obligatorio al obtener sello de tiempo RFC 3161 para exportación {receipt_code} (Fail-Closed ENS mp.info.4)."
                ) from ts_exc
            logger.warning(
                "[RFC3161 FAIL-OPEN] Fallo al solicitar sello de tiempo para el recibo %s: %s",
                receipt_code,
                ts_exc,
            )

    digital_signature = ""
    signature_algorithm = ""
    signing_key_fingerprint = ""
    priv_key_path = str(getattr(settings, "ARCAMITTE_AUDIT_SIGNING_PRIVATE_KEY_PATH", "") or "").strip()
    if priv_key_path:
        from pathlib import Path
        from arcamitte.crypto import sign_audit_payload

        key_bytes = Path(priv_key_path).read_bytes()
        signed_payload = f"{receipt_code}|{export_hash}|{count}".encode("utf-8")
        digital_signature, signature_algorithm, signing_key_fingerprint = sign_audit_payload(
            signed_payload, key_bytes
        )

    receipt = AuditExportReceipt.objects.create(
        receipt_id=receipt_code,
        export_hash=export_hash,
        exported_by=user,
        scope_uo=scope_uo_obj,
        records_count=count,
        filter_criteria=applied_filters,
        client_ip=client_ip,
        reason=safe_reason if reason else "",
        timestamp_token=timestamp_token_b64,
        timestamp_authority=tsa_authority,
        digital_signature=digital_signature,
        signature_algorithm=signature_algorithm,
        signing_key_fingerprint=signing_key_fingerprint,
        created_at=timezone.now(),
    )

    if timestamp_token_b64:
        DocumentAccessLog.objects.create(
            document=None,
            email=operator_email,
            action=DocumentAccessLog.Action.SELLO_TIEMPO_RFC3161_GENERADO,
            details=f"Sello de tiempo RFC 3161 generado para exportación {receipt_code} con TSA '{tsa_authority}'.",
            ip_address=client_ip,
        )

    DocumentAccessLog.objects.create(
        document=None,
        email=operator_email,
        action=DocumentAccessLog.Action.EXPORTACION_AUDITORIA,
        details=(
            f"Exportación certificada de auditoría [{receipt_code}]. "
            f"Total registros: {count}. Hash SHA-256: {export_hash}. "
            f"Motivo legal: {reason or 'Exportación estándar'}"
        ),
        ip_address=client_ip,
    )

    dispatch_siem_event(
        event_type="audit_export",
        details={
            "receipt_id": receipt_code,
            "records_count": count,
            "export_hash": export_hash,
            "reason": reason,
        },
        actor=operator_email,
        ip=client_ip,
    )

    return csv_bytes, receipt


def verify_export_receipt(
    receipt_id_or_hash: str, file_bytes: bytes | None = None
) -> dict[str, Any]:
    """
    Verifica la autenticidad y el no repudio de una exportación de auditoría.
    Comprueba si existe el recibo en la base de datos y, si se proporcionan los bytes
    del archivo descargado, verifica matemáticamente que el hash coincide al 100%.
    """
    import hashlib
    from arcamitte.models import AuditExportReceipt

    clean_term = (receipt_id_or_hash or "").strip()
    receipt = AuditExportReceipt.objects.filter(
        models.Q(receipt_id=clean_term.upper())
        | models.Q(export_hash=clean_term.lower())
    ).first()

    if not receipt:
        return {
            "found": False,
            "is_valid": False,
            "error": str(
                _(
                    "No se encontró ningún recibo oficial con el identificador o hash indicado."
                )
            ),
        }

    computed_hash = None
    hash_match = None
    if file_bytes is not None:
        computed_hash = hashlib.sha256(file_bytes).hexdigest()
        hash_match = computed_hash.lower() == receipt.export_hash.lower()

    # Verificación del sello de tiempo cualificado RFC 3161 si está anclado en el recibo
    timestamp_verification: dict[str, Any] = {"has_timestamp": False}
    if receipt.timestamp_token:
        from arcamitte.timestamping import verify_rfc3161_timestamp, token_from_base64

        try:
            tsr_bytes = token_from_base64(receipt.timestamp_token)
            orig_hash_bytes = bytes.fromhex(receipt.export_hash)
            ts_valid, ts_msg = verify_rfc3161_timestamp(tsr_bytes, orig_hash_bytes)
            timestamp_verification = {
                "has_timestamp": True,
                "is_valid": ts_valid,
                "message": ts_msg,
                "authority": receipt.timestamp_authority,
            }
        except Exception as ts_exc:
            logger.warning("[RFC3161] Error verificando sello del recibo %s: %s", receipt.receipt_id, ts_exc)
            timestamp_verification = {
                "has_timestamp": True,
                "is_valid": False,
                "message": str(_("No se pudo verificar la estructura criptográfica del sello de tiempo.")),
                "authority": receipt.timestamp_authority,
            }

    signature_verification: dict[str, Any] = {"has_signature": bool(receipt.digital_signature)}
    if receipt.digital_signature:
        from pathlib import Path
        from arcamitte.crypto import verify_audit_signature

        pub_key_path = str(getattr(settings, "ARCAMITTE_AUDIT_SIGNING_PUBLIC_KEY_PATH", "") or "").strip()
        if pub_key_path and Path(pub_key_path).is_file():
            signed_payload = f"{receipt.receipt_id}|{receipt.export_hash}|{receipt.records_count}".encode("utf-8")
            sig_ok = verify_audit_signature(
                signed_payload,
                receipt.digital_signature,
                Path(pub_key_path).read_bytes(),
                expected_fingerprint=receipt.signing_key_fingerprint,
            )
            signature_verification.update(
                {
                    "is_valid": sig_ok,
                    "algorithm": receipt.signature_algorithm,
                    "fingerprint": receipt.signing_key_fingerprint,
                }
            )
        else:
            signature_verification.update(
                {
                    "is_valid": False,
                    "algorithm": receipt.signature_algorithm,
                    "message": str(_("Clave pública de verificación no configurada (ARCAMITTE_AUDIT_SIGNING_PUBLIC_KEY_PATH).")),
                }
            )

    ts_ok = (
        True
        if not timestamp_verification.get("has_timestamp")
        else bool(timestamp_verification.get("is_valid"))
    )
    sig_verified_ok = (
        True
        if not signature_verification.get("has_signature")
        else bool(signature_verification.get("is_valid"))
    )
    overall_valid = (True if hash_match is None else bool(hash_match)) and ts_ok and sig_verified_ok

    return {
        "found": True,
        "is_valid": overall_valid,
        "receipt": receipt,
        "hash_match": hash_match,
        "computed_hash": computed_hash,
        "expected_hash": receipt.export_hash,
        "receipt_id": receipt.receipt_id,
        "exported_by": receipt.exported_by.username,
        "created_at": receipt.created_at,
        "records_count": receipt.records_count,
        "reason": receipt.reason,
        "timestamp_verification": timestamp_verification,
        "signature_verification": signature_verification,
    }


def send_security_alert_user_locked(
    user: Any, client_ip: str | None = None, lockout_minutes: int = 30
) -> None:
    """Envía un aviso de seguridad por correo electrónico al usuario cuando su cuenta es bloqueada."""
    if not user or not user.email:
        return
    unlock_time = (
        timezone.now() + timedelta(minutes=lockout_minutes)
    ).strftime("%H:%M:%S UTC")
    subject = "[Arcamitte Seguridad] Aviso de bloqueo temporal de cuenta por intentos fallidos"
    message = (
        f"Estimado/a {user.get_full_name() or user.username}:\n\n"
        f"Le informamos que su cuenta de acceso en la pasarela confidencial Arcamitte ha sido temporalmente bloqueada "
        f"tras detectarse múltiples intentos fallidos de inicio de sesión consecutivos.\n\n"
        f"Detalles del incidente:\n"
        f"• Dirección IP de origen: {client_ip or 'No disponible'}\n"
        f"• Fecha y hora: {timezone.now().strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
        f"• Duración del bloqueo: {lockout_minutes} minutos (desbloqueo automático a las {unlock_time})\n\n"
        f"Si usted NO ha intentado iniciar sesión, es posible que un tercero esté intentando acceder a su cuenta. "
        f"Por favor, póngase en contacto inmediato con el Administrador de Seguridad de su Unidad Organizativa "
        f"o restablezca su contraseña al finalizar el periodo de bloqueo.\n\n"
        f"---\nArcamitte Cryptographic Custody Gateway"
    )
    dispatch_email(
        subject=subject,
        message=message,
        recipient_list=[user.email],
        fail_silently=True,
    )


def send_security_alert_admin(
    subject: str,
    message: str,
    event_type: str = "SECURITY_ALERT",
    details: dict[str, Any] | None = None,
) -> None:
    """Envía una alerta de seguridad al buzón de administración/SOC o a los superusuarios."""
    from django.contrib.auth import get_user_model

    admin_email = getattr(settings, "ARCAMITTE_SECURITY_ALERTS_EMAIL", "").strip()
    if not admin_email:
        User = get_user_model()
        recipients = list(
            User.objects.filter(arcamitte_profile__is_global_admin=True, is_active=True)
            .exclude(email="")
            .values_list("email", flat=True)
        )
    else:
        recipients = [admin_email]

    if not recipients:
        return

    dispatch_email(
        subject=subject,
        message=message,
        recipient_list=recipients,
        fail_silently=True,
    )


def dispatch_siem_event(
    event_type: str,
    details: dict[str, Any],
    actor: str = "Sistema",
    ip: str | None = None,
    ip_address: str | None = None,
) -> None:
    """
    Despacha un evento de telemetría de seguridad en formato JSON estructurado hacia
    el endpoint SIEM / Webhook configurado (Splunk HEC, Elastic, Sentinel, etc.)
    en un hilo asíncrono no bloqueante (ENS ALTA / NIST SP 800-53 AU-6 / AU-12).
    """
    webhook_url = getattr(settings, "ARCAMITTE_SIEM_WEBHOOK_URL", "")
    if not webhook_url:
        return

    from urllib.parse import urlparse

    parsed_webhook = urlparse(webhook_url)
    allowed_schemes = ("http", "https") if getattr(settings, "DEBUG", False) else ("https",)
    if parsed_webhook.scheme not in allowed_schemes or not parsed_webhook.netloc:
        logger.warning(
            "[ARCAMITTE SIEM] URL de webhook SIEM rechazada por esquema no permitido: %s",
            parsed_webhook.scheme or "<vacío>",
        )
        return

    subscribed_events = getattr(settings, "ARCAMITTE_SIEM_WEBHOOK_EVENTS", [])
    if event_type.lower() not in [e.lower() for e in subscribed_events]:
        return

    effective_ip = ip or ip_address
    payload = {
        "timestamp": timezone.now().isoformat(),
        "event": event_type.upper(),
        "actor": actor,
        "client_ip": effective_ip or "127.0.0.1",
        "service": "arcamitte",
        "details": details,
    }

    token = getattr(settings, "ARCAMITTE_SIEM_WEBHOOK_TOKEN", "")
    from arcamitte.outbox import enqueue_siem_job

    try:
        enqueue_siem_job(
            webhook_url=webhook_url,
            webhook_token=token,
            body=payload,
        )
    except Exception as exc:
        logger.warning(
            "[ARCAMITTE SIEM] Error al encolar evento de seguridad en Outbox: %s", exc
        )


def rotate_master_keys(
    new_primary_key: str,
    operator: Any = None,
    client_ip: str | None = None,
    require_in_keyring: bool = False,
) -> dict[str, Any]:
    """
    Ejecuta el recifrado atómico por lotes ordenados de todas las claves de datos (DEK),
    secretos TOTP y trabajos pendientes del Outbox con una nueva clave maestra primaria
    en AES-256-GCM (NIST SP 800-57 Part 1 Rev. 5 / CCN-STIC-807 / ENS op.exp.11).
    """
    from arcamitte.crypto import ArcamitteKeyring, validate_master_key
    from arcamitte.models import DocumentAccessLog, EncryptedDocument, OutboundJob, UserProfile

    clean_key = new_primary_key.strip()
    try:
        clean_key = validate_master_key(clean_key)
    except Exception as exc:
        raise ValidationError(
            f"La clave maestra proporcionada no es una clave maestra válida de 32 bytes base64: {exc}"
        ) from None

    existing_keys = list(
        getattr(settings, "ARCAMITTE_FERNET_KEYS", [settings.ARCAMITTE_FERNET_KEY])
    )
    if require_in_keyring and clean_key not in existing_keys:
        raise ValidationError(
            "Rotación en dos fases (NIST SP 800-57): despliegue primero la nueva clave "
            "como primaria en ARCAMITTE_FERNET_KEYS en todos los workers antes de recifrar la BD."
        )

    all_keys = [clean_key] + [k for k in existing_keys if k != clean_key]
    rotation_engine = ArcamitteKeyring(
        [k.decode("utf-8") if isinstance(k, bytes) else str(k) for k in all_keys]
    )

    rotated_docs_count = 0
    rotated_profiles_count = 0
    rotated_outbox_count = 0
    batch_size = 200

    # 1. Recifrado por lotes deterministas (ordenados por PK para evitar deadlocks)
    doc_ids = list(
        EncryptedDocument.objects.exclude(encrypted_dek="")
        .order_by("id")
        .values_list("id", flat=True)
    )
    for start in range(0, len(doc_ids), batch_size):
        chunk_ids = doc_ids[start : start + batch_size]
        with transaction.atomic():
            docs = list(
                EncryptedDocument.objects.select_for_update(of=("self",))
                .filter(pk__in=chunk_ids)
                .exclude(encrypted_dek="")
                .order_by("id")
            )
            now = timezone.now()
            for doc in docs:
                doc.encrypted_dek = rotation_engine.rotate(
                    doc.encrypted_dek.encode("utf-8")
                ).decode("utf-8")
                doc.updated_at = now
            if docs:
                EncryptedDocument.objects.bulk_update(docs, ["encrypted_dek", "updated_at"])
                rotated_docs_count += len(docs)

    # 2. Recifrado por lotes de secretos TOTP de perfiles de usuario
    profile_ids = list(
        UserProfile.objects.exclude(totp_secret="")
        .order_by("id")
        .values_list("id", flat=True)
    )
    for start in range(0, len(profile_ids), batch_size):
        chunk_ids = profile_ids[start : start + batch_size]
        with transaction.atomic():
            profiles = list(
                UserProfile.objects.select_for_update(of=("self",))
                .filter(pk__in=chunk_ids)
                .exclude(totp_secret="")
                .order_by("id")
            )
            now = timezone.now()
            for profile in profiles:
                profile.totp_secret = rotation_engine.rotate(
                    profile.totp_secret.encode("utf-8")
                ).decode("utf-8")
                profile.updated_at = now
            if profiles:
                UserProfile.objects.bulk_update(profiles, ["totp_secret", "updated_at"])
                rotated_profiles_count += len(profiles)

    # 3. Recifrado por lotes de trabajos Outbox pendientes con carga cifrada (ENS op.exp.11)
    outbox_ids = list(
        OutboundJob.objects.exclude(encrypted_payload="")
        .order_by("id")
        .values_list("id", flat=True)
    )
    for start in range(0, len(outbox_ids), batch_size):
        chunk_ids = outbox_ids[start : start + batch_size]
        with transaction.atomic():
            jobs = list(
                OutboundJob.objects.select_for_update(of=("self",))
                .filter(pk__in=chunk_ids)
                .exclude(encrypted_payload="")
                .order_by("id")
            )
            for job in jobs:
                job.encrypted_payload = rotation_engine.rotate(
                    job.encrypted_payload.encode("utf-8")
                ).decode("utf-8")
            if jobs:
                OutboundJob.objects.bulk_update(jobs, ["encrypted_payload"])
                rotated_outbox_count += len(jobs)

    operator_email = getattr(operator, "email", "") or getattr(
        operator, "username", str(operator or "Sistema")
    )
    key_fingerprint = hashlib.sha256(clean_key.encode("utf-8")).hexdigest()[:16]

    DocumentAccessLog.objects.create(
        document=None,
        email=operator_email,
        action=DocumentAccessLog.Action.ROTACION_CLAVE_MAESTRA,
        actor_username=getattr(operator, "username", str(operator or "Sistema")),
        details=(
            f"Rotación de clave maestra (AES-256-GCM ARCA_KEK_V2) completada exitosamente. "
            f"Documentos recifrados: {rotated_docs_count}. Perfiles TOTP recifrados: {rotated_profiles_count}. "
            f"Trabajos Outbox recifrados: {rotated_outbox_count}. "
            f"Huella nueva clave maestra (SHA-256): {key_fingerprint}..."
        ),
        ip_address=client_ip,
    )

    dispatch_siem_event(
        event_type="master_key_rotated",
        details={
            "rotated_documents": rotated_docs_count,
            "rotated_profiles": rotated_profiles_count,
            "rotated_outbox_jobs": rotated_outbox_count,
            "new_key_fingerprint": key_fingerprint,
        },
        actor=operator_email,
        ip=client_ip,
    )

    return {
        "status": "success",
        "rotated_documents": rotated_docs_count,
        "rotated_profiles": rotated_profiles_count,
        "rotated_outbox_jobs": rotated_outbox_count,
        "new_key_fingerprint": key_fingerprint,
    }


def is_totp_mandatory_for_user(user: Any) -> bool:
    """
    Determina si el 2FA es estrictamente obligatorio por política/rol (ENS op.acc.6 Categoría ALTA):
    - Siempre obligatorio para Administradores Globales, Auditores Globales y Admins de UO.
    - Por defecto obligatorio también para Auditores, Operadores y usuarios sin UO (PlatformSecurityPolicy).
    """
    if not user or not user.is_authenticated:
        return False

    from arcamitte.permissions import (
        is_global_admin,
        is_global_auditor,
        is_uo_admin,
        is_uo_auditor,
        is_uo_operator,
    )

    profile = getattr(user, "arcamitte_profile", None)

    if getattr(settings, "ARCAMITTE_MFA_REQUIRED_FOR_STAFF", False):
        if (
            getattr(user, "is_staff", False)
            or getattr(user, "is_superuser", False)
            or is_global_admin(user)
            or is_global_auditor(user)
            or is_uo_admin(user)
        ):
            return True

    if is_global_admin(user) or is_global_auditor(user) or is_uo_admin(user):
        return True

    if profile and getattr(profile, "is_mfa_enforced", False):
        return True

    try:
        from arcamitte.models import PlatformSecurityPolicy

        policy = PlatformSecurityPolicy.get_solo()
        has_auditor = is_uo_auditor(user)
        has_operator = is_uo_operator(user)
        if has_auditor and policy.mfa_enforced_for_auditors:
            return True
        if has_operator and policy.mfa_enforced_for_operators:
            return True
        if not has_auditor and not has_operator and getattr(policy, "mfa_enforced_for_all_users", True):
            return True
    except Exception as exc:
        logger.error(
            "[ARCAMITTE SECURITY] Error al leer PlatformSecurityPolicy; aplicando fail-closed MFA: %s",
            exc,
            exc_info=True,
        )
        return True

    return False


def is_totp_required_for_user(user: Any) -> bool:
    """
    Determina si el usuario debe pasar por el segundo factor (2FA / TOTP) al iniciar sesión:
    1. Si ya tiene 2FA configurado y activo (voluntario u obligatorio).
    2. Si es obligatorio por rol, perfil individual o directiva de plataforma.
    """
    if not user or not user.is_authenticated:
        return False

    profile = getattr(user, "arcamitte_profile", None)
    if profile and profile.is_totp_enabled:
        return True

    return is_totp_mandatory_for_user(user)


def reset_user_totp(user: Any, operator: Any = None, reason: str = "") -> None:
    """
    Resetea administrativamente las credenciales de segundo factor (2FA / TOTP) de un usuario
    y revoca su sesión activa para forzar un nuevo enrolamiento seguro.
    """
    from django.contrib.sessions.models import Session

    profile = getattr(user, "arcamitte_profile", None)
    if not profile:
        from arcamitte.models import get_or_create_user_profile

        profile = get_or_create_user_profile(user)

    old_session_key = profile.current_session_key
    profile.is_totp_enabled = False
    profile.totp_secret = ""
    profile.totp_scratch_codes = []
    profile.last_totp_step = None
    profile.current_session_key = ""
    profile.save(
        update_fields=[
            "is_totp_enabled",
            "totp_secret",
            "totp_scratch_codes",
            "last_totp_step",
            "current_session_key",
            "updated_at",
        ]
    )
    if old_session_key:
        Session.objects.filter(session_key=old_session_key).delete()

    operator_name = getattr(operator, "username", "sistema") if operator else "sistema"
    record_audit_log(
        action=DocumentAccessLog.Action.TOTP_CONFIGURADO,
        email=user.email or user.username,
        details={
            "evento": "2fa_reseteado_administrativamente",
            "operador": operator_name,
            "motivo": reason or "Reseteo administrativo por pérdida de clave",
        },
    )
    logger.info(
        f"[ARCAMITTE AUDIT] 2FA reseteado administrativamente para usuario '{user.username}' por '{operator_name}'."
    )


def verify_user_totp_or_scratch(
    user: Any,
    code: str,
    client_ip: str | None = None,
) -> tuple[bool, str]:
    """
    Valida un código de segundo factor (TOTP de 6 dígitos con anti-replay RFC 6238 §5.2
    o código de rescate de un solo uso).
    Retorna (es_valido, tipo_resultado: 'totp' | 'scratch' | 'not_required' | 'invalid').
    """
    from arcamitte.models import DocumentAccessLog, UserProfile, get_or_create_user_profile
    from arcamitte.totp import verify_totp_code_with_counter

    profile = get_or_create_user_profile(user)
    if not profile.is_totp_enabled:
        return True, "not_required"

    clean_code = (code or "").strip().replace(" ", "")
    if not clean_code:
        return False, "invalid"

    # 1. Comprobar si es un código numérico TOTP de 6 dígitos con protección anti-replay atómica
    if len(clean_code) == 6 and clean_code.isdigit():
        secret = profile.get_totp_secret()
        if secret:
            is_valid, matched_counter = verify_totp_code_with_counter(secret, clean_code)
            if is_valid and matched_counter is not None:
                with transaction.atomic():
                    locked_profile = (
                        UserProfile.objects.select_for_update(of=("self",))
                        .filter(pk=profile.pk)
                        .first()
                    )
                    if not locked_profile:
                        return False, "invalid"
                    if (
                        locked_profile.last_totp_step is not None
                        and matched_counter <= locked_profile.last_totp_step
                    ):
                        return False, "invalid"
                    locked_profile.last_totp_step = matched_counter
                    locked_profile.save(update_fields=["last_totp_step", "updated_at"])
                return True, "totp"

    # 2. Comprobar si es un código de rescate (scratch code)
    if profile.consume_scratch_code(clean_code):
        DocumentAccessLog.objects.create(
            document=None,
            email=getattr(user, "email", "") or user.username,
            action=DocumentAccessLog.Action.TOTP_RECUPERACION_USADO,
            details=(
                f"Código de recuperación de emergencia 2FA consumido para '{user.username}'. "
                f"Códigos de rescate restantes: {len(profile.totp_scratch_codes)}."
            ),
            ip_address=client_ip,
        )
        return True, "scratch"

    return False, "invalid"
