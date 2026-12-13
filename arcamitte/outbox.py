"""
Cola Transactional Outbox cifrada en PostgreSQL para Arcamitte.

Garantiza:
- Atomicidad ACID: los correos OTP y alertas SIEM se encolan en la misma transacción
  que el cambio de estado de la bóveda.
- Confidencialidad en reposo: la carga útil JSON se cifra con MultiFernet y se purga
  inmediatamente tras la entrega confirmada.
- Aislamiento de carriles por prioridad: correos OTP (HIGH=10) nunca quedan bloqueados
  por webhooks SIEM lentos o caídos (LOW=50).
- Trazabilidad legal fiel: OTP_ENVIADO solo se registra tras aceptación SMTP real.
"""

from __future__ import annotations

import datetime
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from django.conf import settings
from django.core.mail import send_mail
from django.db import connection, transaction
from django.utils import timezone

from arcamitte.models import DocumentAccessLog, EncryptedDocument, OutboundJob

logger = logging.getLogger("arcamitte.outbox")


class _NoRedirectOpener(urllib.request.HTTPRedirectHandler):
    """Impide redirecciones 30x en webhooks SIEM salientes (Anti-SSRF / Anti-Downgrade)."""

    def redirect_request(  # type: ignore[override]
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        raise urllib.error.URLError(
            f"Redirección HTTP no permitida en webhook SIEM ({code})."
        )


def _send_siem_payload(payload_data: dict[str, Any]) -> None:
    webhook_url = str(payload_data.get("webhook_url") or "").strip()
    webhook_token = str(payload_data.get("webhook_token") or "").strip()
    body_obj = payload_data.get("body") or {}

    parsed = urllib.parse.urlparse(webhook_url)
    allowed_schemes = (
        ("http", "https") if getattr(settings, "DEBUG", False) else ("https",)
    )
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        raise ValueError(
            "La URL del webhook SIEM debe usar HTTPS en producción (o HTTP solo en DEBUG)."
        )

    raw_body = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Arcamitte-SIEM-Dispatcher/1.0",
    }
    if webhook_token:
        headers["Authorization"] = f"Bearer {webhook_token}"

    req = urllib.request.Request(  # noqa: S310
        url=webhook_url,
        data=raw_body,
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectOpener())
    with opener.open(req, timeout=5) as resp:  # noqa: S310  # nosec B310
        status_code = getattr(resp, "status", 200)
        if status_code >= 400:
            raise urllib.error.URLError(f"Webhook SIEM devolvió HTTP {status_code}")


def process_outbox_job(job: OutboundJob) -> bool:
    """
    Procesa un trabajo Outbox individual, purga su carga cifrada al completarse
    y registra la traza de auditoría post-entrega (p.ej. OTP_ENVIADO) solo si tiene éxito.
    """
    try:
        payload = job.get_payload()
        if job.job_type == OutboundJob.JobType.EMAIL:
            send_mail(
                subject=str(payload.get("subject") or ""),
                message=str(payload.get("message") or ""),
                from_email=str(
                    payload.get("from_email")
                    or getattr(settings, "DEFAULT_FROM_EMAIL", "no-reply@arcamitte.local")
                ),
                recipient_list=list(payload.get("recipient_list") or []),
                fail_silently=False,
            )
        elif job.job_type == OutboundJob.JobType.SIEM_WEBHOOK:
            _send_siem_payload(payload)
        else:
            raise ValueError(f"Tipo de trabajo Outbox desconocido: {job.job_type}")

        job.status = OutboundJob.Status.SENT
        job.encrypted_payload = ""
        job.sent_at = timezone.now()
        job.locked_at = None
        job.last_error = ""
        job.save(
            update_fields=[
                "status",
                "encrypted_payload",
                "sent_at",
                "locked_at",
                "last_error",
            ]
        )

        if job.audit_action:
            try:
                DocumentAccessLog.objects.create(
                    document=job.audit_document,
                    email=job.audit_email or "sistema@arcamitte.local",
                    action=job.audit_action,
                    details=str(payload.get("audit_details") or ""),
                    origin_uo=job.audit_document.origin_uo if job.audit_document else None,
                    target_uo=job.audit_document.target_uo if job.audit_document else None,
                    ip_address=job.audit_ip,
                    user_agent=job.audit_user_agent or None,
                )
            except Exception as audit_exc:
                logger.error(
                    "[OUTBOX] Entrega exitosa de job#%s pero falló el registro de auditoría '%s': %s",
                    job.pk,
                    job.audit_action,
                    audit_exc,
                    exc_info=True,
                )
        return True
    except Exception as exc:
        next_attempt_num = job.attempts + 1
        job.attempts = next_attempt_num
        job.locked_at = None
        job.last_error = str(exc)[:1000]
        if next_attempt_num >= job.max_attempts:
            job.status = OutboundJob.Status.FAILED
            logger.error(
                "[OUTBOX] Trabajo #%s (%s) movido a DLQ tras %d intentos: %s",
                job.pk,
                job.job_type,
                next_attempt_num,
                exc,
            )
        else:
            delay_seconds = min(300, (2**next_attempt_num) * 5)
            job.status = OutboundJob.Status.PENDING
            job.next_attempt_at = timezone.now() + datetime.timedelta(
                seconds=delay_seconds
            )
            logger.warning(
                "[OUTBOX] Reintento #%d programado en %ds para job#%s (%s): %s",
                next_attempt_num,
                delay_seconds,
                job.pk,
                job.job_type,
                exc,
            )
        job.save(
            update_fields=[
                "attempts",
                "status",
                "next_attempt_at",
                "locked_at",
                "last_error",
            ]
        )
        return False


def enqueue_email_job(
    *,
    subject: str,
    message: str,
    from_email: str,
    recipient_list: list[str],
    priority: int = OutboundJob.Priority.HIGH,
    audit_action: str = "",
    audit_document: Optional[EncryptedDocument] = None,
    audit_email: str = "",
    audit_ip: Optional[str] = None,
    audit_user_agent: str = "",
    audit_details: str = "",
    fail_silently: bool = True,
) -> OutboundJob:
    """
    Registra un correo electrónico cifrado en OutboundJob.
    Si ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY está activo (DEBUG/tests), se despacha de inmediato;
    en producción queda persistido atómicamente para que lo procese run_outbox_worker.
    """
    max_attempts = max(1, int(getattr(settings, "ARCAMITTE_OUTBOX_MAX_ATTEMPTS", 5)))
    job = OutboundJob(
        job_type=OutboundJob.JobType.EMAIL,
        priority=priority,
        status=OutboundJob.Status.PENDING,
        max_attempts=max_attempts,
        audit_action=audit_action,
        audit_document=audit_document,
        audit_email=audit_email,
        audit_ip=audit_ip,
        audit_user_agent=audit_user_agent or "",
    )
    job.set_payload(
        {
            "subject": subject,
            "message": message,
            "from_email": from_email,
            "recipient_list": list(recipient_list),
            "audit_details": audit_details,
        }
    )
    job.save()

    immediate = bool(
        getattr(settings, "ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY", False)
        or not getattr(settings, "ARCAMITTE_ASYNC_EMAIL", True)
    )
    if immediate:
        ok = process_outbox_job(job)
        if not ok and not fail_silently:
            raise RuntimeError(job.last_error or "Error al enviar correo electrónico.")
    return job


def enqueue_siem_job(
    *,
    webhook_url: str,
    webhook_token: str,
    body: dict[str, Any],
) -> OutboundJob:
    """Registra un evento SIEM cifrado con prioridad LOW en OutboundJob."""
    max_attempts = max(1, int(getattr(settings, "ARCAMITTE_OUTBOX_MAX_ATTEMPTS", 5)))
    job = OutboundJob(
        job_type=OutboundJob.JobType.SIEM_WEBHOOK,
        priority=OutboundJob.Priority.LOW,
        status=OutboundJob.Status.PENDING,
        max_attempts=max_attempts,
    )
    job.set_payload(
        {
            "webhook_url": webhook_url,
            "webhook_token": webhook_token,
            "body": body,
        }
    )
    job.save()

    if bool(getattr(settings, "ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY", False)):
        process_outbox_job(job)
    return job


def drain_outbox_batch(batch_size: int = 25) -> tuple[int, int]:
    """
    Reclama un lote de trabajos pendientes priorizados (OTP antes que SIEM) usando
    SKIP LOCKED en PostgreSQL y los despacha. Retorna (enviados, fallidos).
    """
    now = timezone.now()
    stale_lock_cutoff = now - datetime.timedelta(minutes=5)
    claimed_jobs: list[OutboundJob] = []

    with transaction.atomic():
        qs = OutboundJob.objects.filter(
            status=OutboundJob.Status.PENDING,
            next_attempt_at__lte=now,
        ).order_by("priority", "next_attempt_at", "id")

        if connection.features.has_select_for_update_skip_locked:
            qs = qs.select_for_update(skip_locked=True)
        elif connection.features.has_select_for_update:
            qs = qs.select_for_update()

        # Liberar trabajos huérfanos cuyo worker murió en medio del envío
        OutboundJob.objects.filter(
            status=OutboundJob.Status.PROCESSING,
            locked_at__lt=stale_lock_cutoff,
        ).update(status=OutboundJob.Status.PENDING, locked_at=None)

        jobs = list(qs[:batch_size])
        for job in jobs:
            job.status = OutboundJob.Status.PROCESSING
            job.locked_at = now
            job.save(update_fields=["status", "locked_at"])
            claimed_jobs.append(job)

    sent = 0
    failed = 0
    for job in claimed_jobs:
        if process_outbox_job(job):
            sent += 1
        else:
            failed += 1
    return sent, failed
