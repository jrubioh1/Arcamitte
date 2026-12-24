from __future__ import annotations

import logging
import os
import signal
import tempfile
import time
from pathlib import Path
from typing import Any

from django.core.management import call_command
from django.core.management.base import BaseCommand

from arcamitte.outbox import drain_outbox_batch, purge_old_outbox_jobs

logger = logging.getLogger("arcamitte.worker")
HEARTBEAT_PATH = Path(
    os.environ.get(
        "ARCAMITTE_WORKER_HEARTBEAT_PATH",
        str(Path(tempfile.gettempdir()) / "arcamitte_worker.heartbeat"),
    )
)


class Command(BaseCommand):
    help = (
        "Ejecuta el worker Outbox de Arcamitte (despacho de correos OTP y webhooks SIEM) "
        "y las tareas periódicas de mantenimiento (caducidad NIST SP 800-88 y purga de tokens)."
    )

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            "--once",
            action="store_true",
            help="Drena un único lote del Outbox y termina (útil para tests o cron).",
        )
        parser.add_argument(
            "--poll-interval",
            type=float,
            default=1.0,
            help="Segundos entre sondeos del Outbox cuando no hay trabajos pendientes (defecto: 1.0).",
        )
        parser.add_argument(
            "--batch-size",
            type=int,
            default=25,
            help="Número máximo de trabajos reclamados por ciclo (defecto: 25).",
        )
        parser.add_argument(
            "--expire-interval",
            type=int,
            default=900,
            help="Intervalo en segundos para ejecutar close_expired_documents (defecto: 900 = 15 min).",
        )
        parser.add_argument(
            "--purge-interval",
            type=int,
            default=86400,
            help="Intervalo en segundos para ejecutar purge_expired_tokens (defecto: 86400 = 24h).",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        run_once = bool(options["once"])
        poll_interval = max(0.2, float(options["poll_interval"]))
        batch_size = max(1, min(int(options["batch_size"]), 200))
        expire_interval = max(60, int(options["expire_interval"]))
        purge_interval = max(300, int(options["purge_interval"]))

        if run_once:
            sent, failed = drain_outbox_batch(batch_size=batch_size)
            self.stdout.write(
                f"Outbox ciclo único completado: enviados={sent}, fallidos/reintentos={failed}."
            )
            return

        stop_requested = False

        def _handle_stop(signum: int, _frame: Any) -> None:
            nonlocal stop_requested
            logger.info("[WORKER] Señal %s recibida; finalizando limpiamente...", signum)
            stop_requested = True

        signal.signal(signal.SIGTERM, _handle_stop)
        signal.signal(signal.SIGINT, _handle_stop)

        last_expire_run = 0.0
        last_purge_run = 0.0
        last_chain_verify_run = 0.0
        chain_verify_interval = 3600  # Verificación horaria de integridad de cadena (ENS op.exp.10 / op.mon.1)
        logger.info(
            "[WORKER] Iniciando Arcamitte Outbox & Scheduler Worker (poll=%ss, expire=%ss, purge=%ss).",
            poll_interval,
            expire_interval,
            purge_interval,
        )

        while not stop_requested:
            sent, failed = 0, 0
            try:
                sent, failed = drain_outbox_batch(batch_size=batch_size)
                HEARTBEAT_PATH.write_text(str(int(time.time())), encoding="utf-8")
            except Exception as exc:
                logger.error(
                    "[WORKER] Error transitorio en drain_outbox_batch (reintentando): %s",
                    exc,
                    exc_info=True,
                )
                time.sleep(min(10.0, poll_interval * 3))
                continue

            now_mono = time.monotonic()

            if now_mono - last_expire_run >= expire_interval:
                try:
                    call_command("close_expired_documents")
                except Exception as exc:
                    logger.error(
                        "[WORKER] Error en close_expired_documents: %s", exc, exc_info=True
                    )
                last_expire_run = now_mono

            if now_mono - last_chain_verify_run >= chain_verify_interval:
                try:
                    from arcamitte.services import verify_audit_log_chain

                    chain_res = verify_audit_log_chain()
                    if not chain_res.get("is_valid", False):
                        logger.critical(
                            "[WORKER][ENS op.exp.10] INTEGRIDAD DE CADENA DE AUDITORÍA COMPROMETIDA (%d logs): %s",
                            int(chain_res.get("total_verified", 0)),
                            chain_res.get("error", "Error desconocido"),
                        )
                except Exception as exc:
                    logger.error("[WORKER] Error en verify_audit_log_chain: %s", exc, exc_info=True)
                last_chain_verify_run = now_mono

            if now_mono - last_purge_run >= purge_interval:
                try:
                    call_command("purge_expired_tokens", days=30)
                    call_command("clearsessions")
                    purged_jobs = purge_old_outbox_jobs(days=30)
                    if purged_jobs:
                        logger.info("[WORKER] Purgados %d trabajos Outbox históricos.", purged_jobs)
                except Exception as exc:
                    logger.error(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
                        "[WORKER] Error en mantenimiento de purga periódica: %s", exc, exc_info=True
                    )
                last_purge_run = now_mono

            if sent == 0 and failed == 0 and not stop_requested:
                time.sleep(poll_interval)
