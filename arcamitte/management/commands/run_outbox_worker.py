from __future__ import annotations

import logging
import signal
import time
from typing import Any

from django.core.management import call_command
from django.core.management.base import BaseCommand

from arcamitte.outbox import drain_outbox_batch

logger = logging.getLogger("arcamitte.worker")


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
        logger.info(
            "[WORKER] Iniciando Arcamitte Outbox & Scheduler Worker (poll=%ss, expire=%ss, purge=%ss).",
            poll_interval,
            expire_interval,
            purge_interval,
        )

        while not stop_requested:
            sent, failed = drain_outbox_batch(batch_size=batch_size)
            now_mono = time.monotonic()

            if now_mono - last_expire_run >= expire_interval:
                try:
                    call_command("close_expired_documents")
                except Exception as exc:
                    logger.error(
                        "[WORKER] Error en close_expired_documents: %s", exc, exc_info=True
                    )
                last_expire_run = now_mono

            if now_mono - last_purge_run >= purge_interval:
                try:
                    call_command("purge_expired_tokens", days=30)
                except Exception as exc:
                    logger.error(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
                        "[WORKER] Error en purge_expired_tokens: %s", exc, exc_info=True
                    )
                last_purge_run = now_mono

            if sent == 0 and failed == 0 and not stop_requested:
                time.sleep(poll_interval)
