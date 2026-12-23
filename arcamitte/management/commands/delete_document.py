import getpass
import re
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from arcamitte.models import EncryptedDocument


class Command(BaseCommand):
    help = "Permite listar o finalizar/triturar documentos confidenciales por hash SHA-256 exacto."

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            "target",
            nargs="?",
            type=str,
            help="Hash SHA-256 exacto (64 hex) del documento a finalizar.",
        )
        parser.add_argument(
            "--list",
            "-l",
            action="store_true",
            help="Lista todos los documentos confidenciales registrados con sus detalles.",
        )
        parser.add_argument(
            "--all",
            action="store_true",
            help="Finaliza y tritura TODOS los documentos activos (requiere --yes).",
        )
        parser.add_argument(
            "--yes",
            action="store_true",
            help="Confirmación explícita obligatoria para operaciones destructivas masivas.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Muestra los documentos que serían finalizados sin modificar ni triturar archivos.",
        )
        parser.add_argument(
            "--reason",
            type=str,
            default="Finalización administrativa vía CLI",
            help="Motivo legal u operativo registrado en DocumentAccessLog.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        operator = f"cli:{getpass.getuser()}"
        reason = (options.get("reason") or "Finalización administrativa vía CLI").strip()
        dry_run = bool(options.get("dry_run"))
        confirmed = bool(options.get("yes"))

        if options["list"]:
            docs = EncryptedDocument.objects.all().order_by("-created_at")
            if not docs.exists():
                self.stdout.write(self.style.WARNING("No hay documentos confidenciales registrados en el sistema."))
                return

            self.stdout.write(
                self.style.NOTICE(
                    f"\n{'ID':<5} {'NOMBRE ARCHIVO':<28} {'ESTADO':<14} {'CONSUMIDO POR':<24} {'ALTA':<16} {'HASH (SHA-256)'}"
                )
            )
            self.stdout.write("-" * 110)
            for d in docs:
                status_str = "🔥 Consumido" if d.is_consumed else "🟢 Activo"
                consumed_by = d.consumed_by or "-"
                created_str = d.created_at.strftime("%Y-%m-%d %H:%M") if d.created_at else "-"
                self.stdout.write(
                    f"{d.id:<5} {d.original_filename[:26]:<28} {status_str:<14} {consumed_by[:22]:<24} {created_str:<16} {d.file_hash}"
                )
            self.stdout.write(self.style.SUCCESS(f"\nTotal: {docs.count()} documento(s) registrado(s).\n"))
            return

        if options["all"]:
            active_qs = EncryptedDocument.objects.filter(is_consumed=False)
            active_count = active_qs.count()
            if active_count == 0:
                self.stdout.write(self.style.WARNING("No hay documentos activos para finalizar."))
                return
            if dry_run:
                self.stdout.write(
                    self.style.WARNING(f"[DRY-RUN] Se finalizarían {active_count} documento(s) activo(s).")
                )
                return
            if not confirmed:
                raise CommandError(
                    f"Operación masiva destructiva ({active_count} documentos activos). Confirme pasando '--yes'."
                )
            from arcamitte.services import terminate_document_manually

            terminated = 0
            for doc in active_qs.iterator(chunk_size=100):
                ok, _ = terminate_document_manually(doc, admin_user=operator, reason=reason)
                if ok:
                    terminated += 1
            self.stdout.write(
                self.style.SUCCESS(f"✅ Se han finalizado y triturado {terminated} de {active_count} documento(s) activo(s).")
            )
            return

        target = (options.get("target") or "").strip().lower()
        if not target or not re.fullmatch(r"[0-9a-f]{64}", target):
            raise CommandError(
                "Debe especificar el hash SHA-256 exacto (64 caracteres hexadecimales) del documento, o usar --list."
            )

        doc = EncryptedDocument.objects.filter(file_hash=target).first()
        if not doc:
            raise CommandError(
                f"No se encontró ningún documento con el hash SHA-256 exacto '{target}' (use --list para obtener el hash completo)."
            )

        if dry_run:
            self.stdout.write(
                self.style.WARNING(f"[DRY-RUN] Se finalizaría '{doc.original_filename}' (hash {doc.file_hash[:12]}...).")
            )
            return

        from arcamitte.services import terminate_document_manually

        ok, msg = terminate_document_manually(doc, admin_user=operator, reason=reason)
        if not ok:
            raise CommandError(f"No se pudo finalizar el documento: {msg}")
        self.stdout.write(
            self.style.SUCCESS(f"✅ Asiento '{doc.original_filename}' (hash {doc.file_hash[:12]}...) finalizado y archivo triturado con éxito.")
        )
