import getpass
import os
import re
from pathlib import Path
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from arcamitte.models import EncryptedDocument
from arcamitte.services import admin_decrypt_document, consume_document_with_otp
from arcamitte.utils import sanitize_content_disposition_filename

_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class Command(BaseCommand):
    help = "Descifra un documento confidencial de Arcamitte utilizando su hash SHA-256 exacto y OTP o auditoría administrativa."

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument("target", type=str, help="Hash SHA-256 exacto (64 hex) del documento.")
        parser.add_argument("--otp", type=str, required=False, help="Código OTP de 6 dígitos (si se omite se solicita por prompt oculto).")
        parser.add_argument("--email", "-e", type=str, required=False, help="Correo electrónico autorizado (requerido sin --admin).")
        parser.add_argument("--admin", action="store_true", help="Descarga de auditoría administrativa preservada.")
        parser.add_argument("--operator", type=str, required=False, help="Identificador del operador para auditoría CLI.")
        parser.add_argument("--output", "-o", type=str, required=False, help="Ruta de destino del archivo descifrado.")
        parser.add_argument("--force", action="store_true", help="Permite sobrescribir el archivo de destino si ya existe.")

    def handle(self, *args: Any, **options: Any) -> None:
        target = options["target"].strip().lower()
        if not _SHA256_RE.match(target):
            raise CommandError(
                "Debe proporcionar un hash SHA-256 exacto de 64 caracteres hexadecimales (no se permiten búsquedas difusas)."
            )

        otp = options.get("otp")
        email = options.get("email")
        is_admin = bool(options.get("admin"))
        output_arg = options.get("output")
        force = bool(options.get("force"))
        operator = (options.get("operator") or "").strip() or f"cli:{getpass.getuser()}"

        doc = EncryptedDocument.objects.filter(file_hash=target).first()
        if not doc:
            raise CommandError(f"No se encontró ningún documento registrado con el hash '{target}'.")

        if is_admin:
            self.stdout.write(self.style.NOTICE(f"Ejecutando descifrado de auditoría administrativa para '{doc.original_filename}'..."))
            success, decrypted_bytes, filename, message = admin_decrypt_document(
                document=doc,
                admin_user=operator,
            )
        else:
            if not email:
                raise CommandError("Debe especificar --email para canjear el documento, o usar --admin.")
            if not otp:
                otp = getpass.getpass("Código OTP de 6 dígitos: ").strip()
            if not otp:
                raise CommandError("El código OTP no puede estar vacío.")

            self.stdout.write(self.style.NOTICE(f"Consumiendo y triturando documento '{doc.original_filename}' (Burn-After-Read)..."))
            success, decrypted_bytes, filename, message = consume_document_with_otp(
                file_hash=doc.file_hash,
                email=email,
                entered_otp=otp,
            )

        if not success:
            raise CommandError(f"Fallo al descifrar: {message}")

        if output_arg:
            out_path = Path(output_arg).resolve()
        else:
            safe_name = sanitize_content_disposition_filename(Path(filename).name, default="documento_descifrado")
            cwd = Path.cwd().resolve()
            out_path = (cwd / safe_name).resolve()
            if out_path.parent != cwd:
                raise CommandError("Ruta de salida inválida fuera del directorio actual.")

        if out_path.exists() and not force:
            raise CommandError(f"El archivo de destino '{out_path}' ya existe. Use --force para sobrescribirlo.")

        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(out_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(decrypted_bytes)

        self.stdout.write(self.style.SUCCESS("\n✅ ¡Documento descifrado exitosamente!"))
        self.stdout.write(self.style.SUCCESS(f"   Archivo guardado (0600) en: {out_path}"))
        self.stdout.write(f"   Tamaño: {len(decrypted_bytes):,} bytes\n")
