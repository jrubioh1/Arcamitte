from __future__ import annotations

import getpass
import logging
from typing import Any

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from arcamitte.crypto import generate_master_key, validate_master_key
from arcamitte.models import EncryptedDocument, OutboundJob, UserProfile
from arcamitte.services import rotate_master_keys

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = (
        "Ejecuta la rotación criptográfica de la clave maestra del servidor (ArcamitteKeyring AES-256-GCM).\n"
        "Recifra de forma atómica todas las claves de datos (DEK), secretos TOTP y trabajos Outbox (NIST SP 800-57)."
    )

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            "--use-current-primary",
            action="store_true",
            help=(
                "Modo recomendado en dos fases (NIST SP 800-57): recifra la BD usando "
                "settings.ARCAMITTE_FERNET_KEYS[0] ya desplegada en todos los workers."
            ),
        )
        parser.add_argument(
            "--new-key",
            type=str,
            help="Nueva clave maestra de 256 bits (32 bytes url-safe base64; preferir --use-current-primary).",
        )
        parser.add_argument(
            "--generate",
            action="store_true",
            help="Genera automáticamente una nueva clave maestra de 256 bits (solo desarrollo o con --force-offline).",
        )
        parser.add_argument(
            "--force-offline",
            action="store_true",
            help="Permite rotar a una clave aún no cargada en ARCAMITTE_FERNET_KEYS en producción (solo mantenimiento offline).",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Simula la operación y muestra el número de registros afectados sin modificar la base de datos.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        import hashlib

        dry_run = options.get("dry_run", False)
        use_current_primary = options.get("use_current_primary", False)
        generate = options.get("generate", False)
        force_offline = options.get("force_offline", False)
        new_key = options.get("new_key")

        current_keys = list(
            getattr(settings, "ARCAMITTE_FERNET_KEYS", [settings.ARCAMITTE_FERNET_KEY])
        )

        if use_current_primary:
            if not current_keys:
                raise CommandError("ARCAMITTE_FERNET_KEYS no contiene ninguna clave activa.")
            new_key = current_keys[0]
        elif generate:
            if not settings.DEBUG and not force_offline and not dry_run:
                raise CommandError(
                    "En producción (DEBUG=False) utilice rotación en dos fases: genere la clave "
                    "en su gestor de secretos, despliéguela primero en ARCAMITTE_FERNET_KEYS y "
                    "ejecute '--use-current-primary' (o pase '--force-offline' en ventana de mantenimiento)."
                )
            new_key = generate_master_key()
        elif not new_key:
            raise CommandError(
                "Debe usar '--use-current-primary' (recomendado), '--new-key <KEY>' o '--generate'."
            )

        new_key = new_key.strip()
        try:
            new_key = validate_master_key(new_key)
        except Exception as exc:
            raise CommandError(
                f"La clave maestra proporcionada no es una clave válida de 32 bytes base64 url-safe: {exc}"
            ) from None

        key_fp = hashlib.sha256(new_key.encode("utf-8")).hexdigest()[:16]
        require_in_keyring = use_current_primary or (not settings.DEBUG and not force_offline)

        doc_count = EncryptedDocument.objects.exclude(encrypted_dek="").count()
        totp_count = UserProfile.objects.exclude(totp_secret="").count()
        outbox_count = OutboundJob.objects.exclude(encrypted_payload="").count()

        if dry_run:
            self.stdout.write(
                self.style.WARNING(
                    f"[DRY-RUN] Simulación de rotación (AES-256-GCM ARCA_KEK_V2):\n"
                    f"  • Documentos con DEK activa a recifrar : {doc_count}\n"
                    f"  • Perfiles con secreto 2FA a recifrar  : {totp_count}\n"
                    f"  • Trabajos Outbox cifrados a recifrar  : {outbox_count}\n"
                    f"  • Huella SHA-256 clave objetivo        : {key_fp}...\n"
                    f"No se han realizado cambios en la base de datos."
                )
            )
            return

        self.stdout.write(
            f"Iniciando rotación por lotes de claves maestras sobre {doc_count} documentos, {totp_count} perfiles y {outbox_count} trabajos Outbox..."
        )

        try:
            result = rotate_master_keys(
                new_primary_key=new_key,
                operator=f"cli:{getpass.getuser()}",
                client_ip="127.0.0.1",
                require_in_keyring=require_in_keyring,
            )
        except Exception as exc:
            logger.exception("Error crítico durante la rotación de clave maestra")
            raise CommandError(f"Error al ejecutar la rotación de clave maestra: {exc}") from None

        self.stdout.write(
            self.style.SUCCESS(
                f"\n✔ Rotación completada con éxito:\n"
                f"  • Documentos recifrados     : {result['rotated_documents']}\n"
                f"  • Perfiles 2FA recifrados   : {result['rotated_profiles']}\n"
                f"  • Trabajos Outbox recifrados: {result['rotated_outbox_jobs']}\n"
                f"  • Huella de clave nueva     : {result['new_key_fingerprint']}...\n\n"
                f"NOTA DE SEGURIDAD: Por política anti-fuga, el llavero en texto claro no se imprime en consola.\n"
                f"Verifique que ARCAMITTE_FERNET_KEYS en su gestor de secretos contiene la clave primaria ({result['new_key_fingerprint']}...) y recargue los workers."
            )
        )
