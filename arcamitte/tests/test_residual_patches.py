from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import DatabaseError
from django.test import Client, TestCase, override_settings

from arcamitte.models import (
    AccessVerificationToken,
    DocumentAccessLog,
    OrganizationalUnit,
)
from arcamitte.services import (
    admin_download_and_burn_document,
    consume_document_with_otp,
    request_document_access,
    upload_and_encrypt_document,
)
from arcamitte.tests.pdf_helpers import make_valid_pdf_bytes
from config.settings import (
    _get_bool_setting,
    _get_int_setting,
    _get_setting,
    _load_dotenv,
    _parse_dotenv_line,
)

User = get_user_model()
TEST_FERNET_KEY = Fernet.generate_key().decode()


@override_settings(
    ARCAMITTE_FERNET_KEY=TEST_FERNET_KEY,
    ARCAMITTE_FERNET_KEYS=[TEST_FERNET_KEY],
)
class ResidualCriticalPatchesTestCase(TestCase):
    """Pruebas de regresión para los Parches Críticos 1, 2 y 3."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._temp_media = tempfile.mkdtemp(prefix="arca_patches_")
        cls._media_override = override_settings(MEDIA_ROOT=cls._temp_media)
        cls._media_override.enable()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._media_override.disable()
        shutil.rmtree(cls._temp_media, ignore_errors=True)
        super().tearDownClass()

    def setUp(self) -> None:
        self.admin = User.objects.create_superuser(
            username="patch_admin",
            email="patch_admin@arcamitte.local",
            password="StrongAdminPassword#2026",
        )
        self.uo = OrganizationalUnit.objects.create(
            numeric_code=9501,
            alias="PATCH_UO",
            name="Unidad Parches",
            email="patch_uo@arcamitte.local",
        )

    # ------------------------------------------------------------------
    # Parche 1 + Twelve-Factor: /health/, /health y /api/v1/health/ exentos de SSL redirect
    # ------------------------------------------------------------------
    @override_settings(
        DEBUG=False,
        SECURE_SSL_REDIRECT=True,
        SECURE_REDIRECT_EXEMPT=[r"^api/v1/health/$", r"^health/?$"],
        ALLOWED_HOSTS=["vault.corp.example"],
    )
    def test_healthcheck_exempt_from_ssl_redirect_with_allowed_host(self) -> None:
        """Todas las rutas de salud HTTP responden 200 OK con Host válido aunque SECURE_SSL_REDIRECT=True."""
        client = Client()
        for health_path in ("/api/v1/health/", "/health/", "/health"):
            with self.subTest(path=health_path):
                resp_health = client.get(health_path, HTTP_HOST="vault.corp.example")
                self.assertEqual(resp_health.status_code, 200)
                self.assertEqual(resp_health.json()["status"], "healthy")

        # Otras rutas HTTP siguen redirigiendo a HTTPS (301)
        resp_other = client.get("/arcamitte/solicitar/", HTTP_HOST="vault.corp.example")
        self.assertEqual(resp_other.status_code, 301)

    # ------------------------------------------------------------------
    # Parche 2: Rollback de BD en Fase C NO destruye el archivo físico
    # ------------------------------------------------------------------
    def test_consume_otp_db_rollback_preserves_physical_file_and_dek(self) -> None:
        """Si falla el registro de auditoría en Fase C, la BD hace rollback y el archivo sigue intacto."""
        doc = upload_and_encrypt_document(
            SimpleUploadedFile("rollback_otp.pdf", make_valid_pdf_bytes("rb-otp"), content_type="application/pdf"),
            allowed_emails=["rb@arcamitte.local"],
            origin_uo=self.uo,
        )
        physical_path = doc.encrypted_file.path
        request_document_access(doc.file_hash, "rb@arcamitte.local")
        token = AccessVerificationToken.objects.get(document=doc, email="rb@arcamitte.local")

        with patch.object(DocumentAccessLog.objects, "create", side_effect=DatabaseError("Simulated DB failure")):
            ok, data, _, _ = consume_document_with_otp(doc.file_hash, "rb@arcamitte.local", token.otp_code)

        self.assertFalse(ok)
        self.assertEqual(data, b"")
        self.assertTrue(os.path.exists(physical_path))

        doc.refresh_from_db()
        token.refresh_from_db()
        self.assertFalse(doc.is_consumed)
        self.assertTrue(bool(doc.encrypted_dek))
        self.assertFalse(token.is_used)

    def test_admin_burn_db_rollback_preserves_physical_file_and_dek(self) -> None:
        """Si falla el commit en admin_download_and_burn_document, el archivo y la DEK permanecen intactos."""
        doc = upload_and_encrypt_document(
            SimpleUploadedFile("rollback_burn.pdf", make_valid_pdf_bytes("rb-burn"), content_type="application/pdf"),
            allowed_emails=["rb2@arcamitte.local"],
            origin_uo=self.uo,
        )
        physical_path = doc.encrypted_file.path

        with patch.object(DocumentAccessLog.objects, "create", side_effect=DatabaseError("Simulated DB failure")):
            ok, data, _, _ = admin_download_and_burn_document(doc, admin_user=self.admin)

        self.assertFalse(ok)
        self.assertEqual(data, b"")
        self.assertTrue(os.path.exists(physical_path))

        doc.refresh_from_db()
        self.assertFalse(doc.is_consumed)
        self.assertTrue(bool(doc.encrypted_dek))

    # ------------------------------------------------------------------
    # Parche 3 + Twelve-Factor: Lectura exclusiva desde variables de entorno y .env
    # ------------------------------------------------------------------
    def test_env_vars_configure_email_clamav_siem_rfc3161_watermark(self) -> None:
        """Los helpers de configuración leen exclusivamente desde os.environ con fallbacks seguros."""
        env_overrides = {
            "ARCAMITTE_EMAIL_HOST": "smtp.prod.internal",
            "ARCAMITTE_EMAIL_PORT": "587",
            "ARCAMITTE_EMAIL_USE_TLS": "true",
            "ARCAMITTE_CLAMAV_ENABLED": "true",
            "ARCAMITTE_CLAMAV_HOST": "clamav",
            "ARCAMITTE_CLAMAV_PORT": "3310",
            "ARCAMITTE_SIEM_WEBHOOK_URL": "https://siem.prod.internal/hec",
            "ARCAMITTE_RFC3161_ENABLED": "true",
            "ARCAMITTE_WATERMARK_FAIL_OPEN": "false",
        }
        with patch.dict(os.environ, env_overrides, clear=False):
            self.assertEqual(_get_setting("ARCAMITTE_EMAIL_HOST", "localhost"), "smtp.prod.internal")
            self.assertEqual(_get_int_setting("ARCAMITTE_EMAIL_PORT", 25), 587)
            self.assertTrue(_get_bool_setting("ARCAMITTE_EMAIL_USE_TLS", False))
            self.assertTrue(_get_bool_setting("ARCAMITTE_CLAMAV_ENABLED", False))
            self.assertEqual(_get_setting("ARCAMITTE_CLAMAV_HOST", "127.0.0.1"), "clamav")
            self.assertEqual(_get_int_setting("ARCAMITTE_CLAMAV_PORT", 3310), 3310)
            self.assertEqual(
                _get_setting("ARCAMITTE_SIEM_WEBHOOK_URL", ""),
                "https://siem.prod.internal/hec",
            )
            self.assertTrue(_get_bool_setting("ARCAMITTE_RFC3161_ENABLED", False))
            self.assertFalse(_get_bool_setting("ARCAMITTE_WATERMARK_FAIL_OPEN", True))

    def test_load_dotenv_respects_os_environment_precedence(self) -> None:
        """_load_dotenv carga variables faltantes desde .env sin sobrescribir os.environ."""
        self.assertIsNone(_parse_dotenv_line("# comentario"))
        self.assertEqual(_parse_dotenv_line('export FOO="bar#123"'), ("FOO", "bar#123"))

        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text(
                "# Archivo de prueba\n"
                "ARCAMITTE_TEST_FROM_FILE=loaded_value\n"
                "ARCAMITTE_TEST_PRECEDENCE=from_file\n",
                encoding="utf-8",
            )
            with patch.dict(
                os.environ,
                {"ARCAMITTE_TEST_PRECEDENCE": "from_os"},
                clear=False,
            ):
                os.environ.pop("ARCAMITTE_TEST_FROM_FILE", None)
                _load_dotenv(env_path)
                self.assertEqual(os.environ.get("ARCAMITTE_TEST_FROM_FILE"), "loaded_value")
                self.assertEqual(os.environ.get("ARCAMITTE_TEST_PRECEDENCE"), "from_os")
                os.environ.pop("ARCAMITTE_TEST_FROM_FILE", None)
