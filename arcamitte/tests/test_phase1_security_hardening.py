from __future__ import annotations

import io
import os
import shutil
import tempfile
from unittest.mock import patch

import pypdf
from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core import mail
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from arcamitte.models import (
    APIToken,
    AccessVerificationToken,
    AuditChainHead,
    DocumentAccessLog,
    OrganizationalUnit,
    UserUOMembership,
)
from arcamitte.services import (
    admin_decrypt_document,
    admin_download_and_burn_document,
    consume_document_with_otp,
    request_document_access,
    upload_and_encrypt_document,
    verify_audit_log_chain,
)
from arcamitte.watermark import WatermarkError

User = get_user_model()
TEST_FERNET_KEY = Fernet.generate_key().decode()


def _build_valid_pdf_bytes() -> bytes:
    """Genera un documento PDF sintácticamente válido con 1 página para pruebas de watermark."""
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=595, height=842)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


@override_settings(
    ARCAMITTE_FERNET_KEY=TEST_FERNET_KEY,
    ARCAMITTE_FERNET_KEYS=[TEST_FERNET_KEY],
    ARCAMITTE_WATERMARK_ENABLED=True,
    ARCAMITTE_WATERMARK_FAIL_OPEN=False,
)
class Phase1SecurityHardeningTestCase(TestCase):
    """Pruebas adversarias y de regresión para los controles de Fase 1."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._temp_media = tempfile.mkdtemp(prefix="arca_phase1_")
        cls._media_override = override_settings(MEDIA_ROOT=cls._temp_media)
        cls._media_override.enable()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._media_override.disable()
        shutil.rmtree(cls._temp_media, ignore_errors=True)
        super().tearDownClass()

    def setUp(self) -> None:
        cache.clear()
        self.api_client = APIClient()
        self.web_client = Client()
        self.valid_pdf = _build_valid_pdf_bytes()

        self.uo_origin = OrganizationalUnit.objects.create(
            numeric_code=9001,
            alias="SEC_ORIG",
            name="Seguridad Origen",
            email="sec_orig@arcamitte.local",
        )
        self.uo_other = OrganizationalUnit.objects.create(
            numeric_code=9002,
            alias="SEC_OTHER",
            name="Unidad Externa",
            email="sec_other@arcamitte.local",
        )

        self.global_admin = User.objects.create_superuser(
            username="phase1_global_admin",
            email="gadmin@arcamitte.local",
            password="StrongAdminPassword#2026",
        )
        self.uo_admin = User.objects.create_user(
            username="phase1_uo_admin",
            email="uoadmin@arcamitte.local",
            password="StrongUserPassword#2026",
        )
        UserUOMembership.objects.create(
            user=self.uo_admin, uo=self.uo_origin, role=UserUOMembership.Role.ADMIN
        )
        self.uo_auditor = User.objects.create_user(
            username="phase1_uo_auditor",
            email="uoauditor@arcamitte.local",
            password="StrongUserPassword#2026",
        )
        UserUOMembership.objects.create(
            user=self.uo_auditor, uo=self.uo_origin, role=UserUOMembership.Role.AUDITOR
        )
        self.uo_operator = User.objects.create_user(
            username="phase1_uo_operator",
            email="uoop@arcamitte.local",
            password="StrongUserPassword#2026",
        )
        UserUOMembership.objects.create(
            user=self.uo_operator, uo=self.uo_origin, role=UserUOMembership.Role.OPERATOR
        )
        self.unrelated_user = User.objects.create_user(
            username="phase1_unrelated",
            email="unrelated@arcamitte.local",
            password="StrongUserPassword#2026",
        )

    # ------------------------------------------------------------------
    # 1. APIToken: Scope enforcement, CIDR IP allowlist y rate_limit
    # ------------------------------------------------------------------
    def test_api_token_created_by_global_admin_cannot_bypass_scopes(self) -> None:
        """Un token con solo scope 'uos:read' emitido por Global Admin recibe 403 en /documents/."""
        _, readonly_raw = APIToken.generate_token(
            name="Readonly UOs Service",
            created_by=self.global_admin,
            uo=self.uo_origin,
            scopes=[APIToken.Scope.UOS_READ],
        )

        # Permitido: uos:read
        resp_uos = self.api_client.get("/api/v1/uos/", HTTP_X_API_KEY=readonly_raw)
        self.assertEqual(resp_uos.status_code, status.HTTP_200_OK)

        # Denegado: documents:read
        resp_list = self.api_client.get("/api/v1/documents/", HTTP_X_API_KEY=readonly_raw)
        self.assertEqual(resp_list.status_code, status.HTTP_403_FORBIDDEN)

        # Denegado: documents:create
        upload = SimpleUploadedFile("blocked.pdf", self.valid_pdf, content_type="application/pdf")
        resp_create = self.api_client.post(
            "/api/v1/documents/",
            data={"original_file": upload, "allowed_emails": "target@arcamitte.local"},
            format="multipart",
            HTTP_X_API_KEY=readonly_raw,
        )
        self.assertEqual(resp_create.status_code, status.HTTP_403_FORBIDDEN)

    def test_api_token_cidr_ip_allowlist_enforced(self) -> None:
        """Un APIToken con allowed_ips solo acepta peticiones desde direcciones en su CIDR."""
        token_obj, raw_token = APIToken.generate_token(
            name="CIDR Restricted Service",
            created_by=self.global_admin,
            scopes=[APIToken.Scope.UOS_READ],
            allowed_ips=["10.20.0.0/16", "192.168.50.10"],
        )
        self.assertEqual(token_obj.allowed_ips, ["10.20.0.0/16", "192.168.50.10/32"])

        resp_allowed = self.api_client.get(
            "/api/v1/uos/",
            HTTP_X_API_KEY=raw_token,
            REMOTE_ADDR="10.20.42.7",
        )
        self.assertEqual(resp_allowed.status_code, status.HTTP_200_OK)

        with self.assertLogs("arcamitte.authentication", level="WARNING") as captured:
            resp_denied = self.api_client.get(
                "/api/v1/uos/",
                HTTP_X_API_KEY=raw_token,
                REMOTE_ADDR="172.16.0.99",
            )
        self.assertEqual(resp_denied.status_code, status.HTTP_403_FORBIDDEN)
        log_output = "\n".join(captured.output)
        self.assertIn(f"id={token_obj.id}", log_output)
        self.assertNotIn(token_obj.prefix, log_output)
        self.assertNotIn(raw_token, log_output)

        with self.assertRaises(ValidationError):
            APIToken.normalize_allowed_ips(["not-an-ip/99"])

    def test_api_token_rate_limit_throttle_enforced(self) -> None:
        """APITokenRateThrottle hace cumplir el límite por minuto configurado en el token."""
        _, raw_token = APIToken.generate_token(
            name="Tight Rate Limit Service",
            created_by=self.global_admin,
            scopes=[APIToken.Scope.UOS_READ],
            rate_limit=2,
        )

        resp1 = self.api_client.get("/api/v1/uos/", HTTP_X_API_KEY=raw_token)
        resp2 = self.api_client.get("/api/v1/uos/", HTTP_X_API_KEY=raw_token)
        resp3 = self.api_client.get("/api/v1/uos/", HTTP_X_API_KEY=raw_token)

        self.assertEqual(resp1.status_code, status.HTTP_200_OK)
        self.assertEqual(resp2.status_code, status.HTTP_200_OK)
        self.assertEqual(resp3.status_code, status.HTTP_429_TOO_MANY_REQUESTS)

    # ------------------------------------------------------------------
    # 2. Autorización administrativa estricta (sin bypass de docs sin UO)
    # ------------------------------------------------------------------
    def test_unrelated_user_denied_on_document_without_uo(self) -> None:
        """Un usuario ajeno no puede auditar ni quemar un documento sin origin_uo ni target_uo."""
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile("personal.pdf", self.valid_pdf, content_type="application/pdf"),
            allowed_emails=["dest@arcamitte.local"],
            uploaded_by=self.uo_admin,
        )

        ok_audit, data_audit, _, _ = admin_decrypt_document(doc, admin_user=self.unrelated_user)
        self.assertFalse(ok_audit)
        self.assertEqual(data_audit, b"")

        ok_burn, data_burn, _, _ = admin_download_and_burn_document(doc, admin_user=self.unrelated_user)
        self.assertFalse(ok_burn)
        self.assertEqual(data_burn, b"")

        doc.refresh_from_db()
        self.assertFalse(doc.is_consumed)

    def test_operator_and_auditor_cannot_burn_download_uo_document(self) -> None:
        """Solo Global Admin o Admin de la UO emisora pueden ejecutar clausura destructiva (burn)."""
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile("uo_doc.pdf", self.valid_pdf, content_type="application/pdf"),
            allowed_emails=["dest@arcamitte.local"],
            origin_uo=self.uo_origin,
            uploaded_by=self.uo_operator,
        )

        ok_op, _, _, _ = admin_download_and_burn_document(doc, admin_user=self.uo_operator)
        self.assertFalse(ok_op)

        ok_aud, _, _, _ = admin_download_and_burn_document(doc, admin_user=self.uo_auditor)
        self.assertFalse(ok_aud)

        doc.refresh_from_db()
        self.assertFalse(doc.is_consumed)

        ok_adm, content_adm, _, _ = admin_download_and_burn_document(doc, admin_user=self.uo_admin)
        self.assertTrue(ok_adm)
        self.assertTrue(content_adm.startswith(b"%PDF"))
        doc.refresh_from_db()
        self.assertTrue(doc.is_consumed)

    # ------------------------------------------------------------------
    # 3. Watermark Fail-Closed ejecutado ANTES del burn
    # ------------------------------------------------------------------
    def test_consume_otp_watermark_fail_closed_preserves_document_and_token(self) -> None:
        """Si falla el watermark en modo fail-closed, no se entrega ni se destruye el documento."""
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile("forensic.pdf", self.valid_pdf, content_type="application/pdf"),
            allowed_emails=["victim@arcamitte.local"],
            origin_uo=self.uo_origin,
        )
        from arcamitte.tests.test_helpers import extract_latest_otp

        request_document_access(doc.file_hash, "victim@arcamitte.local")
        plain_otp = extract_latest_otp()
        token = AccessVerificationToken.objects.get(document=doc, email="victim@arcamitte.local")
        physical_path = doc.encrypted_file.path

        with patch("arcamitte.watermark.apply_watermark_to_pdf_stream", side_effect=WatermarkError("PDF corrupto")):
            ok, content, _, msg = consume_document_with_otp(
                doc.file_hash, "victim@arcamitte.local", plain_otp
            )

        self.assertFalse(ok)
        self.assertEqual(content, b"")
        self.assertIn("Fail-Closed", msg)

        # El archivo físico, el documento y el token siguen intactos
        self.assertTrue(os.path.exists(physical_path))
        doc.refresh_from_db()
        self.assertFalse(doc.is_consumed)
        token.refresh_from_db()
        self.assertFalse(token.is_used)

    @override_settings(ARCAMITTE_WATERMARK_FAIL_OPEN=True)
    def test_consume_otp_watermark_fail_open_delivers_when_configured(self) -> None:
        """Si ARCAMITTE_WATERMARK_FAIL_OPEN=True explícitamente, entrega el archivo tras warning."""
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile("forensic_open.pdf", self.valid_pdf, content_type="application/pdf"),
            allowed_emails=["open@arcamitte.local"],
            origin_uo=self.uo_origin,
        )
        from arcamitte.tests.test_helpers import extract_latest_otp

        request_document_access(doc.file_hash, "open@arcamitte.local")
        plain_otp = extract_latest_otp()

        with patch("arcamitte.watermark.apply_watermark_to_pdf_stream", side_effect=WatermarkError("PDF corrupto")):
            ok, content, _, _ = consume_document_with_otp(
                doc.file_hash, "open@arcamitte.local", plain_otp
            )

        self.assertTrue(ok)
        self.assertEqual(content, self.valid_pdf)
        doc.refresh_from_db()
        self.assertTrue(doc.is_consumed)

    # ------------------------------------------------------------------
    # 4. Audit Chain Head y detección de truncamiento de cabecera
    # ------------------------------------------------------------------
    def test_audit_chain_head_and_head_truncation_detection(self) -> None:
        """AuditChainHead sincroniza inserciones, el ORM bloquea delete() y verify_audit_log_chain detecta borrado SQL directo."""
        from django.core.exceptions import PermissionDenied
        from django.db import connection

        # El ORM bloquea explícitamente el borrado masivo de logs (ENS op.exp.10)
        with self.assertRaises(PermissionDenied):
            DocumentAccessLog.objects.all().delete()

        # Limpiar por SQL directo solo para arrancar la prueba con una cadena limpia
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM arcamitte_documentaccesslog")
        AuditChainHead.objects.all().delete()

        log1 = DocumentAccessLog.objects.create(
            email="u1@arcamitte.local",
            action=DocumentAccessLog.Action.SOLICITUD_OTP,
        )
        log2 = DocumentAccessLog.objects.create(
            email="u2@arcamitte.local",
            action=DocumentAccessLog.Action.OTP_ENVIADO,
        )

        head = AuditChainHead.objects.get(pk=1)
        self.assertEqual(head.last_hash, log2.log_hash)
        self.assertEqual(head.last_log_id, log2.id)

        valid_res = verify_audit_log_chain()
        self.assertTrue(valid_res["is_valid"])
        self.assertEqual(valid_res["total_verified"], 2)

        # Simular truncamiento malicioso del bloque génesis directamente en SQL fuera del ORM
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM arcamitte_documentaccesslog WHERE id = %s", [log1.pk])

        tampered_res = verify_audit_log_chain()
        self.assertFalse(tampered_res["is_valid"])
        self.assertEqual(tampered_res["corrupted_log_id"], log2.id)

    # ------------------------------------------------------------------
    # 5. Enlace OTP sin email en URL y rate limit por destinatario
    # ------------------------------------------------------------------
    def test_otp_email_link_omits_email_and_redeem_page_allows_cross_device(self) -> None:
        """El correo OTP no expone el email en query params y /canjear/?hash=... muestra input email."""
        mail.outbox.clear()
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile("cross_device.pdf", self.valid_pdf, content_type="application/pdf"),
            allowed_emails=["cross@arcamitte.local"],
            origin_uo=self.uo_origin,
        )
        request_document_access(
            doc.file_hash,
            "cross@arcamitte.local",
            base_url="https://arca.example.org",
        )
        self.assertEqual(len(mail.outbox), 1)
        body = mail.outbox[0].body
        self.assertIn(f"?hash={doc.file_hash}", body)
        self.assertNotIn("&email=", body)

        # Abrir el enlace desde un navegador limpio (sin sesión previa)
        resp = self.web_client.get(f"{reverse('arcamitte:redeem-otp')}?hash={doc.file_hash}")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'type="email"')

    @override_settings(ARCAMITTE_OTP_EMAIL_LIMIT_PER_MINUTE=2)
    def test_otp_rate_limit_per_recipient_email_across_ips(self) -> None:
        """Múltiples IPs atacando un mismo correo destinatario son frenadas con HTTP 429."""
        cache.clear()
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile("flood_email.pdf", self.valid_pdf, content_type="application/pdf"),
            allowed_emails=["buzon@arcamitte.local"],
            origin_uo=self.uo_origin,
        )
        api_url = reverse("arcamitte:api-v1-request-access")
        payload = {"file_hash": doc.file_hash, "email": "buzon@arcamitte.local"}

        r1 = self.api_client.post(api_url, payload, format="json", REMOTE_ADDR="10.0.0.1")
        r2 = self.api_client.post(api_url, payload, format="json", REMOTE_ADDR="10.0.0.2")
        r3 = self.api_client.post(api_url, payload, format="json", REMOTE_ADDR="10.0.0.3")

        self.assertEqual(r1.status_code, status.HTTP_200_OK)
        self.assertEqual(r2.status_code, status.HTTP_200_OK)
        self.assertEqual(r3.status_code, status.HTTP_429_TOO_MANY_REQUESTS)
