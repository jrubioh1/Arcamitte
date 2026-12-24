"""
Suite de pruebas de regresión de cumplimiento ENS vigente (RD 311/2022) Categoría ALTA.

Verifica de forma determinista y sin mocks débiles cada control técnico remediado:
- op.exp.11 / CCN-STIC-807: KEK AES-256-GCM (ARCA_KEK_V2) exclusivo, rechazo de tokens heredados, rotación de Outbox.
- mp.si.5: Sanitización segura de ficheros temporales (SecureSpooledTemporaryFile).
- op.exp.10: Inmutabilidad ORM (ImmutableAuditQuerySet), bloqueo force_hard_delete en producción y AuditChainHead.
- mp.info.3: Firma / sello electrónico asimétrico (Ed25519) en recibos de exportación.
- mp.info.4: Sellado RFC 3161 fail-closed y verificación histórica sobre TSTInfo.genTime.
- mp.info.5: Limpieza de metadatos PDF y Office (.docx).
- op.exp.6: Bloqueo de contenido activo PDF (/JavaScript, /Launch) y macros Office (vbaProject.bin).
- mp.info.2: Calificación documental (RESTRINGIDO -> FIRST_ACCESS obligatorio).
- op.acc.2 / op.acc.3 / op.acc.4: Auditor Global, segregación Auditor, expiración de cuentas, tokens huérfanos, RBAC UOs.
- op.acc.6 / mp.eq.2: Scrypt, TOTP 256-bit, MFA global por defecto, idle timeout, enlace reset sin clave en claro.
- op.exp.8: Registro completo de eventos (login/logout/fallos/password/upload/OTP fallido/acceso denegado).
- mp.s.1 / mp.s.2: validate_production_settings() fail-closed, Cache-Control no-store, CSP sin fuentes externas y purga DLQ.
"""

from __future__ import annotations

import datetime
import io
import shutil
import tempfile
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

import pypdf
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured, PermissionDenied, ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from arcamitte.crypto import (
    KEK_V2_PREFIX,
    ArcamitteCryptoError,
    ArcamitteKeyring,
    SecureSpooledTemporaryFile,
    generate_master_key,
    sign_audit_payload,
    verify_audit_signature,
)
from arcamitte.models import (
    APIToken,
    AuditExportReceipt,
    DocumentAccessLog,
    EncryptedDocument,
    OrganizationalUnit,
    OutboundJob,
    PlatformSecurityPolicy,
    UserUOMembership,
    get_or_create_user_profile,
)
from arcamitte.outbox import drain_outbox_batch, enqueue_email_job
from arcamitte.permissions import (
    can_upload_to_uo,
    can_verify_audit_chain,
    can_view_audit_logs,
    can_view_document,
    is_global_auditor,
)
from arcamitte.services import (
    consume_document_with_otp,
    create_certified_audit_export,
    record_failed_login,
    record_password_change,
    record_successful_login,
    request_document_access,
    reset_user_password_and_notify,
    rotate_master_keys,
    upload_and_encrypt_document,
    verify_audit_log_chain,
    verify_export_receipt,
)
from arcamitte.tests.pdf_helpers import make_valid_pdf_bytes
from arcamitte.tests.rfc3161_helpers import build_signed_tsr_bytes
from arcamitte.timestamping import TimestampingError, verify_rfc3161_timestamp
from arcamitte.totp import generate_totp_secret
from arcamitte.validators import validate_document_file
from arcamitte.watermark import apply_pdf_watermark, sanitize_office_document_stream
from config.settings import validate_production_settings

User = get_user_model()
TEST_KEY_1 = generate_master_key()
TEST_KEY_2 = generate_master_key()


@override_settings(
    ARCAMITTE_FERNET_KEY=TEST_KEY_1,
    ARCAMITTE_FERNET_KEYS=[TEST_KEY_1],
)
class ENSHighComplianceRegressionTests(TestCase):
    """Pruebas de regresión dedicadas a los controles ENS RD 311/2022 Nivel ALTO."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._temp_media = tempfile.mkdtemp()
        cls._media_override = override_settings(MEDIA_ROOT=cls._temp_media)
        cls._media_override.enable()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._media_override.disable()
        shutil.rmtree(cls._temp_media, ignore_errors=True)
        super().tearDownClass()

    def setUp(self) -> None:
        cache.clear()
        self.client = Client()
        self.uo = OrganizationalUnit.objects.create(
            numeric_code=9001,
            alias="ENS_UO",
            name="Unidad ENS Alto",
            email="ens_uo@arcamitte.local",
        )
        self.global_admin = User.objects.create_user(
            username="ens_global_admin",
            email="ens_global_admin@arcamitte.local",
            password="EnsAdmin#Strong2026!",
        )
        ga_prof = get_or_create_user_profile(self.global_admin)
        ga_prof.is_global_admin = True
        ga_prof.save(update_fields=["is_global_admin"])
        self.global_admin.refresh_from_db()

        self.global_auditor = User.objects.create_user(
            username="ens_global_auditor",
            email="ens_global_auditor@arcamitte.local",
            password="EnsAuditor#Strong2026!",
        )
        aud_prof = get_or_create_user_profile(self.global_auditor)
        aud_prof.is_global_auditor = True
        aud_prof.save(update_fields=["is_global_auditor"])
        self.global_auditor.refresh_from_db()

        self.operator = User.objects.create_user(
            username="ens_operator",
            email="ens_operator@arcamitte.local",
            password="EnsOperator#Strong2026!",
        )
        UserUOMembership.objects.create(
            user=self.operator,
            uo=self.uo,
            role=UserUOMembership.Role.OPERATOR,
            is_active=True,
        )

    # ------------------------------------------------------------------
    # 1. Criptografía KEK v2 (AES-256-GCM), rotación Outbox y mp.si.5
    # ------------------------------------------------------------------
    def test_kek_v2_aes256_gcm_strict_and_outbox_rotation(self) -> None:
        """[op.exp.11] ArcamitteKeyring cifra exclusivamente con ARCA_KEK_V2 (AES-256-GCM), rechaza tokens Fernet heredados y rota Outbox."""
        legacy_token = Fernet(TEST_KEY_1.encode("utf-8")).encrypt(b"secret-payload-legacy")
        keyring = ArcamitteKeyring([TEST_KEY_1])
        with self.assertRaises(ArcamitteCryptoError):
            keyring.decrypt(legacy_token)

        # Códigos de rescate solo aceptan hash salteado (rechazan SHA-256 sin sal heredado)
        import hashlib
        from arcamitte.totp import verify_scratch_code

        unsalted_hash = hashlib.sha256(b"ABCD1234EFGH5678").hexdigest()
        self.assertFalse(verify_scratch_code("ABCD-1234-EFGH-5678", unsalted_hash))

        v2_token = keyring.encrypt(b"secret-payload-v2")
        self.assertTrue(v2_token.startswith(KEK_V2_PREFIX))
        self.assertEqual(keyring.decrypt(v2_token), b"secret-payload-v2")

        # Crear documento y trabajo Outbox, luego rotar hacia TEST_KEY_2
        pdf_file = SimpleUploadedFile("ens_crypto.pdf", make_valid_pdf_bytes("ens-kek-v2"))
        doc = upload_and_encrypt_document(
            original_file=pdf_file,
            allowed_emails=["dest@arcamitte.local"],
            origin_uo=self.uo,
            uploaded_by=self.operator,
        )
        self.assertTrue(doc.encrypted_dek.startswith("ARCA_KEK_V2:"))

        with override_settings(ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY=False):
            job = enqueue_email_job(
                subject="Test",
                message="Body",
                from_email="no-reply@arcamitte.local",
                recipient_list=["dest@arcamitte.local"],
            )
        old_job_payload = job.encrypted_payload
        self.assertTrue(old_job_payload.startswith("ARCA_KEK_V2:"))

        res = rotate_master_keys(new_primary_key=TEST_KEY_2, operator=self.global_admin)
        self.assertEqual(res["status"], "success")
        self.assertGreaterEqual(res["rotated_documents"], 1)
        self.assertGreaterEqual(res["rotated_outbox_jobs"], 1)

        job.refresh_from_db()
        self.assertNotEqual(job.encrypted_payload, old_job_payload)
        self.assertTrue(job.encrypted_payload.startswith("ARCA_KEK_V2:"))
        keyring_new = ArcamitteKeyring([TEST_KEY_2])
        self.assertIn(b"dest@arcamitte.local", keyring_new.decrypt(job.encrypted_payload.encode("utf-8")))

    def test_secure_spooled_temporary_file_wipes_on_close(self) -> None:
        """[mp.si.5] SecureSpooledTemporaryFile sobrescribe datos temporales volcados a disco al cerrarse."""
        with tempfile.TemporaryDirectory() as tmpdir:
            stf = SecureSpooledTemporaryFile(max_size=16, dir=tmpdir)
            stf.write(b"TOP_SECRET_CONFIDENTIAL_CONTENT_FOR_SHRED_CHECK")
            self.assertTrue(getattr(stf, "_rolled", False))
            stf.close()
            self.assertEqual(list(Path(tmpdir).iterdir()), [])

    # ------------------------------------------------------------------
    # 2. Inmutabilidad ORM y Detección de Truncamiento de Cola (op.exp.10)
    # ------------------------------------------------------------------
    def test_audit_queryset_immutability_and_tail_truncation_detection(self) -> None:
        """[op.exp.10] ImmutableAuditQuerySet bloquea update/delete/bulk_update y detecta truncamiento de cola."""
        log = DocumentAccessLog.objects.create(
            email="ens@arcamitte.local",
            action=DocumentAccessLog.Action.LOGIN_EXITOSO,
            actor_username="ens_operator",
        )
        with self.assertRaises(PermissionDenied):
            DocumentAccessLog.objects.filter(pk=log.pk).update(details="tampered")
        with self.assertRaises(PermissionDenied):
            DocumentAccessLog.objects.filter(pk=log.pk).delete()
        with self.assertRaises(PermissionDenied):
            DocumentAccessLog.objects.bulk_update([log], ["details"])

        receipt = AuditExportReceipt.objects.create(
            receipt_id="ARCA-EXP-20261223-ENS00001",
            export_hash="b" * 64,
            exported_by=self.global_admin,
            records_count=1,
        )
        with self.assertRaises(PermissionDenied):
            receipt.reason = "mutated"
            receipt.save()
        with self.assertRaises(PermissionDenied):
            AuditExportReceipt.objects.filter(pk=receipt.pk).update(reason="mutated")
        with self.assertRaises(PermissionDenied):
            AuditExportReceipt.objects.filter(pk=receipt.pk).delete()

        # Simular truncamiento de cola fuera de banda (borrar último registro dejando AuditChainHead intacto)
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM arcamitte_documentaccesslog WHERE id = %s", [log.pk])
        check = verify_audit_log_chain()
        self.assertFalse(check["is_valid"])
        self.assertIn("AuditChainHead", check["error"])

    # ------------------------------------------------------------------
    # 3. Firma Electrónica Asimétrica (mp.info.3) y RFC 3161 Histórico (mp.info.4)
    # ------------------------------------------------------------------
    def test_electronic_seal_signature_on_certified_audit_export(self) -> None:
        """[mp.info.3] create_certified_audit_export firma con Ed25519 y verify_export_receipt detecta manipulaciones."""
        priv = ed25519.Ed25519PrivateKey.generate()
        pub = priv.public_key()
        with tempfile.TemporaryDirectory() as tmpdir:
            priv_path = Path(tmpdir) / "seal_priv.pem"
            pub_path = Path(tmpdir) / "seal_pub.pem"
            priv_path.write_bytes(
                priv.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            pub_path.write_bytes(
                pub.public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )

            priv_pem = priv_path.read_bytes()
            pub_pem = pub_path.read_bytes()
            sig_b64, alg, fp = sign_audit_payload(b"ens-payload", priv_pem)
            self.assertEqual(alg, "Ed25519")
            self.assertEqual(len(fp), 64)
            self.assertTrue(verify_audit_signature(b"ens-payload", sig_b64, pub_pem, expected_fingerprint=fp))
            self.assertFalse(verify_audit_signature(b"tampered", sig_b64, pub_pem, expected_fingerprint=fp))

            with override_settings(
                ARCAMITTE_AUDIT_SIGNING_PRIVATE_KEY_PATH=str(priv_path),
                ARCAMITTE_AUDIT_SIGNING_PUBLIC_KEY_PATH=str(pub_path),
                ARCAMITTE_RFC3161_ENABLED=False,
            ):
                csv_bytes, receipt = create_certified_audit_export(
                    queryset=DocumentAccessLog.objects.all(),
                    user=self.global_admin,
                    reason="Prueba sello electrónico ENS mp.info.3",
                )
                self.assertEqual(receipt.signature_algorithm, "Ed25519")
                self.assertTrue(bool(receipt.digital_signature))

                res_ok = verify_export_receipt(receipt.receipt_id, file_bytes=csv_bytes)
                self.assertTrue(res_ok["is_valid"])
                self.assertTrue(res_ok["signature_verification"]["is_valid"])

                res_tampered = verify_export_receipt(receipt.receipt_id, file_bytes=csv_bytes + b"\nfake")
                self.assertFalse(res_tampered["is_valid"])

    def test_rfc3161_fail_closed_and_historical_gentime_verification(self) -> None:
        """[mp.info.4] RFC 3161 falla cerrado ante error TSA y valida vigencia X.509 en TSTInfo.genTime."""
        with (
            override_settings(ARCAMITTE_RFC3161_ENABLED=True, ARCAMITTE_RFC3161_FAIL_OPEN=False),
            patch("arcamitte.timestamping.request_rfc3161_timestamp", side_effect=TimestampingError("TSA down")),
        ):
            with self.assertRaises(ValidationError):
                upload_and_encrypt_document(
                    original_file=SimpleUploadedFile("ts_fail.pdf", make_valid_pdf_bytes("ts-fail")),
                    allowed_emails=["dest@arcamitte.local"],
                    origin_uo=self.uo,
                    uploaded_by=self.operator,
                )

        # Certificado TSA histórico: válido en 2024, expirado hoy (2026), pero genTime=2024-06-01
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Historical CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2023, 1, 1, tzinfo=datetime.timezone.utc))
            .not_valid_after(datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        tsa_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Historical TSA")]))
            .issuer_name(ca_name)
            .public_key(tsa_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc))
            .not_valid_after(datetime.datetime(2024, 12, 31, tzinfo=datetime.timezone.utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        digest = b"\xab" * 32
        tsr_hist_ok = build_signed_tsr_bytes(
            hash_bytes=digest,
            tsa_key=tsa_key,
            tsa_cert=tsa_cert,
            gen_time=datetime.datetime(2024, 6, 15, 12, 0, 0, tzinfo=datetime.timezone.utc),
        )
        tsr_hist_bad = build_signed_tsr_bytes(
            hash_bytes=digest,
            tsa_key=tsa_key,
            tsa_cert=tsa_cert,
            gen_time=datetime.datetime(2025, 6, 15, 12, 0, 0, tzinfo=datetime.timezone.utc),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            ca_file = Path(tmpdir) / "hist_ca.pem"
            ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
            with override_settings(ARCAMITTE_RFC3161_CA_BUNDLE=str(ca_file)):
                ok, msg = verify_rfc3161_timestamp(tsr_hist_ok, digest)
                self.assertTrue(ok, msg)
                bad, _ = verify_rfc3161_timestamp(tsr_hist_bad, digest)
                self.assertFalse(bad)

    # ------------------------------------------------------------------
    # 4. Limpieza de Metadatos (mp.info.5), Contenido Activo (op.exp.6) y Clasificación (mp.info.2)
    # ------------------------------------------------------------------
    def test_metadata_stripping_active_content_blocking_and_classification(self) -> None:
        """[mp.info.5 / op.exp.6 / mp.info.2] Limpia metadatos PDF/DOCX, bloquea JS/macros y fuerza FIRST_ACCESS en RESTRINGIDO."""
        # PDF con metadatos sensibles de autor/creador
        writer = pypdf.PdfWriter()
        writer.add_blank_page(width=595.0, height=842.0)
        writer.add_metadata({"/Author": "Usuario Secreto Interno", "/Creator": "LibreOffice 7.6"})
        pdf_buf = io.BytesIO()
        writer.write(pdf_buf)

        watermarked = apply_pdf_watermark(
            pdf_content=pdf_buf.getvalue(),
            recipient_email="dest@arcamitte.local",
            client_ip="198.51.100.5",
            file_hash="c" * 64,
        )
        reader = pypdf.PdfReader(io.BytesIO(watermarked))
        meta = reader.metadata or {}
        self.assertNotIn("/Author", meta)
        self.assertNotIn("/Creator", meta)
        self.assertEqual(meta.get("/ArcamitteRecipient"), "dest@arcamitte.local")

        # DOCX con docProps/core.xml
        docx_buf = io.BytesIO()
        with zipfile.ZipFile(docx_buf, "w") as zf:
            zf.writestr("[Content_Types].xml", "<Types></Types>")
            zf.writestr("word/document.xml", "<document>OK</document>")
            zf.writestr("docProps/core.xml", "<coreProperties><dc:creator>Secreto</dc:creator></coreProperties>")
        docx_buf.seek(0)
        cleaned_stream = sanitize_office_document_stream(docx_buf, ".docx")
        with zipfile.ZipFile(cleaned_stream, "r") as zf_clean:
            self.assertNotIn(b"Secreto", zf_clean.read("docProps/core.xml"))
            self.assertIn("word/document.xml", zf_clean.namelist())

        # Bloqueo de contenido activo PDF (/JavaScript) y macros Office (vbaProject.bin)
        js_pdf = SimpleUploadedFile("malicious.pdf", b"%PDF-1.4\n1 0 obj<</JavaScript (app.alert(1))>>endobj\n%%EOF")
        with self.assertRaises(ValidationError):
            validate_document_file(js_pdf)

        macro_buf = io.BytesIO()
        with zipfile.ZipFile(macro_buf, "w") as zf:
            zf.writestr("[Content_Types].xml", "<Types></Types>")
            zf.writestr("word/document.xml", "<document/>")
            zf.writestr("word/vbaProject.bin", b"macro-binary")
        macro_docx = SimpleUploadedFile("macro.docx", macro_buf.getvalue())
        with self.assertRaises(ValidationError):
            validate_document_file(macro_docx)

        # Clasificación RESTRINGIDO -> fuerza FIRST_ACCESS
        doc_rest = upload_and_encrypt_document(
            original_file=SimpleUploadedFile("top_secret.pdf", make_valid_pdf_bytes("restringido")),
            allowed_emails=["a@arcamitte.local", "b@arcamitte.local"],
            burn_policy=EncryptedDocument.BurnPolicy.ALL_RECIPIENTS,
            classification=EncryptedDocument.Classification.RESTRINGIDO,
            origin_uo=self.uo,
            uploaded_by=self.operator,
        )
        self.assertEqual(doc_rest.classification, EncryptedDocument.Classification.RESTRINGIDO)
        self.assertEqual(doc_rest.burn_policy, EncryptedDocument.BurnPolicy.FIRST_ACCESS)

    # ------------------------------------------------------------------
    # 5. Control de Acceso, Segregación, Idle Timeout y Expiración (op.acc.2-6, mp.eq.2)
    # ------------------------------------------------------------------
    def test_global_auditor_rbac_account_expiry_idle_timeout_and_orphan_token(self) -> None:
        """[op.acc.2/3/4 / mp.eq.2] Valida Auditor Global, expiración de cuenta, inactividad y tokens huérfanos."""
        self.assertTrue(is_global_auditor(self.global_auditor))
        self.assertTrue(can_view_audit_logs(self.global_auditor))
        self.assertTrue(can_verify_audit_chain(self.global_auditor))
        self.assertFalse(can_upload_to_uo(self.global_auditor, self.uo))
        self.assertFalse(can_upload_to_uo(self.global_auditor, None))

        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile("audit_scope.pdf", make_valid_pdf_bytes("audit-scope")),
            allowed_emails=["dest@arcamitte.local"],
            origin_uo=self.uo,
            uploaded_by=self.operator,
        )
        self.assertTrue(can_view_document(self.global_auditor, doc))

        # DashboardUOListView bloquea a OPERATOR (403) y permite a Global Auditor (200)
        self.client.force_login(self.operator)
        self.assertEqual(self.client.get(reverse("dashboard:uo_list")).status_code, 403)
        self.client.force_login(self.global_auditor)
        self.assertEqual(self.client.get(reverse("dashboard:uo_list")).status_code, 200)
        self.assertEqual(self.client.get(reverse("dashboard:audit_verify_chain")).status_code, 200)
        self.assertEqual(self.client.get(reverse("dashboard:analytics")).status_code, 200)
        self.assertEqual(self.client.get(reverse("dashboard:analytics_data")).status_code, 200)
        self.assertEqual(
            self.client.get(reverse("dashboard:analytics_drilldown"), {"type": "docs"}).status_code,
            200,
        )
        # Segregación estricta op.acc.3: el Auditor Global NO puede terminar/destruir documentos
        from types import SimpleNamespace
        from arcamitte.services import can_user_or_token_terminate_document

        self.assertFalse(
            can_user_or_token_terminate_document(
                SimpleNamespace(user=self.global_auditor, auth=None), doc
            )
        )
        detail_resp = self.client.get(
            reverse("dashboard:document_detail", kwargs={"file_hash": doc.file_hash})
        )
        self.assertEqual(detail_resp.status_code, 200)
        self.assertTrue(detail_resp.context["can_audit_download"])
        export_resp = self.client.post(
            reverse("dashboard:audit_export"), {"reason": "Auditoría Global ENS"}
        )
        self.assertEqual(export_resp.status_code, 200)

        # API v1 acepta y serializa classification (ENS mp.info.2) y fuerza FIRST_ACCESS en RESTRINGIDO
        _, raw_api_token = APIToken.generate_token(
            name="ENS Classification Token",
            created_by=self.global_admin,
            uo=self.uo,
            scopes=["documents:create", "documents:read"],
        )
        api_pdf = SimpleUploadedFile("api_restringido.pdf", make_valid_pdf_bytes("api-rest"))
        api_resp = self.client.post(
            "/api/v1/documents/",
            {
                "original_file": api_pdf,
                "allowed_emails": '["a@arcamitte.local", "b@arcamitte.local"]',
                "burn_policy": EncryptedDocument.BurnPolicy.ALL_RECIPIENTS,
                "classification": EncryptedDocument.Classification.RESTRINGIDO,
            },
            HTTP_X_API_KEY=raw_api_token,
        )
        self.assertEqual(api_resp.status_code, 201)
        api_data = api_resp.json()
        self.assertEqual(api_data["classification"], EncryptedDocument.Classification.RESTRINGIDO)
        self.assertEqual(api_data["burn_policy"], EncryptedDocument.BurnPolicy.FIRST_ACCESS)

        # Idle timeout (mp.eq.2)
        with override_settings(ARCAMITTE_SESSION_IDLE_TIMEOUT=60):
            self.client.force_login(self.operator)
            sess = self.client.session
            sess["_arca_last_activity_ts"] = int(time.time()) - 120
            sess.save()
            resp_idle = self.client.get(reverse("dashboard:home"))
            self.assertEqual(resp_idle.status_code, 302)
            self.assertTrue(
                DocumentAccessLog.objects.filter(
                    action=DocumentAccessLog.Action.SESION_EXPIRADA_INACTIVIDAD,
                    actor_username=self.operator.username,
                ).exists()
            )

        # Account expiration (op.acc.4)
        op_prof = get_or_create_user_profile(self.operator)
        op_prof.account_expires_at = timezone.now() - datetime.timedelta(minutes=5)
        op_prof.save(update_fields=["account_expires_at"])
        self.client.force_login(self.operator)
        resp_exp = self.client.get(reverse("dashboard:home"))
        self.assertEqual(resp_exp.status_code, 302)

        # Token global huérfano sin creador rechazado con 401 + log ACCESO_DENEGADO
        _, raw_orphan = APIToken.generate_token(
            name="Orphan Global Token",
            created_by=None,
            uo=None,
            scopes=["documents:read"],
        )
        resp_orphan = self.client.get("/api/v1/documents/", HTTP_X_API_KEY=raw_orphan)
        self.assertEqual(resp_orphan.status_code, 401)
        self.assertTrue(
            DocumentAccessLog.objects.filter(action=DocumentAccessLog.Action.ACCESO_DENEGADO).exists()
        )

    # ------------------------------------------------------------------
    # 6. Autenticación Reforzada, Trazabilidad y Fail-Closed Producción (op.acc.6, op.exp.8, mp.s.1/2)
    # ------------------------------------------------------------------
    def test_scrypt_totp256_mfa_default_reset_link_and_audit_events(self) -> None:
        """[op.acc.6 / op.exp.8 / mp.s.1] Scrypt, TOTP 256-bit, MFA por defecto, reset sin clave en claro y trazabilidad."""
        self.assertTrue(self.operator.password.startswith("scrypt$"))
        self.assertGreaterEqual(len(generate_totp_secret()), 52)

        policy = PlatformSecurityPolicy.get_solo()
        self.assertTrue(policy.mfa_enforced_for_auditors)
        self.assertTrue(policy.mfa_enforced_for_operators)
        self.assertTrue(policy.mfa_enforced_for_all_users)

        # Login fallido -> login exitoso -> cambio password -> reset enlace seguro sin clave en claro
        record_failed_login(username=self.operator.username, client_ip="198.51.100.10")
        record_successful_login(user=self.operator, client_ip="198.51.100.10", user_agent="TestAgent")
        op_prof = get_or_create_user_profile(self.operator)
        self.assertEqual(op_prof.failed_attempts_since_last_login, 1)

        record_password_change(user=self.operator, raw_password="NewStrong#Pass2026!", client_ip="198.51.100.10")

        mail.outbox.clear()
        with override_settings(ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY=True):
            reset_user_password_and_notify(user=self.operator, requested_by=self.global_admin, client_ip="198.51.100.10")
        self.assertGreaterEqual(len(mail.outbox), 1)
        body = mail.outbox[-1].body
        self.assertIn("restablecer-password", body)
        self.assertNotIn("contraseña temporal", body.lower())

        for expected_action in (
            DocumentAccessLog.Action.LOGIN_FALLIDO,
            DocumentAccessLog.Action.LOGIN_EXITOSO,
            DocumentAccessLog.Action.PASSWORD_CAMBIADO,
            DocumentAccessLog.Action.PASSWORD_RESETEADO,
        ):
            self.assertTrue(
                DocumentAccessLog.objects.filter(action=expected_action).exists(),
                f"Falta evento de auditoría {expected_action}",
            )

        # OTP fallido auditado
        doc = upload_and_encrypt_document(
            original_file=SimpleUploadedFile("otp_audit.pdf", make_valid_pdf_bytes("otp-audit")),
            allowed_emails=["titular@arcamitte.local"],
            origin_uo=self.uo,
            uploaded_by=self.operator,
        )
        request_document_access(doc.file_hash, "titular@arcamitte.local")
        ok, _, _, _ = consume_document_with_otp(doc.file_hash, "titular@arcamitte.local", "000000")
        self.assertFalse(ok)
        self.assertTrue(
            DocumentAccessLog.objects.filter(
                document=doc, action=DocumentAccessLog.Action.OTP_INTENTO_FALLIDO
            ).exists()
        )

    def test_production_fail_closed_headers_and_dlq_payload_purge(self) -> None:
        """[mp.s.1 / mp.s.2 / op.exp.10] validate_production_settings fail-closed, cabeceras no-store/CSP y purga DLQ."""
        base_kwargs = {
            "debug": False,
            "secret_key": "a" * 64,
            "allowed_hosts": ["arcamitte.gob.es"],
            "fernet_keys": [TEST_KEY_1],
            "rfc3161_enabled": False,
            "rfc3161_ca_bundle": "",
            "base_url": "https://arcamitte.gob.es",
            "storage_backend": "local",
            "s3_endpoint_url": "",
            "email_backend": "django.core.mail.backends.smtp.EmailBackend",
            "email_use_tls": True,
            "email_use_ssl": False,
            "clamav_enabled": True,
            "clamav_fail_open": False,
            "siem_webhook_url": "https://siem.gob.es/hook",
            "mfa_required_for_staff": True,
            "enforce_session_mfa": True,
        }
        # Configuración productiva válida no debe lanzar error
        validate_production_settings(**base_kwargs)

        # SMTP sin TLS ni SSL bloqueado (mp.s.1)
        with self.assertRaises(ImproperlyConfigured):
            validate_production_settings(**{**base_kwargs, "email_use_tls": False, "email_use_ssl": False})

        # Backend de consola en producción bloqueado
        with self.assertRaises(ImproperlyConfigured):
            validate_production_settings(
                **{**base_kwargs, "email_backend": "django.core.mail.backends.console.EmailBackend"}
            )

        # ClamAV fail-open bloqueado en producción (op.exp.6)
        with self.assertRaises(ImproperlyConfigured):
            validate_production_settings(**{**base_kwargs, "clamav_fail_open": True})

        # SIEM HTTP sin TLS bloqueado
        with self.assertRaises(ImproperlyConfigured):
            validate_production_settings(**{**base_kwargs, "siem_webhook_url": "http://siem.gob.es/hook"})

        # MFA desactivado bloqueado (op.acc.6)
        with self.assertRaises(ImproperlyConfigured):
            validate_production_settings(**{**base_kwargs, "enforce_session_mfa": False})

        # Cabeceras Cache-Control: no-store y CSP sin Google Fonts (mp.s.2)
        self.client.force_login(self.global_admin)
        resp = self.client.get(reverse("dashboard:home"))
        self.assertIn("no-store", resp.get("Cache-Control", ""))
        self.assertNotIn("fonts.googleapis.com", resp.get("Content-Security-Policy", ""))

        # Purga de payload cifrado al caer a DLQ (FAILED)
        with override_settings(ARCAMITTE_OUTBOX_IMMEDIATE_DELIVERY=False):
            dlq_job = enqueue_email_job(
                subject="OTP",
                message="123456",
                from_email="no-reply@arcamitte.local",
                recipient_list=["dest@arcamitte.local"],
            )
        dlq_job.max_attempts = 1
        dlq_job.save(update_fields=["max_attempts"])
        with patch("arcamitte.outbox.send_mail", side_effect=RuntimeError("SMTP unreachable")):
            drain_outbox_batch(batch_size=5)
        dlq_job.refresh_from_db()
        self.assertEqual(dlq_job.status, OutboundJob.Status.FAILED)
        self.assertEqual(dlq_job.encrypted_payload, "")

    def test_audit_details_human_formatting_and_mfa_responsive_classes(self) -> None:
        """Los detalles JSON de auditoría se renderizan en claro (sin JSON crudo) y MFA envuelve claves de 256 bits."""
        from arcamitte.audit_formatting import format_audit_details_text

        formatted = format_audit_details_text(
            '{"filename": "acta.pdf", "classification": "CONFIDENCIAL", "burn_policy": "FIRST_ACCESS", "recipients_count": 2}'
        )
        self.assertNotIn("{", formatted)
        self.assertNotIn("burn_policy", formatted)
        self.assertIn("acta.pdf", formatted)
        self.assertIn("Confidencial", formatted)
        self.assertIn("Primer acceso", formatted)

        pdf_file = SimpleUploadedFile("detalle_legible.pdf", make_valid_pdf_bytes("legible"))
        doc = upload_and_encrypt_document(
            original_file=pdf_file,
            allowed_emails=["dest@arcamitte.local"],
            origin_uo=self.uo,
            uploaded_by=self.operator,
            classification=EncryptedDocument.Classification.CONFIDENCIAL,
        )
        self.client.force_login(self.global_admin)
        detail_resp = self.client.get(reverse("dashboard:document_detail", args=[doc.file_hash]))
        self.assertEqual(detail_resp.status_code, 200)
        html = detail_resp.content.decode("utf-8")
        self.assertNotIn('{"burn_policy"', html)
        self.assertNotIn('"recipients_count"', html)
        self.assertIn("arca-audit-detail-chip", html)
        self.assertIn("Primer acceso", html)

        # La pantalla de configuración MFA envuelve claves de 256 bits sin desbordamiento
        totp_resp = self.client.get(reverse("dashboard:totp_setup"))
        self.assertEqual(totp_resp.status_code, 200)
        totp_html = totp_resp.content.decode("utf-8")
        self.assertIn("arca-qr-box-code", totp_html)
        self.assertIn("text-break", totp_html)

    def test_ui_and_form_guardrails_prevent_misconfiguration(self) -> None:
        """Guardrails de UI/Backend impiden configuraciones contradictorias (mp.info.2, op.acc.3, op.acc.4, op.acc.6)."""
        from arcamitte.forms import UserManagementForm

        # 1. Segregación de funciones (op.acc.3): no se puede marcar Admin Global + Auditor Global a la vez
        form_conflict = UserManagementForm(
            data={
                "username": "dual_role_user",
                "email": "dual@arcamitte.local",
                "first_name": "Dual",
                "last_name": "Role",
                "is_active": True,
                "is_global_admin": True,
                "is_global_auditor": True,
            },
            is_global_admin=True,
            current_user=self.global_admin,
        )
        self.assertFalse(form_conflict.is_valid())
        self.assertIn("Segregación de funciones", " ".join(form_conflict.non_field_errors()))

        # 2. No se puede crear una cuenta activa con fecha de expiración en el pasado
        past_dt = (timezone.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")
        form_past = UserManagementForm(
            data={
                "username": "expired_new_user",
                "email": "expired_new@arcamitte.local",
                "first_name": "Exp",
                "last_name": "User",
                "is_active": True,
                "account_expires_at": past_dt,
            },
            is_global_admin=True,
            current_user=self.global_admin,
        )
        self.assertFalse(form_past.is_valid())
        self.assertIn("account_expires_at", form_past.errors)

        # 3. Auto-protección al editar la propia cuenta: account_expires_at e is_global_auditor bloqueados
        self_form = UserManagementForm(
            instance=self.global_admin,
            is_global_admin=True,
            current_user=self.global_admin,
        )
        self.assertTrue(self_form.fields["account_expires_at"].disabled)
        self.assertTrue(self_form.fields["is_global_auditor"].disabled)

        # 4. Pantalla de subida incluye bloqueo interactivo de ALL_RECIPIENTS cuando se elige RESTRINGIDO
        self.client.force_login(self.global_admin)
        upload_resp = self.client.get(reverse("dashboard:document_upload"))
        self.assertEqual(upload_resp.status_code, 200)
        upload_html = upload_resp.content.decode("utf-8")
        self.assertIn("syncClassificationPolicy", upload_html)
        self.assertIn("burn_policy_restricted_notice", upload_html)

        # 5. En TOTP habilitado para usuario con 2FA obligatorio, no se ofrece el botón 'Desactivar 2FA'
        profile = self.global_admin.arcamitte_profile
        profile.enable_totp(secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", scratch_hashes=[])
        totp_enabled_resp = self.client.get(reverse("dashboard:totp_setup"))
        self.assertEqual(totp_enabled_resp.status_code, 200)
        totp_enabled_html = totp_enabled_resp.content.decode("utf-8")
        self.assertIn("2FA Obligatorio (ENS)", totp_enabled_html)
        self.assertNotIn("disableMfaModal", totp_enabled_html)
